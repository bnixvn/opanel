"""Accounts pulled off a cPanel or DirectAdmin server over SSH as root (the
cPanel Import and DirectAdmin Import addons, 2026-10-18).

The Restore wizard's "cPanel server" and "DirectAdmin server" sources. The
panel signs in as root -- the login is typed in for this restore and kept in
memory only, like any other server's -- lists the accounts, and for each one
picked has that server make the account's backup the way it would itself:
pkgacct on cPanel, an admin backup through DirectAdmin's task queue. The archive
comes down over the same login's SFTP, its folder on the other server is
removed, and it is imported like an uploaded one.

Nothing typed in reaches a shell unchecked: account names are matched against
a narrow pattern, the work folder is the one mktemp printed, and every value
put in a command is quoted.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
import time
from pathlib import Path
from typing import Callable, Optional

import paramiko

PANELS = {"cpanel": "cPanel", "directadmin": "DirectAdmin", "fastpanel": "FastPanel",
          "opanel": "OPanel", "bpanel": "BPanel", "bnix": "OPanel/BPanel"}
# An OPanel or BPanel server signed in to as root: it has the same panel code
# we do (the list-accounts / backup-account CLI), and the archive it packs is a
# native backup this panel restores directly (backup.restore_user_backup). So a
# pulled account is listed and restored as this panel's own kind, not a foreign
# one -- an OPanel account imports into BPanel and the other way round.
# "bnix" is the auto-detecting source: an OPanel or BPanel server (both BNIX,
# same CLI and backup format), told apart by which CLI answers -- the operator
# need not know which panel the old server runs, the way cPanel transfer does
# not ask. "opanel"/"bpanel" stay valid for an explicit pick.
NATIVE_PANELS = ("opanel", "bpanel", "bnix")
# This panel's restorable backup kind (restore_sources.KIND_OPANEL). BPanel's
# copy of this file sets it to "bpanel"; both restore each other's archives.
NATIVE_KIND = "opanel"
# The source panel's CLI, tried in turn; an absolute path also answers to
# `command -v`. The install name is <panel>ctl, with a bare <panel> alias.
# "bnix" tries both panels' names, so whichever is installed answers.
_OPANEL_CTL = ("opanelctl", "/usr/local/sbin/opanelctl", "opanel", "/usr/local/sbin/opanel")
_BPANEL_CTL = ("bpanelctl", "/usr/local/sbin/bpanelctl", "bpanel", "/usr/local/sbin/bpanel")
PANEL_CTL = {
    "opanel": _OPANEL_CTL,
    "bpanel": _BPANEL_CTL,
    "bnix": _OPANEL_CTL + _BPANEL_CTL,
}
PANEL_MISSING = {"opanel": "NO_OPANEL_CLI", "bpanel": "NO_BPANEL_CLI", "bnix": "NO_BNIX_CLI"}
# An absolute path to a .tar.gz: what backup-account prints, and the only kind
# of path ever downloaded or removed on the other server.
NATIVE_ARCHIVE_RE = re.compile(r"^/[^\x00]*/[^/\x00]+\.tar\.gz$")
ACCOUNT_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
# What mktemp makes on the other server, and the only folder ever removed there.
WORK_RE = re.compile(r"^/home/opanel-migrate\.[A-Za-z0-9]{6,16}$")
LIST_TIMEOUT = 120
# A big account takes a long time to pack; a stuck pack still has to end.
PACK_TIMEOUT = 6 * 3600
# How long the backup may make no progress at all (no archive appearing and no
# growth) before we give up, instead of waiting out PACK_TIMEOUT. A real backup
# of a large account keeps the archive growing, which resets this; only a task
# that silently produced nothing sits still this long.
PACK_STALL_GRACE = 300
DA_USERS = "/usr/local/directadmin/data/users"
DA_CONF = "/usr/local/directadmin/conf/directadmin.conf"

StatusFn = Optional[Callable[[str], None]]
ProgressFn = Optional[Callable[[int, int], None]]


class MigrateError(RuntimeError):
    """The other server said no, phrased for the panel."""


def check_account(name: str) -> str:
    if not ACCOUNT_RE.fullmatch(name or ""):
        raise ValueError(f"Not an account name: {name!r}")
    return name


def _exec(client: paramiko.SSHClient, command: str, timeout: float) -> tuple[int, str, str]:
    """Run one command, reading both streams as they come so neither fills up."""
    transport = client.get_transport()
    if transport is None:
        raise MigrateError("The SSH connection closed")
    channel = transport.open_session()
    channel.exec_command(command)
    out, err = bytearray(), bytearray()
    deadline = time.monotonic() + timeout
    while True:
        while channel.recv_ready():
            out.extend(channel.recv(65536))
        while channel.recv_stderr_ready():
            err.extend(channel.recv_stderr(65536))
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break
        if time.monotonic() > deadline:
            channel.close()
            raise MigrateError("The other server took too long to answer")
        time.sleep(0.2)
        # Keep only the end of a long log: pkgacct prints a line per file.
        if len(out) > 4 * 1024 * 1024:
            del out[: len(out) - 1024 * 1024]
    code = channel.recv_exit_status()
    channel.close()
    return code, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def _must(client, command: str, timeout: float, what: str) -> str:
    code, out, err = _exec(client, command, timeout)
    if code != 0:
        detail = (err or out).strip().splitlines()[-1:] or [f"exit {code}"]
        raise MigrateError(f"{what} failed on the other server: {detail[0][:300]}")
    return out


# --- Listing --------------------------------------------------------------------------------------

_CPANEL_LIST = (
    "if [ -x /usr/local/cpanel/bin/whmapi1 ]; then "
    "/usr/local/cpanel/bin/whmapi1 --output=json listaccts want=user,domain,diskused,suspended 2>/dev/null; "
    "elif [ -r /etc/trueuserdomains ]; then echo TRUEUSERDOMAINS; cat /etc/trueuserdomains; "
    "else echo NOT_CPANEL; fi"
)

_DA_LIST = (
    f"D={DA_USERS}; [ -d \"$D\" ] || {{ echo NOT_DIRECTADMIN; exit 0; }}; "
    "for f in \"$D\"/*/user.conf; do [ -f \"$f\" ] || continue; u=$(basename \"$(dirname \"$f\")\"); "
    "v() { grep -m1 \"^$1=\" \"$2\" 2>/dev/null | cut -d= -f2-; }; "
    "printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' \"$u\" \"$(v usertype \"$f\")\" \"$(v creator \"$f\")\" "
    "\"$(v domain \"$f\")\" \"$(v suspended \"$f\")\" \"$(v quota \"$D/$u/user.usage\")\"; done"
)


def _megabytes(value) -> int:
    """'123M', '1.5G', 'none', 123.4 -> bytes."""
    text = str(value or "").strip().upper()
    match = re.match(r"^([0-9.]+)\s*([KMGT]?)", text)
    if not match:
        return 0
    number = float(match.group(1))
    scale = {"": 1024 ** 2, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}[match.group(2)]
    return int(number * scale)


def _row(panel: str, account: str, domain: str, size: int, note: str = "") -> dict:
    return {
        "ref": account,
        "kind": panel,
        "filename": domain or account,
        "account": account,
        "size": size,
        "modified_at": "",
        "location": "ssh",
        "domain": domain,
        "note": note,
    }


def parse_cpanel_accounts(text: str) -> list[dict]:
    text = text.strip()
    if text.startswith("NOT_CPANEL"):
        raise MigrateError("That server has no cPanel (no whmapi1 and no /etc/trueuserdomains)")
    rows = []
    if text.startswith("TRUEUSERDOMAINS"):
        for line in text.splitlines()[1:]:
            domain, _, user = line.partition(":")
            user = user.strip()
            if ACCOUNT_RE.fullmatch(user):
                rows.append(_row("cpanel", user, domain.strip().lower(), 0))
        return rows
    try:
        data = json.loads(text[text.index("{"):]) if "{" in text else {}
    except ValueError as exc:
        raise MigrateError("cPanel's account list could not be read") from exc
    for account in ((data.get("data") or {}).get("acct") or []):
        user = str(account.get("user") or "")
        if not ACCOUNT_RE.fullmatch(user):
            continue
        suspended = str(account.get("suspended") or "0") not in {"0", "", "False", "false"}
        rows.append(_row("cpanel", user, str(account.get("domain") or "").lower(),
                         _megabytes(account.get("diskused")), "suspended" if suspended else ""))
    return rows


def parse_directadmin_accounts(text: str) -> list[dict]:
    if text.strip().startswith("NOT_DIRECTADMIN"):
        raise MigrateError(f"That server has no DirectAdmin ({DA_USERS} is missing)")
    rows = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 6 or not ACCOUNT_RE.fullmatch(parts[0]):
            continue
        user, usertype, creator, domain, suspended, quota = parts[:6]
        # Never import DirectAdmin's super-admin (usertype=admin): it owns the
        # whole server and every reseller/user under it, not a single hosting
        # account. Everything else is kept, including resellers and ordinary
        # customer accounts that happen to be named like a system user (e.g. a
        # customer account literally called "ntp").
        if usertype.strip().lower() == "admin":
            continue
        notes = ["reseller"] if usertype.strip().lower() == "reseller" else []
        if suspended.strip().lower() == "yes":
            notes.append("suspended")
        rows.append(_row("directadmin", user, domain.strip().lower(), _megabytes(quota), ", ".join(notes)))
    return rows


def _panelctl_cmd(panel: str, subcommand: str) -> str:
    """Run the source panel's own CLI, whichever name it installed under, with
    the given subcommand. Prints the missing-CLI token when none is found, so a
    server that is not that panel (or is too old for the subcommand) is told
    apart from one that answered."""
    candidates = " ".join(shlex.quote(name) for name in PANEL_CTL[panel])
    missing = PANEL_MISSING[panel]
    return (f"for c in {candidates}; do "
            f"command -v \"$c\" >/dev/null 2>&1 && exec \"$c\" {subcommand}; done; "
            f"echo {missing}")


def parse_panel_accounts(text: str, panel: str) -> list[dict]:
    """The rows of ``<panel>ctl list-accounts``: username, main domain, bytes,
    site count. Listed as this panel's native kind -- the archive restores here
    directly, whichever panel it came from."""
    head = text.strip()[:64]
    if any(token in head for token in PANEL_MISSING.values()):
        raise MigrateError(
            "That server has no OPanel or BPanel CLI with list-accounts. Sign in to an "
            "OPanel or BPanel server that is up to date.")
    rows = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4 or not ACCOUNT_RE.fullmatch(parts[0]):
            continue
        user, domain, size, sites = parts[:4]
        note = f"{sites} sites" if sites.isdigit() and int(sites) != 1 else ""
        rows.append(_row(NATIVE_KIND, user, domain.strip().lower(),
                         int(size) if size.isdigit() else 0, note))
    return rows


def list_accounts(client: paramiko.SSHClient, panel: str) -> list[dict]:
    if panel == "cpanel":
        return parse_cpanel_accounts(_must(client, _CPANEL_LIST, LIST_TIMEOUT, "Listing the accounts"))
    if panel == "directadmin":
        return parse_directadmin_accounts(_must(client, _DA_LIST, LIST_TIMEOUT, "Listing the accounts"))
    if panel == "fastpanel":
        return parse_fastpanel_accounts(_must(client, _FASTPANEL_LIST, LIST_TIMEOUT, "Listing the accounts"))
    if panel in NATIVE_PANELS:
        return parse_panel_accounts(
            _must(client, _panelctl_cmd(panel, "list-accounts"), LIST_TIMEOUT, "Listing the accounts"), panel)
    raise ValueError(f"Unknown panel: {panel}")


# --- Packing one account --------------------------------------------------------------------------

def _work_folder(client) -> str:
    folder = _must(client, "umask 077; mktemp -d /home/opanel-migrate.XXXXXXXXXX", LIST_TIMEOUT,
                   "Making a work folder").strip().splitlines()[-1:]
    folder = folder[0].strip() if folder else ""
    if not WORK_RE.fullmatch(folder):
        raise MigrateError(f"Unexpected work folder on the other server: {folder!r}")
    return folder


def _remove_work_folder(client, folder: str) -> None:
    if WORK_RE.fullmatch(folder or ""):
        try:
            _exec(client, f"rm -rf -- {shlex.quote(folder)}", LIST_TIMEOUT)
        except Exception:  # noqa: BLE001 - best effort; the folder is root's and private
            pass


def _archives(client, folder: str) -> list[tuple[str, int]]:
    out = _must(client, f"find {shlex.quote(folder)} -maxdepth 1 -type f -name '*.tar*' -printf '%f\\t%s\\n'",
                LIST_TIMEOUT, "Looking for the backup")
    found = []
    for line in out.splitlines():
        name, _, size = line.partition("\t")
        if name and "/" not in name and size.isdigit():
            found.append((name, int(size)))
    return found


def _pack_cpanel(client, account: str, folder: str) -> str:
    log = shlex.quote(posixpath.join(folder, "pkgacct.log"))
    command = (f"/usr/local/cpanel/scripts/pkgacct {shlex.quote(account)} {shlex.quote(folder)} "
               f"</dev/null >{log} 2>&1 || {{ tail -n 5 {log} >&2; exit 1; }}")
    _must(client, command, PACK_TIMEOUT, f"pkgacct {account}")
    for name, _size in _archives(client, folder):
        if name.startswith(f"cpmove-{account}.tar"):
            return name
    raise MigrateError(f"pkgacct finished but left no cpmove-{account} archive")


def _da_admin(client) -> str:
    out = _must(client, f"grep -l '^usertype=admin' {DA_USERS}/*/user.conf 2>/dev/null | head -n 1",
                LIST_TIMEOUT, "Finding the DirectAdmin admin")
    admin = Path(out.strip()).parent.name if out.strip() else ""
    if not ACCOUNT_RE.fullmatch(admin):
        raise MigrateError("No DirectAdmin admin account was found on that server")
    return admin


def _da_conf_get(client, key: str) -> Optional[str]:
    """The value of ``key`` in directadmin.conf, or None when the key is absent."""
    out = _must(
        client,
        f"if grep -q '^{key}=' {DA_CONF} 2>/dev/null; then "
        f"grep -m1 '^{key}=' {DA_CONF} | cut -d= -f2-; else echo __ABSENT__; fi",
        LIST_TIMEOUT, "Reading the DirectAdmin config")
    out = out.strip()
    return None if out == "__ABSENT__" else out


def _da_conf_set(client, key: str, value: str) -> None:
    """Set ``key=value`` in directadmin.conf, replacing or appending the line."""
    _must(
        client,
        f"if grep -q '^{key}=' {DA_CONF}; then sed -i 's/^{key}=.*/{key}={value}/' {DA_CONF}; "
        f"else printf '%s\\n' '{key}={value}' >> {DA_CONF}; fi",
        LIST_TIMEOUT, "Adjusting the DirectAdmin config")


def _da_conf_unset(client, key: str) -> None:
    """Remove any ``key=`` line from directadmin.conf (back to DA's default)."""
    _must(client, f"sed -i '/^{key}=/d' {DA_CONF}", LIST_TIMEOUT, "Restoring the DirectAdmin config")


def _pack_directadmin(client, account: str, folder: str, on_status: StatusFn) -> str:
    admin = _da_admin(client)
    _must(client, f"chown {shlex.quote(admin)}: {shlex.quote(folder)} && chmod 0700 {shlex.quote(folder)}",
          LIST_TIMEOUT, "Preparing the work folder")
    # DirectAdmin runs each account's backup under that account's own uid when
    # strict_backup_permissions=1 (the default): the database dump and the
    # compressed archive are written as the account user, so they count against
    # *its* disk quota. An account whose real data is about as large as its
    # quota -- e.g. an 8 GB database under an 8 GB quota -- then overflows
    # mid-backup. tar reports "Wrote only N of M bytes" and gzip "Disk quota
    # exceeded", and DA is left with a 0-byte archive even though the server has
    # plenty of free disk (quota is per-uid, not per-filesystem). We hold root
    # here, so turn the option off for the duration: the backup is then written
    # by the admin/diradmin user, which is quota-exempt, and the option is put
    # back exactly as it was. Files keep their own uid/gid inside the archive
    # either way -- only the process doing the writing changes.
    prev_strict = _da_conf_get(client, "strict_backup_permissions")
    if prev_strict != "0":
        _da_conf_set(client, "strict_backup_permissions", "0")
    try:
        return _run_da_backup(client, account, admin, folder, on_status)
    finally:
        if prev_strict != "0":
            if prev_strict is None:
                _da_conf_unset(client, "strict_backup_permissions")
            else:
                _da_conf_set(client, "strict_backup_permissions", prev_strict)


def _run_da_backup(client, account: str, admin: str, folder: str, on_status: StatusFn) -> str:
    # DirectAdmin's own "Admin Backup" of one account, to a local folder.
    #
    # `what=select` means "back up the selected data categories", so every
    # category has to be named with an option* field. Without them DirectAdmin
    # writes a metadata-only archive (user.conf + history, no domains, no
    # databases, no email) - which then restores as an empty account. option0
    # (%30) is the domains directory, i.e. the actual website files. option13
    # (trash) is deliberately left out.
    task = (
        "action=backup&when=now&where=local"
        f"&local%5Fpath={folder.replace('/', '%2F')}&owner={admin}"
        f"&type=admin&value=multiple&what=select&select%30={account}"
        "&option%30=domain&option1=subdomain&option2=email&option3=forwarder"
        "&option4=autoresponder&option5=vacation&option6=list&option7=emailsettings"
        "&option8=ftp&option9=ftpsettings&option10=database&option11=database%5Fdata"
        "&option12=email%5Fdata"
    )
    quoted = shlex.quote(task)
    # Submit through DirectAdmin's task queue and run dataskq. The newer
    # `directadmin taskq --run <task>` subcommand does NOT exist on older DA
    # (seen on 1.62.x): it prints "Invalid option: --run" yet still exits 0, so
    # `_must` reads success while nothing was queued and the wait below times
    # out after hours. Appending to task.queue and running dataskq is the
    # long-standing mechanism and works on every DA version.
    command = (
        f"echo {quoted} >> /usr/local/directadmin/data/task.queue "
        "&& /usr/local/directadmin/dataskq"
    )
    out = _must(client, command, PACK_TIMEOUT, f"DirectAdmin backup of {account}")
    # Old DA accepts an unknown argument, prints "Invalid option", and still
    # exits 0 - so a command can "succeed" while doing nothing. Treat that (and
    # a DirectAdmin usage dump) as a failure rather than waiting for an archive
    # that will never appear.
    if re.search(r"invalid option|unknown option|^usage:", out, re.IGNORECASE | re.MULTILINE):
        line = next((l.strip() for l in out.splitlines() if l.strip()), "")
        raise MigrateError(
            f"DirectAdmin rejected the backup command for {account} (likely an old DA version): {line[:200]}")
    # dataskq normally runs the backup synchronously, so the archive is already
    # in place; when DirectAdmin's own cron grabbed the task first, wait for it
    # to appear and settle. Give up once it makes no progress for PACK_STALL_GRACE
    # instead of sitting here for PACK_TIMEOUT.
    deadline = time.monotonic() + PACK_TIMEOUT
    last: dict[str, int] = {}
    steady = 0
    last_progress = time.monotonic()
    while time.monotonic() < deadline:
        current = {name: size for name, size in _archives(client, folder) if f".{account}.tar" in name}
        if current and sum(current.values()) != sum(last.values()):
            last_progress = time.monotonic()  # appearing or growing == progress
        if current and current == last:
            steady += 1
            if steady >= 2:
                archive = sorted(current)[0]
                _verify_da_backup_full(client, folder, archive, account)
                return archive
        else:
            steady = 0
        if time.monotonic() - last_progress > PACK_STALL_GRACE:
            raise MigrateError(
                f"DirectAdmin produced no backup of {account} after {PACK_STALL_GRACE // 60} min with no "
                "progress - the admin backup task likely failed (old DA version, or a backup error on that "
                "server). Check the DirectAdmin task and backup logs.")
        last = current
        if on_status:
            on_status(f"Waiting for DirectAdmin to back up {account}" if not current
                      else f"Backing up {account}")
        time.sleep(10)
    raise MigrateError(f"DirectAdmin did not write a backup of {account}")


def _verify_da_backup_full(client, folder: str, archive: str, account: str) -> None:
    """Fail if DirectAdmin wrote only the account metadata and none of its data.

    `what=select` with no data categories yields a ~20 KB archive of backup/
    (user.conf + history) that restores as an empty account. A real backup also
    carries the domains' files and the mailboxes, so look for one of those.
    """
    path = shlex.quote(posixpath.join(folder, archive))
    # Decompress by extension, list entries, and stop at the first data path
    # (grep -m1 closes the pipe, so tar is not read to the end).
    command = (
        f"f={path}; case \"$f\" in "
        "*.zst) D='zstd -dc' ;; *.gz|*.tgz) D='gzip -dc' ;; "
        "*.bz2|*.tbz2) D='bzip2 -dc' ;; *.xz|*.txz) D='xz -dc' ;; *) D='cat' ;; esac; "
        "$D \"$f\" 2>/dev/null | tar -tf - 2>/dev/null "
        "| grep -m1 -E '/public_html|/private_html|/email/data|^domains/|/domains/' || true"
    )
    out = _must(client, command, LIST_TIMEOUT, f"Checking the backup of {account}")
    if not out.strip():
        raise MigrateError(
            f"DirectAdmin wrote only a metadata backup of {account} (no website files or mail) - it would "
            "restore as an empty account. The DirectAdmin backup likely failed while packing (the account's "
            "disk quota exceeded while writing the archive, or an old DA version). Check the DirectAdmin "
            "backup logs.")


# --- FastPanel ------------------------------------------------------------------------------------
# FastPanel 2 keeps each account's sites in /var/www/<user>/data/www/<domain>
# and their nginx configs in /etc/nginx/fastpanel2-sites/<user>/<domain>.conf.
# Its own backups split files and databases, so the account is packed here, in
# the DirectAdmin layout the importer reads (services/fastpanel_import.py).

_FASTPANEL_LIST = (
    "[ -d /usr/local/fastpanel2 ] || [ -d /etc/nginx/fastpanel2-sites ] || { echo NOT_FASTPANEL; exit 0; }; "
    "for home in /var/www/*/; do u=$(basename \"$home\"); [ -d \"$home/data/www\" ] || continue; "
    "id -u \"$u\" >/dev/null 2>&1 || continue; "
    "sites=$(find \"$home/data/www\" -mindepth 1 -maxdepth 1 -type d -printf '%f,' 2>/dev/null); "
    "size=$(timeout 20 du -sb \"$home/data\" 2>/dev/null | cut -f1); "
    "printf '%s\\t%s\\t%s\\n' \"$u\" \"${sites%,}\" \"${size:-0}\"; done"
)


def parse_fastpanel_accounts(text: str) -> list[dict]:
    if text.strip().startswith("NOT_FASTPANEL"):
        raise MigrateError("That server has no FastPanel (/usr/local/fastpanel2 is missing)")
    rows = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or not ACCOUNT_RE.fullmatch(parts[0]):
            continue
        sites = [site for site in parts[1].split(",") if DOMAIN_RE.fullmatch(site.lower())]
        if not sites:
            continue
        size = int(parts[2]) if parts[2].isdigit() else 0
        rows.append(_row("fastpanel", parts[0], sites[0].lower(), size,
                         f"{len(sites)} site(s)" if len(sites) > 1 else ""))
    return rows


# Run as root on the FastPanel server with U (the account) and W (the work
# folder) set. Prints the archive's name on its last line.
_FASTPANEL_PACK = r"""
set -eu
H="/var/www/$U"; P="$W/pack"
[ -d "$H/data/www" ] || { echo "no sites for $U" >&2; exit 1; }
mkdir -p "$P/backup" "$P/mysql" "$P/opanel"
printf 'username=%s\nemail=\n' "$U" > "$P/backup/user.conf"
: > "$P/backup/domains.list"; : > "$P/opanel/aliases.tsv"
transforms=(); paths=()
for d in "$H"/data/www/*/; do
  dom=$(basename "$d")
  printf '%s' "$dom" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' || continue
  echo "$dom" >> "$P/backup/domains.list"
  transforms+=("--transform=s#^var/www/$U/data/www/${dom//./\\.}#domains/$dom/public_html#")
  paths+=("var/www/$U/data/www/$dom")
  conf="/etc/nginx/fastpanel2-sites/$U/$dom.conf"
  [ -f "$conf" ] || continue
  names=$(grep -hE '^\s*server_name\s' "$conf" | head -n 1 | sed -E 's/^\s*server_name\s+//; s/;.*$//')
  printf '%s\t%s\n' "$dom" "$names" >> "$P/opanel/aliases.tsv"
  # FastPanel writes the paths in quotes: ssl_certificate "/var/www/httpd-cert/<site>.crt";
  crt=$(grep -hE '^\s*ssl_certificate\s' "$conf" | head -n 1 | awk '{print $2}' | tr -d "\";'")
  key=$(grep -hE '^\s*ssl_certificate_key\s' "$conf" | head -n 1 | awk '{print $2}' | tr -d "\";'")
  if [ -n "$crt" ] && [ -n "$key" ] && [ -f "$crt" ] && [ -f "$key" ]; then
    mkdir -p "$P/backup/$dom"; cp "$crt" "$P/backup/$dom/domain.cert"; cp "$key" "$P/backup/$dom/domain.key"
  fi
done
[ ${#paths[@]} -gt 0 ] || { echo "no sites for $U" >&2; exit 1; }
# The databases: those the sites' configs name, and those named after the account.
mysql_ok=1; mysql -NBe 'SELECT 1' >/dev/null 2>&1 || mysql_ok=0
if [ "$mysql_ok" = 1 ]; then
  {
    find "$H/data/www" -maxdepth 4 -name wp-config.php -type f -exec grep -hoE "define\(\s*['\"]DB_NAME['\"]\s*,\s*['\"][A-Za-z0-9_]+" {} + 2>/dev/null | sed -E "s/.*['\"]//"
    find "$H/data/www" -maxdepth 4 -name .env -type f -exec grep -hoE '^DB_DATABASE=["'"'"']?[A-Za-z0-9_]+' {} + 2>/dev/null | sed -E "s/^DB_DATABASE=[\"']?//"
    mysql -NBe 'SHOW DATABASES' | grep -E "^${U}(_|$)" || true
  } | sort -u | while read -r db; do
    printf '%s' "$db" | grep -Eq '^[A-Za-z0-9_]{1,64}$' || continue
    mysql -NBe 'SHOW DATABASES' | grep -qx "$db" || continue
    mysqldump --single-transaction --quick --routines --events --triggers "$db" > "$P/mysql/$db.sql"
  done
else
  echo "MySQL could not be read as root: the account is packed without its databases" >&2
fi
# The sites are live: tar exits 1 when a file changes or goes while it is read
# (a cache, an upload). The archive is still whole; only 2 and up are failures.
rc=0
tar -C / --warning=no-file-changed --warning=no-file-removed -czf "$W/fastpanel-$U.tar.gz" \
  "${transforms[@]}" "${paths[@]}" -C "$P" backup mysql opanel || rc=$?
[ "$rc" -le 1 ] || exit "$rc"
echo "fastpanel-$U.tar.gz"
"""


def _pack_fastpanel(client, account: str, folder: str) -> str:
    command = f"U={shlex.quote(account)} W={shlex.quote(folder)} bash -c {shlex.quote(_FASTPANEL_PACK)}"
    out = _must(client, command, PACK_TIMEOUT, f"Packing {account}")
    name = (out.strip().splitlines() or [""])[-1].strip()
    if name != f"fastpanel-{account}.tar.gz":
        raise MigrateError(f"Packing {account} on the FastPanel server left no archive")
    return name


def _remove_native_archive(client, path: str) -> None:
    """Delete the archive backup-account just made, so the migration leaves no
    fresh copy behind. Only ever an absolute .tar.gz path; best effort."""
    if NATIVE_ARCHIVE_RE.fullmatch(path or ""):
        try:
            _exec(client, f"rm -f -- {shlex.quote(path)}", LIST_TIMEOUT)
        except Exception:  # noqa: BLE001 - the source still holds it; not fatal
            pass


def _pack_and_fetch_native(client, panel: str, account: str,
                           destination_for: Callable[[str], Path],
                           ensure_room: Callable[[Path, int, str], None],
                           on_status: StatusFn, on_progress: ProgressFn) -> str:
    """An OPanel/BPanel account: its own panel packs it into a native archive
    (backup-account prints the path), which comes down and is restored here."""
    if on_status:
        on_status(f"Backing up {account} on the other server")
    out = _must(client, _panelctl_cmd(panel, f"backup-account {shlex.quote(account)}"),
                PACK_TIMEOUT, f"Backing up {account}")
    path = (out.strip().splitlines() or [""])[-1].strip()
    if PANEL_MISSING[panel] in path or not NATIVE_ARCHIVE_RE.fullmatch(path):
        raise MigrateError(
            f"Backing up {account} on the other server left no archive"
            f"{f' ({path[:200]})' if path else ''}")
    name = posixpath.basename(path)
    destination = destination_for(name)
    partial = destination.with_name(destination.name + ".part")
    sftp = client.open_sftp()
    try:
        total = sftp.stat(path).st_size or 0
        ensure_room(destination.parent, total, name)
        if on_status:
            on_status(f"Downloading {name}")
        sftp.get(path, str(partial), callback=(lambda done, of: on_progress(done, of)) if on_progress else None)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    finally:
        sftp.close()
    os.replace(partial, destination)
    _remove_native_archive(client, path)
    return str(destination)


def pack_and_fetch(client: paramiko.SSHClient, panel: str, account: str,
                   destination_for: Callable[[str], Path], ensure_room: Callable[[Path, int, str], None],
                   on_status: StatusFn = None, on_progress: ProgressFn = None) -> str:
    """Have the other server back up ``account``, download it, clean up there.

    ``destination_for(name)`` gives the local file for the archive's name.
    Returns the local path of the downloaded archive.
    """
    check_account(account)
    if panel in NATIVE_PANELS:
        return _pack_and_fetch_native(client, panel, account, destination_for, ensure_room, on_status, on_progress)
    folder = _work_folder(client)
    try:
        if on_status:
            on_status(f"Packing {account} on the other server")
        if panel == "cpanel":
            name = _pack_cpanel(client, account, folder)
        elif panel == "directadmin":
            name = _pack_directadmin(client, account, folder, on_status)
        elif panel == "fastpanel":
            name = _pack_fastpanel(client, account, folder)
        else:
            raise ValueError(f"Unknown panel: {panel}")
        destination = destination_for(name)
        partial = destination.with_name(destination.name + ".part")
        remote = posixpath.join(folder, name)
        sftp = client.open_sftp()
        try:
            total = sftp.stat(remote).st_size or 0
            ensure_room(destination.parent, total, name)
            if on_status:
                on_status(f"Downloading {name}")
            sftp.get(remote, str(partial), callback=(lambda done, of: on_progress(done, of)) if on_progress else None)
        except BaseException:
            partial.unlink(missing_ok=True)
            raise
        finally:
            sftp.close()
        os.replace(partial, destination)
        return str(destination)
    finally:
        _remove_work_folder(client, folder)
