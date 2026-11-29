"""The DirectAdmin Import and cPanel Import addons (2026-10-18).

A cPanel archive is laid out the way a DirectAdmin one is and imported by the
same importer; a cPanel or DirectAdmin server can be signed in to as root to
pack the accounts picked. DirectAdmin import was part of the panel before: a
server that used it has the addon turned on, once.
"""
import io
import json
import re
import shutil
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import maintenance
from app.core.config import settings
from app.models.entities import Base, DatabaseAccount, User, Website, WebsiteAlias
from app.schemas.schemas import RestoreRunIn
from app.services import addons, cpanel_import, da_import, mariadb, migrate_ssh, openlitespeed, restore_sources, site_users, waf

ADMIN = SimpleNamespace(id=1, role="admin")

KEY = "-----BEGIN PRIVATE KEY-----\nMIIkey\n-----END PRIVATE KEY-----"
CERT = "-----BEGIN CERTIFICATE-----\nMIIleaf\n-----END CERTIFICATE-----"
CHAIN = "-----BEGIN CERTIFICATE-----\nMIIca\n-----END CERTIFICATE-----"


def _addons(monkeypatch, **on):
    monkeypatch.setattr(restore_sources.addons, "is_enabled", lambda addon_id: bool(on.get(addon_id)))


# --- names ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, kind, account", [
    ("cpmove-bob.tar.gz", "cpanel", "bob"),
    ("backup-10.18.2026_01-02-03_carol.tar.gz", "cpanel", "carol"),
    ("user.admin.alice.tar.zst", "directadmin", "alice"),
    ("alice-monday.tar.gz", "opanel", "alice"),
    ("backup-carol.tar.bz2", "directadmin", "carol"),
])
def test_each_kind_is_known_by_its_name(name, kind, account):
    assert restore_sources.archive_kind(name) == kind
    assert restore_sources.account_of(kind, name) == account


# --- off means off -------------------------------------------------------------------------------

def test_with_the_addons_off_their_archives_are_listed_but_not_restored(monkeypatch):
    _addons(monkeypatch)
    monkeypatch.setattr(restore_sources, "list_local", lambda: [
        {"ref": "/x/cpmove-bob.tar.gz", "kind": "cpanel", "filename": "cpmove-bob.tar.gz"},
        {"ref": "/x/user.admin.al.tar.zst", "kind": "directadmin", "filename": "user.admin.al.tar.zst"},
        {"ref": "/x/al-monday.tar.gz", "kind": "opanel", "filename": "al-monday.tar.gz"},
    ])
    rows = {row["kind"]: row for row in restore_sources.list_source(restore_sources.Source("local"))}
    assert rows["cpanel"]["valid"] is False and "cPanel Import addon" in rows["cpanel"]["error"]
    assert rows["directadmin"]["valid"] is False and "DirectAdmin Import addon" in rows["directadmin"]["error"]
    assert "valid" not in rows["opanel"]
    with pytest.raises(ValueError, match="cPanel Import addon"):
        restore_sources.check_ref(restore_sources.Source("local"), "cpanel", "cpmove-bob.tar.gz")


def test_with_the_addons_off_the_old_endpoints_and_the_ssh_source_answer_403(monkeypatch):
    _addons(monkeypatch)
    with pytest.raises(HTTPException) as exc:
        maintenance.list_da_backups(current_user=ADMIN)
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        maintenance._restore_source(RestoreRunIn(
            source="ssh", remote={"protocol": "ssh", "host": "cp.example.com", "password": "pw", "panel": "cpanel"},
            items=[{"kind": "cpanel", "ref": "bob"}]), db=None)
    assert exc.value.status_code == 403


def test_an_ssh_restore_is_queued_with_the_password_in_memory_only(monkeypatch):
    _addons(monkeypatch, cpanel=True)
    submitted, recorded = [], []
    monkeypatch.setattr(maintenance._backup_job_executor, "submit", lambda fn, *args: submitted.append(args))
    monkeypatch.setattr(maintenance, "log_action", lambda *a, **k: None)
    monkeypatch.setattr(maintenance, "_backup_jobs", {})
    monkeypatch.setattr(maintenance, "_da_import_jobs", {})
    monkeypatch.setattr(maintenance.restore_jobs, "create", lambda db, **kw: recorded.append(kw) or SimpleNamespace(id=1))
    payload = RestoreRunIn(source="ssh", remote={"protocol": "ssh", "host": "cp.example.com", "password": "r00t-pw",
                                                 "panel": "cpanel"},
                           items=[{"kind": "cpanel", "ref": "bob"}])
    maintenance.run_restore(payload, request=None, db=None, current_user=ADMIN)
    source, items = submitted[0][2], submitted[0][3]
    assert source.kind == "ssh" and source.remote.username == "root" and source.remote.panel == "cpanel"
    assert items == [{"kind": "cpanel", "ref": "bob"}]
    assert "r00t-pw" not in repr(recorded) and recorded[0]["label"] == "cPanel server root@cp.example.com:22"
    # A pick is an account name, never a path or a command.
    for bad in ("../etc", "bob;reboot", "Bob"):
        with pytest.raises(ValueError):
            restore_sources.check_ref(source, "cpanel", bad)
    with pytest.raises(ValueError):
        restore_sources.check_ref(source, "directadmin", "bob")


# --- the userdata files --------------------------------------------------------------------------

def test_cpanels_userdata_is_read():
    data = cpanel_import.parse_userdata(
        "---\naddon_domains:\n  shop.test: shop.bob.test\ncp_php_magic_include_path.conf: 0\n"
        "main_domain: bob.test\nparked_domains:\n  - bob.net\nsub_domains:\n  - shop.bob.test\n  - blog.bob.test\n"
        "documentroot: '/home/bob/public_html'\n")
    assert data["main_domain"] == "bob.test" and data["addon_domains"] == {"shop.test": "shop.bob.test"}
    assert data["parked_domains"] == ["bob.net"] and data["sub_domains"] == ["shop.bob.test", "blog.bob.test"]
    assert data["documentroot"] == "/home/bob/public_html"


# --- a whole cPanel account, through the DirectAdmin importer -----------------------------------

def _cpmove(tmp_path: Path) -> Path:
    files = {
        "cp/bob": "USER=bob\nCONTACTEMAIL=bob@mail.test\nDNS=bob.test\n",
        "userdata/main": ("---\naddon_domains:\n  shop.test: shop.bob.test\nmain_domain: bob.test\n"
                          "parked_domains:\n  - bob.net\nsub_domains:\n  - shop.bob.test\n  - blog.bob.test\n"),
        "userdata/bob.test": "documentroot: /home/bob/public_html\nhomedir: /home/bob\nphpversion: ea-php74\n",
        "userdata/shop.bob.test": "documentroot: /home/bob/public_html/shop.test\nhomedir: /home/bob\n",
        "userdata/blog.bob.test": "documentroot: /home/bob/public_html/blog\nhomedir: /home/bob\n",
        "homedir/public_html/index.php": "<?php echo 'main';",
        "homedir/public_html/wp-config.php": ("<?php define('DB_NAME', 'bob_wp'); define('DB_USER', 'bob_wp');"
                                              " define('DB_PASSWORD', 'site-db-pw'); define('DB_HOST', 'localhost');"),
        "homedir/public_html/shop.test/index.html": "shop",
        "homedir/public_html/blog/index.php": "<?php echo 'blog';",
        "homedir/mail/bob.test/info/cur/1": "mail",
        "mysql/bob_wp.sql": "CREATE TABLE t (id int);",
        "mysql/bob_wp.create": "CREATE DATABASE bob_wp;",
        "mysql/roundcube.sql": "-- cPanel's own",
        "apache_tls/bob.test": "\n".join([KEY, CERT, CHAIN]),
        "cron/bob": "MAILTO=\"\"\n*/5 * * * * php /home/bob/public_html/cron.php\n",
    }
    archive = tmp_path / "cpmove-bob.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"cpmove-bob/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return archive


def test_a_cpanel_account_comes_over_whole(tmp_path, monkeypatch):
    folder = tmp_path / "cpanel"
    folder.mkdir()
    archive = _cpmove(folder)
    monkeypatch.setattr(settings, "cpanel_backup_dir", str(folder))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()

    copied, created, imported, certs, vhosts = {}, [], [], [], []
    monkeypatch.setattr(site_users, "ensure_panel_user", lambda username, password: username)
    monkeypatch.setattr(site_users, "site_root_for_panel_user", lambda user, domain: f"/home/{user}/{domain}")
    monkeypatch.setattr(site_users, "ensure_site_runtime", lambda *a, **k: None)
    monkeypatch.setattr(site_users, "ensure_document_root", lambda root, doc, user: Path(root) / doc)
    monkeypatch.setattr(site_users, "import_site_files", lambda root, doc, user, source: copied.__setitem__(
        Path(root).name, sorted(p.name for p in Path(source).iterdir())))
    monkeypatch.setattr(site_users, "fix_site_permissions", lambda *a, **k: None)
    monkeypatch.setattr(site_users, "site_lsphp_socket", lambda *a, **k: "/tmp/sock")
    monkeypatch.setattr(mariadb, "assert_db_user_available", lambda *a, **k: None)
    monkeypatch.setattr(mariadb, "create_database_credentials", lambda name, user, pw, **k: created.append((name, user, pw)))
    monkeypatch.setattr(mariadb, "import_database", lambda name, path: imported.append(name))
    monkeypatch.setattr(da_import, "_update_app_db_config", lambda *a, **k: [])
    monkeypatch.setattr(da_import, "_temporary_sql_file", lambda sql: Path(sql))
    monkeypatch.setattr(openlitespeed, "rewrite_vhost", lambda domain, *a, **k: vhosts.append((domain, k.get("aliases"))))
    monkeypatch.setattr(openlitespeed, "reload_service", lambda: None)
    monkeypatch.setattr(waf, "sync_website_rules", lambda *a, **k: SimpleNamespace(returncode=0))
    from app.services import ssl as ssl_service
    monkeypatch.setattr(ssl_service, "install_site_certificate", lambda domain, cert, key, ca: certs.append(
        (domain, cert.decode().strip(), key.decode().strip(), ca.decode().strip())) or {"cert": "c", "key": "k", "ca": "a"})
    monkeypatch.setattr(ssl_service, "certificate_expiry", lambda cert: None)
    import app.api.websites as websites_api
    monkeypatch.setattr(websites_api, "_rewrite_website_vhost", lambda website, **k: vhosts.append((website.domain, "aliases")))
    import socket
    monkeypatch.setattr(socket, "gethostbyname", lambda name: (_ for _ in ()).throw(socket.gaierror()))

    summary = cpanel_import.import_cpanel_backup(archive.name, db)

    # The main, addon and subdomain become websites; the addon's backing subdomain does not.
    assert sorted(summary["imported_domains"]) == ["blog.bob.test", "bob.test", "shop.test"]
    assert sorted(site.domain for site in db.query(Website)) == ["blog.bob.test", "bob.test", "shop.test"]
    assert db.query(User).filter_by(username="bob").one().email == "bob@mail.test"
    # Nested document roots were moved out of public_html before it was copied.
    assert copied["bob.test"] == ["index.php", "wp-config.php"]
    assert copied["shop.test"] == ["index.html"] and copied["blog.bob.test"] == ["index.php"]
    # The database, with the password the site already uses; cPanel's own is left.
    assert imported == ["bob_wp"] and created == [("bob_wp", "bob_wp", "site-db-pw")]
    assert db.query(DatabaseAccount).filter_by(db_name="bob_wp").one().website_id == \
        db.query(Website).filter_by(domain="bob.test").one().id
    # The certificate from apache_tls, split into key, certificate and chain.
    assert certs == [("bob.test", CERT, KEY, CHAIN)] and "bob.test" in summary["ssl_enabled_domains"]
    # The parked domain is an alias of the main website.
    alias = db.query(WebsiteAlias).one()
    assert alias.domain == "bob.net" and alias.website.domain == "bob.test" and summary["aliases"] == ["bob.net"]
    # What was not imported is said.
    warnings = " | ".join(summary["warnings"])
    assert "1 mailbox(es)" in warnings and "1 cron job(s)" in warnings and "PHP 7.4" in warnings
    assert (folder / "cpmove-bob-credentials.txt").is_file()


def test_a_cpanel_upload_lands_in_its_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cpanel_backup_dir", str(tmp_path))
    item = cpanel_import.save_backup("cpmove-bob.tar.gz", io.BytesIO(b"x"))
    assert Path(item["path"]).parent == tmp_path and item["filename"] == "cpmove-bob.tar.gz"
    with pytest.raises(ValueError):
        cpanel_import.save_backup("bob.tar.gz", io.BytesIO(b"x"))
    assert [row["filename"] for row in cpanel_import.list_backups()] == ["cpmove-bob.tar.gz"]
    with pytest.raises(FileNotFoundError):
        cpanel_import.resolve_path("../cpmove-bob.tar.gz")


# --- signing in to the other server ---------------------------------------------------------------

def test_cpanel_and_directadmin_account_lists_are_read():
    rows = migrate_ssh.parse_cpanel_accounts(json.dumps({"data": {"acct": [
        {"user": "bob", "domain": "Bob.test", "diskused": "1.5G", "suspended": 0},
        {"user": "bad user", "domain": "x.test"},
        {"user": "eve", "domain": "eve.test", "diskused": "none", "suspended": 1}]}}))
    assert [(r["account"], r["domain"], r["size"], r["note"]) for r in rows] == [
        ("bob", "bob.test", int(1.5 * 1024 ** 3), ""), ("eve", "eve.test", 0, "suspended")]
    assert migrate_ssh.parse_cpanel_accounts("TRUEUSERDOMAINS\nbob.test: bob\n")[0]["account"] == "bob"
    with pytest.raises(migrate_ssh.MigrateError):
        migrate_ssh.parse_cpanel_accounts("NOT_CPANEL")
    rows = migrate_ssh.parse_directadmin_accounts("al\tuser\tadmin\tal.test\tno\t120.5\nrs\treseller\tadmin\trs.test\tyes\t\n")
    assert [(r["account"], r["domain"], r["note"]) for r in rows] == [("al", "al.test", ""), ("rs", "rs.test", "reseller, suspended")]
    assert rows[0]["kind"] == "directadmin" and rows[0]["size"] == int(120.5 * 1024 ** 2)


def test_directadmin_list_skips_only_the_super_admin():
    # The DA super-admin (usertype=admin) owns the whole server and must never
    # be offered for import. Everything else is kept - including resellers and a
    # customer account that happens to be named like a system user ("ntp").
    text = (
        "admin\tadmin\tadmin\tsrv.test\tno\t0\n"
        "ntp\tuser\tadmin\tntp.test\tno\t0\n"
        "daydeogr\tuser\tadmin\tdaydeogr.test\tno\t50\n"
        "bigreseller\treseller\tadmin\trs.test\tno\t0\n"
    )
    rows = migrate_ssh.parse_directadmin_accounts(text)
    assert [r["account"] for r in rows] == ["ntp", "daydeogr", "bigreseller"]
    assert rows[2]["note"] == "reseller"


class _FakeServer:
    """What the other server answers, and what it was asked."""

    def __init__(self, panel, fail_pack=False, fail_verify=False, pack_output="", strict="1"):
        self.panel, self.fail_pack, self.commands, self.removed = panel, fail_pack, [], []
        self.fail_verify, self.pack_output = fail_verify, pack_output
        self.folder = "/home/opanel-migrate.Ab12Cd34Ef"
        # directadmin.conf state the pack reads and temporarily changes.
        self.conf = {} if strict is None else {"strict_backup_permissions": strict}
        self.strict_writes = []  # every value the pack wrote (None = line removed)

    def run(self, client, command, timeout):
        self.commands.append(command)
        if "directadmin.conf" in command:
            key = "strict_backup_permissions"
            if "cut -d=" in command:  # read
                v = self.conf.get(key)
                return 0, (("__ABSENT__" if v is None else v) + "\n"), ""
            if command.strip().startswith("sed -i '/^"):  # unset
                self.conf.pop(key, None)
                self.strict_writes.append(None)
                return 0, "", ""
            m = re.search(rf"{key}=(\w+)", command)  # set
            self.conf[key] = m.group(1) if m else ""
            self.strict_writes.append(self.conf[key])
            return 0, "", ""
        if command.startswith("umask 077; mktemp"):
            return 0, self.folder + "\n", ""
        if command.startswith("rm -rf -- "):
            self.removed.append(command)
            return 0, "", ""
        if "tar -tf -" in command and "grep -m1" in command:
            # _verify_da_backup_full: empty = metadata only; a path = real data.
            return 0, ("" if self.fail_verify else "domains/bob.com/public_html/index.php\n"), ""
        if "pkgacct" in command or "taskq" in command:
            if self.fail_pack:
                return 1, "", "pkgacct: no such user"
            return 0, self.pack_output, ""
        if command.startswith("grep -l '^usertype=admin'"):
            return 0, "/usr/local/directadmin/data/users/admin/user.conf\n", ""
        if command.startswith("chown"):
            return 0, "", ""
        if command.startswith("U="):
            # FastPanel: the account packed by the panel's own script.
            return (1, "", "no sites for bob") if self.fail_pack else (0, "fastpanel-bob.tar.gz\n", "")
        if command.startswith("find "):
            name = "cpmove-bob.tar.gz" if self.panel == "cpanel" else "user.admin.bob.tar.zst"
            return 0, f"{name}\t1234\n", ""
        raise AssertionError(command)

    def open_sftp(self):
        server = self

        class Sftp:
            def stat(self, path):
                return SimpleNamespace(st_size=1234)

            def get(self, remote, local, callback=None):
                server.downloaded = remote
                Path(local).write_bytes(b"archive")
                if callback:
                    callback(1234, 1234)

            def close(self):
                pass

        return Sftp()


@pytest.mark.parametrize("panel, name", [("cpanel", "cpmove-bob.tar.gz"), ("directadmin", "user.admin.bob.tar.zst"),
                                         ("fastpanel", "fastpanel-bob.tar.gz")])
def test_an_account_is_packed_there_downloaded_and_the_folder_removed(tmp_path, monkeypatch, panel, name):
    server = _FakeServer(panel)
    monkeypatch.setattr(migrate_ssh, "_exec", server.run)
    monkeypatch.setattr(migrate_ssh.time, "sleep", lambda s: None)
    got = migrate_ssh.pack_and_fetch(server, panel, "bob", lambda n: tmp_path / n, lambda *a: None)
    assert Path(got) == tmp_path / name and Path(got).read_bytes() == b"archive"
    assert server.downloaded == f"{server.folder}/{name}"
    assert server.removed == [f"rm -rf -- {server.folder}"]
    if panel == "fastpanel":
        pack = next(c for c in server.commands if c.startswith("U="))
        assert pack.startswith(f"U=bob W={server.folder} bash -c ")
        return
    pack = next(c for c in server.commands if "pkgacct" in c or "taskq" in c)
    if panel == "cpanel":
        assert pack.startswith(f"/usr/local/cpanel/scripts/pkgacct bob {server.folder} ")
    else:
        assert "select%30=bob" in pack and "owner=admin" in pack and "local%5Fpath=%2Fhome%2Fopanel-migrate.Ab12Cd34Ef" in pack
        # Full backup: the data categories must be selected or DA writes a
        # metadata-only archive. option0 (%30) is the domains/website files.
        assert "option%30=domain" in pack and "database%5Fdata" in pack and "email%5Fdata" in pack
        # The reliable path on every DA version: task.queue + dataskq, never the
        # `taskq --run` subcommand that old DA accepts but does not execute.
        assert "task.queue" in pack and "dataskq" in pack and "taskq --run" not in pack


def test_directadmin_metadata_only_backup_is_rejected(tmp_path, monkeypatch):
    # A backup whose archive carries only backup/ metadata (no domains/mail)
    # would restore as an empty account; the pack must refuse it, not succeed.
    server = _FakeServer("directadmin", fail_verify=True)
    monkeypatch.setattr(migrate_ssh, "_exec", server.run)
    monkeypatch.setattr(migrate_ssh.time, "sleep", lambda s: None)
    with pytest.raises(migrate_ssh.MigrateError, match="metadata backup"):
        migrate_ssh.pack_and_fetch(server, "directadmin", "bob", lambda n: tmp_path / n, lambda *a: None)
    assert server.removed  # work folder still cleaned up


@pytest.mark.parametrize("strict, expected_writes, restored", [
    ("1", ["0", "1"], "1"),        # default on: turned off, then put back to 1
    (None, ["0", None], None),     # absent: turned off, then the line removed again
    ("0", [], "0"),                # already off: left untouched, nothing written
])
def test_directadmin_backup_runs_with_strict_permissions_off(tmp_path, monkeypatch, strict, expected_writes, restored):
    # A large account's backup is written as its own user under
    # strict_backup_permissions=1 and overflows the account quota. The pack holds
    # root, so it flips the option off for the backup and restores it exactly.
    server = _FakeServer("directadmin", strict=strict)
    monkeypatch.setattr(migrate_ssh, "_exec", server.run)
    monkeypatch.setattr(migrate_ssh.time, "sleep", lambda s: None)
    migrate_ssh.pack_and_fetch(server, "directadmin", "bob", lambda n: tmp_path / n, lambda *a: None)
    assert server.strict_writes == expected_writes
    assert server.conf.get("strict_backup_permissions") == restored


def test_directadmin_strict_permissions_restored_even_when_backup_fails(tmp_path, monkeypatch):
    # The option must be put back even if the backup is rejected mid-way.
    server = _FakeServer("directadmin", fail_verify=True)
    monkeypatch.setattr(migrate_ssh, "_exec", server.run)
    monkeypatch.setattr(migrate_ssh.time, "sleep", lambda s: None)
    with pytest.raises(migrate_ssh.MigrateError):
        migrate_ssh.pack_and_fetch(server, "directadmin", "bob", lambda n: tmp_path / n, lambda *a: None)
    assert server.strict_writes == ["0", "1"]  # turned off, then restored
    assert server.conf.get("strict_backup_permissions") == "1"


def test_directadmin_invalid_option_is_caught_despite_exit_zero(tmp_path, monkeypatch):
    # Old DA prints "Invalid option" but exits 0; the pack must treat that as a
    # failure instead of waiting for an archive that never appears.
    server = _FakeServer("directadmin", pack_output="Invalid option: --run\n")
    monkeypatch.setattr(migrate_ssh, "_exec", server.run)
    monkeypatch.setattr(migrate_ssh.time, "sleep", lambda s: None)
    with pytest.raises(migrate_ssh.MigrateError, match="rejected the backup"):
        migrate_ssh.pack_and_fetch(server, "directadmin", "bob", lambda n: tmp_path / n, lambda *a: None)


def test_a_failed_pack_still_removes_the_folder_there(tmp_path, monkeypatch):
    server = _FakeServer("cpanel", fail_pack=True)
    monkeypatch.setattr(migrate_ssh, "_exec", server.run)
    with pytest.raises(migrate_ssh.MigrateError, match="no such user"):
        migrate_ssh.pack_and_fetch(server, "cpanel", "bob", lambda n: tmp_path / n, lambda *a: None)
    assert server.removed and not list(tmp_path.iterdir())
    with pytest.raises(ValueError):
        migrate_ssh.pack_and_fetch(server, "cpanel", "bob; reboot", lambda n: tmp_path / n, lambda *a: None)


# --- DirectAdmin import was in the panel before -------------------------------------------------

def test_a_server_that_imported_from_directadmin_keeps_it_on_once(tmp_path, monkeypatch):
    monkeypatch.setattr(addons, "STATE_FILE", tmp_path / "addons.json")
    da_dir = tmp_path / "da"
    da_dir.mkdir()
    monkeypatch.setattr(settings, "da_backup_dir", str(da_dir))
    monkeypatch.setattr(addons, "_directadmin_import_was_used", lambda: any(da_dir.iterdir()))
    (da_dir / "user.admin.al-credentials.txt").write_text("x")
    assert addons.is_enabled("directadmin") is True
    assert json.loads((tmp_path / "addons.json").read_text())["directadmin"]["installed"] is True
    # The admin turns it off: that stands.
    addons.uninstall("directadmin")
    assert addons.is_enabled("directadmin") is False


def test_a_fresh_server_starts_with_directadmin_import_off(tmp_path, monkeypatch):
    monkeypatch.setattr(addons, "STATE_FILE", tmp_path / "addons.json")
    monkeypatch.setattr(addons, "_directadmin_import_was_used", lambda: False)
    assert addons.is_enabled("directadmin") is False
    assert addons.is_enabled("cpanel") is False
    assert json.loads((tmp_path / "addons.json").read_text())["directadmin"] == {"installed": False, "running": False}


def test_the_cpanel_staging_folder_is_one_the_helper_copies_from():
    """site-import-copy refuses a source outside /tmp/opanel-da-import-*: the
    first cPanel import on .41 stopped there."""
    helper = (Path(__file__).resolve().parents[3] / "installer" / "files" / "opanel-helper.sh").read_text(encoding="utf-8")
    assert "/tmp/opanel-da-import-*) ;;" in helper
    assert ("/tmp/" + cpanel_import.STAGE_PREFIX).startswith("/tmp/opanel-da-import-")



# --- each page its own kind (operator, 2026-10-18) -------------------------------------------------

def test_backup_and_restore_lists_only_the_panels_own_backups(monkeypatch):
    _addons(monkeypatch, directadmin=True, cpanel=True)
    monkeypatch.setattr(restore_sources, "list_local", lambda: [
        {"ref": "/x/cpmove-bob.tar.gz", "kind": "cpanel", "filename": "cpmove-bob.tar.gz"},
        {"ref": "/x/user.admin.al.tar.zst", "kind": "directadmin", "filename": "user.admin.al.tar.zst"},
        {"ref": "/x/al-monday.tar.gz", "kind": "opanel", "filename": "al-monday.tar.gz"},
    ])
    from app.schemas.schemas import RestoreSourceIn
    monkeypatch.setattr(maintenance.backup, "user_restore_dir", lambda: "/var/backups/opanel/restore")
    listed = maintenance.list_restore_source(RestoreSourceIn(source="local", kinds=["opanel"]), request=None, db=None,
                                             current_user=ADMIN)
    assert [item["kind"] for item in listed["items"]] == ["opanel"]
    listed = maintenance.list_restore_source(RestoreSourceIn(source="local", kinds=["directadmin"]), request=None,
                                             db=None, current_user=ADMIN)
    assert [item["kind"] for item in listed["items"]] == ["directadmin"]


def test_an_archive_uploaded_on_the_wrong_page_says_where_it_goes(monkeypatch):
    _addons(monkeypatch, directadmin=True)
    upload = SimpleNamespace(filename="user.admin.al.tar.zst", file=io.BytesIO(b"x"))
    with pytest.raises(HTTPException) as exc:
        maintenance.upload_restore_archives(files=[upload], kind="opanel", db=None, current_user=ADMIN)
    assert exc.value.status_code == 400 and "restore it from DirectAdmin Import" in exc.value.detail
    upload = SimpleNamespace(filename="al-monday.tar.gz", file=io.BytesIO(b"x"))
    with pytest.raises(HTTPException) as exc:
        maintenance.upload_restore_archives(files=[upload], kind="directadmin", db=None, current_user=ADMIN)
    assert "restore it from Backup & Restore" in exc.value.detail


def test_each_page_shows_the_restores_of_its_kind(monkeypatch):
    rows = [SimpleNamespace(id=n) for n in (3, 2, 1)]
    serialized = {3: [{"kind": "cpanel"}], 2: [{"kind": "opanel"}], 1: [{"kind": "directadmin"}, {"kind": "opanel"}]}

    class Query:
        def order_by(self, *a):
            return self

        def limit(self, n):
            return self

        def all(self):
            return rows

    db = SimpleNamespace(query=lambda model: Query())
    monkeypatch.setattr(maintenance.restore_jobs, "settle_stale", lambda db: None)
    monkeypatch.setattr(maintenance.restore_jobs, "serialize", lambda row: {"id": row.id, "items": serialized[row.id]})
    assert [job["id"] for job in maintenance.list_restore_jobs(kind="opanel", db=db, current_user=ADMIN)["jobs"]] == [2, 1]
    assert [job["id"] for job in maintenance.list_restore_jobs(kind="cpanel", db=db, current_user=ADMIN)["jobs"]] == [3]
    assert len(maintenance.list_restore_jobs(db=db, current_user=ADMIN)["jobs"]) == 3


def test_the_wizard_page_sends_its_kinds():
    app_src = (Path(__file__).resolve().parents[3] / "frontend" / "src" / "App.jsx").read_text(encoding="utf-8")
    assert "kinds: RESTORE_MODES[restoreMode].kinds" in app_src
    assert "opanel: { kinds: ['opanel'], sources: ['local', 'target', 'remote'] }" in app_src
    assert "DirectAdmin" not in app_src[app_src.index("    const sourceCards = {"):app_src.index("'ssh-directadmin': [Server")]



# --- FastPanel --------------------------------------------------------------------------------------

def test_fastpanel_accounts_are_read_and_the_pack_script_quotes_nothing_raw():
    rows = migrate_ssh.parse_fastpanel_accounts("bob\tbob.test,shop.test\t1234\nmail\t\t0\nBad\tx.test\t1\n")
    assert [(r["account"], r["domain"], r["note"], r["kind"]) for r in rows] == [("bob", "bob.test", "2 site(s)", "fastpanel")]
    with pytest.raises(migrate_ssh.MigrateError):
        migrate_ssh.parse_fastpanel_accounts("NOT_FASTPANEL")
    script = migrate_ssh._FASTPANEL_PACK
    # Only checked names reach mysqldump and tar.
    assert "grep -Eq '^[A-Za-z0-9_]{1,64}$'" in script and "--transform=s#^var/www/$U/data/www/" in script
    assert "--single-transaction" in script and 'echo "fastpanel-$U.tar.gz"' in script


# What the first real FastPanel import (into BPanel, 36.50.27.11, 2026-11-25)
# ran into; OPanel shares the code.

def _bash(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", script, "bash", *args], capture_output=True, text=True, timeout=30)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("tar_exit, packed", [(0, True), (1, True), (2, False)])
def test_a_live_fastpanel_site_still_packs(tar_exit, packed):
    """A site in use changes under tar ("file changed as we read it", exit 1);
    the archive is whole. Exit 2 and up are real failures."""
    end = migrate_ssh._FASTPANEL_PACK.split("\nrc=0\n", 1)[1]
    script = ("set -eu\nU=bob W=/w P=/p\ntransforms=(--x); paths=(var/www/bob/data/www/bob.test)\n"
              f"tar() {{ return {tar_exit}; }}\nrc=0\n" + end)
    run = _bash(script)
    assert (run.returncode == 0) is packed
    assert (run.stdout.strip() == "fastpanel-bob.tar.gz") is packed


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_the_fastpanel_pack_reads_the_quoted_certificate_paths(tmp_path):
    """FastPanel quotes them: ssl_certificate "/var/www/httpd-cert/<site>.crt";"""
    conf = tmp_path / "bob.test.conf"
    conf.write_bytes(b'server {\n    ssl_certificate "/var/www/httpd-cert/bob.test_1.crt";\n'
                     b"    ssl_certificate_key '/var/www/httpd-cert/bob.test_1.key';\n}\n")
    lines = [line for line in migrate_ssh._FASTPANEL_PACK.splitlines() if line.strip().startswith(("crt=", "key="))]
    assert len(lines) == 2
    run = _bash('conf="$1"\n' + "\n".join(lines) + '\nprintf "%s|%s" "$crt" "$key"', conf.as_posix())
    assert run.stdout == "/var/www/httpd-cert/bob.test_1.crt|/var/www/httpd-cert/bob.test_1.key", run.stderr


def test_only_an_invalid_database_name_is_changed():
    """FastPanel's 'pet_velroxa_' was trimmed, so the site's credentials changed."""
    assert da_import._normalize_db_identifier("pet_velroxa_", "x", set()) == "pet_velroxa_"
    assert da_import._normalize_db_identifier("Shop-DB", "x", set()) == "shop_db"
    assert da_import._normalize_db_identifier("pet_velroxa_", "x", {"pet_velroxa_"}) != "pet_velroxa_"


@pytest.mark.parametrize("compressed", [False, True])
def test_a_dump_reaches_mariadb_byte_for_byte(tmp_path, compressed):
    """Wordfence keeps IPs in BINARY(16). Read as UTF-8 "with replace",
    distinct IPs became one key and MariaDB stopped at COMMIT (ERROR 1180).
    Latin1 text is not UTF-8 either."""
    import gzip

    row = b"('\\0\\0\\0\\0\\0\\0\\0\\0\\0\\0\xff\xff\xb4\x9a4F','VN',1,20772,'manual'),\n"
    body = (b"USE DATABASE `other`;\n"
            b"CREATE DEFINER=`root`@`localhost` TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET @a=1;\n"
            b"INSERT INTO `wp_wfblockediplog` VALUES\n" + row + b"('caf\xe9',1);\n")
    dump = tmp_path / ("bob_wp.sql.gz" if compressed else "bob_wp.sql")
    dump.write_bytes(gzip.compress(body) if compressed else body)
    out = da_import._temporary_sql_file(dump)
    data = out.read_bytes()
    out.unlink()
    assert b"USE DATABASE" not in data and b"DEFINER" not in data
    assert row in data and b"('caf\xe9',1);" in data


def test_a_wp_config_value_is_read_and_written_as_php_reads_it(tmp_path):
    """A backslash in the password: taken as written, the database user got
    another password than the one PHP hands MariaDB ("Access denied")."""
    config = tmp_path / "wp-config.php"
    config.write_bytes(b"<?php\ndefine( 'DB_NAME', 'life_velroxa' );\n"
                       b"define( 'DB_PASSWORD', 'ab\\\\cd\\'e' );\n"
                       b'define( "DB_USER", "u\\$er" );\n')
    found = da_import._parse_wp_config(tmp_path)
    assert (found["DB_NAME"], found["DB_USER"], found["DB_PASSWORD"]) == ("life_velroxa", "u$er", "ab\\cd'e")
    text = da_import._replace_define(config.read_bytes().decode(), "DB_PASSWORD", "x\\y'z")
    assert text.count("DB_PASSWORD") == 1
    config.write_bytes(text.encode())
    assert da_import._parse_wp_config(tmp_path)["DB_PASSWORD"] == "x\\y'z"


def test_a_packed_fastpanel_account_comes_over_with_its_aliases(tmp_path, monkeypatch):
    from app.services import fastpanel_import
    folder = tmp_path / "fastpanel"
    folder.mkdir()
    monkeypatch.setattr(settings, "fastpanel_backup_dir", str(folder))
    files = {
        "backup/user.conf": "username=bob\nemail=\n",
        "backup/domains.list": "bob.test\nshop.test\n",
        "domains/bob.test/public_html/index.php": "<?php echo 1;",
        "domains/bob.test/public_html/wp-config.php": ("<?php define('DB_NAME', 'bob_wp'); define('DB_USER', 'bob_wp');"
                                                      " define('DB_PASSWORD', 'fp-pw'); define('DB_HOST', 'localhost');"),
        "domains/shop.test/public_html/index.html": "shop",
        "mysql/bob_wp.sql": "CREATE TABLE t (id int);",
        "backup/bob.test/domain.cert": CERT,
        "backup/bob.test/domain.key": KEY,
        "opanel/aliases.tsv": "bob.test\tbob.test www.bob.test bob.net\nshop.test\tshop.test www.shop.test\n",
    }
    with tarfile.open(folder / "fastpanel-bob.tar.gz", "w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    created, certs = [], []
    monkeypatch.setattr(site_users, "ensure_panel_user", lambda username, password: username)
    monkeypatch.setattr(site_users, "site_root_for_panel_user", lambda user, domain: f"/home/{user}/{domain}")
    monkeypatch.setattr(site_users, "ensure_site_runtime", lambda *a, **k: None)
    monkeypatch.setattr(site_users, "ensure_document_root", lambda root, doc, user: Path(root) / doc)
    monkeypatch.setattr(site_users, "import_site_files", lambda *a, **k: None)
    monkeypatch.setattr(site_users, "fix_site_permissions", lambda *a, **k: None)
    monkeypatch.setattr(site_users, "site_lsphp_socket", lambda *a, **k: "/tmp/sock")
    monkeypatch.setattr(mariadb, "assert_db_user_available", lambda *a, **k: None)
    monkeypatch.setattr(mariadb, "create_database_credentials", lambda name, user, pw, **k: created.append((name, pw)))
    monkeypatch.setattr(mariadb, "import_database", lambda name, path: None)
    monkeypatch.setattr(da_import, "_update_app_db_config", lambda *a, **k: [])
    monkeypatch.setattr(da_import, "_temporary_sql_file", lambda sql: Path(sql))
    monkeypatch.setattr(openlitespeed, "rewrite_vhost", lambda *a, **k: None)
    monkeypatch.setattr(openlitespeed, "reload_service", lambda: None)
    monkeypatch.setattr(waf, "sync_website_rules", lambda *a, **k: SimpleNamespace(returncode=0))
    from app.services import ssl as ssl_service
    monkeypatch.setattr(ssl_service, "install_site_certificate", lambda domain, cert, key, ca: certs.append(domain) or {"cert": "c", "key": "k"})
    monkeypatch.setattr(ssl_service, "certificate_expiry", lambda cert: None)
    import app.api.websites as websites_api
    monkeypatch.setattr(websites_api, "_rewrite_website_vhost", lambda website, **k: None)
    import socket
    monkeypatch.setattr(socket, "gethostbyname", lambda name: (_ for _ in ()).throw(socket.gaierror()))

    summary = fastpanel_import.import_fastpanel_backup("fastpanel-bob.tar.gz", db)
    assert sorted(summary["imported_domains"]) == ["bob.test", "shop.test"]
    assert created == [("bob_wp", "fp-pw")] and certs == ["bob.test"]
    # www. is served anyway; the other name becomes an alias.
    assert [(a.domain, a.website.domain) for a in db.query(WebsiteAlias)] == [("bob.net", "bob.test")]
    assert restore_sources.archive_kind("fastpanel-bob.tar.gz") == "fastpanel"



def test_a_database_that_fails_does_not_take_the_account_with_it(tmp_path, monkeypatch):
    """The rollback after a failed database discarded the user and websites
    that had only been flushed: the job said done and the panel showed none."""
    folder = tmp_path / "cpanel"
    folder.mkdir()
    archive = _cpmove(folder)
    monkeypatch.setattr(settings, "cpanel_backup_dir", str(folder))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    monkeypatch.setattr(site_users, "ensure_panel_user", lambda username, password: username)
    monkeypatch.setattr(site_users, "site_root_for_panel_user", lambda user, domain: f"/home/{user}/{domain}")
    monkeypatch.setattr(site_users, "ensure_site_runtime", lambda *a, **k: None)
    monkeypatch.setattr(site_users, "ensure_document_root", lambda root, doc, user: Path(root) / doc)
    monkeypatch.setattr(site_users, "import_site_files", lambda *a, **k: None)
    monkeypatch.setattr(site_users, "fix_site_permissions", lambda *a, **k: None)
    monkeypatch.setattr(site_users, "site_lsphp_socket", lambda *a, **k: "/tmp/sock")

    def refuse(db_, user, owner_id):
        raise mariadb.MariaDBError("Database user already exists on this server")

    monkeypatch.setattr(mariadb, "assert_db_user_available", refuse)
    monkeypatch.setattr(da_import, "_temporary_sql_file", lambda sql: Path(sql))
    monkeypatch.setattr(openlitespeed, "rewrite_vhost", lambda *a, **k: None)
    monkeypatch.setattr(openlitespeed, "reload_service", lambda: None)
    monkeypatch.setattr(waf, "sync_website_rules", lambda *a, **k: SimpleNamespace(returncode=0))
    from app.services import ssl as ssl_service
    monkeypatch.setattr(ssl_service, "install_site_certificate", lambda *a: {"cert": "c", "key": "k"})
    monkeypatch.setattr(ssl_service, "certificate_expiry", lambda cert: None)
    import app.api.websites as websites_api
    monkeypatch.setattr(websites_api, "_rewrite_website_vhost", lambda website, **k: None)
    import socket
    monkeypatch.setattr(socket, "gethostbyname", lambda name: (_ for _ in ()).throw(socket.gaierror()))

    summary = cpanel_import.import_cpanel_backup(archive.name, db)
    assert any("Database import failed" in warning for warning in summary["warnings"])
    db.expire_all()
    assert db.query(User).filter_by(username="bob").count() == 1
    assert sorted(site.domain for site in db.query(Website)) == ["blog.bob.test", "bob.test", "shop.test"]


# --- OPanel/BPanel source (feat/panel-import) -------------------------------------------------------
# Another OPanel or BPanel server, signed in to as root, lists its accounts with
# <panel>ctl list-accounts and packs one with backup-account, which prints a
# native .tar.gz path. The archive restores here with backup.restore_user_backup,
# so it is listed and checked as this panel's own kind -- cross-panel included.

class _FakeNative:
    """A minimal OPanel/BPanel source: its CLI answers, and SFTP hands the file over."""

    def __init__(self, panel, list_out="", pack_out=""):
        self.panel, self.list_out, self.pack_out = panel, list_out, pack_out
        self.commands, self.removed, self.downloaded = [], [], None

    def run(self, client, command, timeout):
        self.commands.append(command)
        if "list-accounts" in command:
            return 0, self.list_out, ""
        if "backup-account" in command:
            return 0, self.pack_out, ""
        if command.startswith("rm -f -- "):
            self.removed.append(command)
            return 0, "", ""
        raise AssertionError(command)

    def open_sftp(self):
        server = self

        class Sftp:
            def stat(self, path):
                return SimpleNamespace(st_size=4321)

            def get(self, remote, local, callback=None):
                server.downloaded = remote
                Path(local).write_bytes(b"opanelarchive")
                if callback:
                    callback(4321, 4321)

            def close(self):
                pass

        return Sftp()


@pytest.mark.parametrize("panel", ["opanel", "bpanel", "bnix"])
def test_opanel_bpanel_account_list_is_read(panel):
    rows = migrate_ssh.parse_panel_accounts("bob\tbob.com\t1048576\t2\nsue\tsue.net\t0\t1\n", panel)
    assert [row["account"] for row in rows] == ["bob", "sue"]
    assert rows[0]["kind"] == migrate_ssh.NATIVE_KIND == "opanel"
    assert rows[0]["domain"] == "bob.com" and rows[0]["size"] == 1048576 and rows[0]["note"] == "2 sites"
    assert rows[1]["size"] == 0 and rows[1]["note"] == ""
    with pytest.raises(migrate_ssh.MigrateError, match="up to date"):
        migrate_ssh.parse_panel_accounts(migrate_ssh.PANEL_MISSING[panel] + "\n", panel)


@pytest.mark.parametrize("panel", ["opanel", "bpanel", "bnix"])
def test_list_accounts_dispatches_to_the_native_cli(panel):
    server = _FakeNative(panel, list_out="bob\tbob.com\t10\t1\n")
    import app.services.migrate_ssh as m
    orig, m._exec = m._exec, server.run
    try:
        rows = m.list_accounts(server, panel)
    finally:
        m._exec = orig
    assert rows[0]["account"] == "bob" and rows[0]["kind"] == migrate_ssh.NATIVE_KIND
    assert any("list-accounts" in c for c in server.commands)


@pytest.mark.parametrize("panel", ["opanel", "bpanel", "bnix"])
def test_native_account_is_packed_downloaded_and_removed(tmp_path, monkeypatch, panel):
    path = "/home/bob/backups/bob-manual-tuesday.tar.gz"
    server = _FakeNative(panel, pack_out=path + "\n")
    monkeypatch.setattr(migrate_ssh, "_exec", server.run)
    got = migrate_ssh.pack_and_fetch(server, panel, "bob", lambda n: tmp_path / n, lambda *a: None)
    assert Path(got) == tmp_path / "bob-manual-tuesday.tar.gz"
    assert Path(got).read_bytes() == b"opanelarchive"
    assert server.downloaded == path
    # The fresh backup it made is removed, so the migration leaves nothing behind.
    assert server.removed == [f"rm -f -- {path}"]
    assert any("backup-account bob" in c for c in server.commands)


def test_native_pack_refuses_a_non_archive_path_and_removes_nothing(tmp_path, monkeypatch):
    # backup-account must print an absolute .tar.gz; anything else is refused and
    # never fed to rm on the source.
    server = _FakeNative("opanel", pack_out="/etc/passwd\n")
    monkeypatch.setattr(migrate_ssh, "_exec", server.run)
    with pytest.raises(migrate_ssh.MigrateError, match="no archive"):
        migrate_ssh.pack_and_fetch(server, "opanel", "bob", lambda n: tmp_path / n, lambda *a: None)
    assert server.removed == []


@pytest.mark.parametrize("panel", ["opanel", "bpanel", "bnix"])
def test_check_ref_treats_a_native_source_as_this_panels_kind(panel):
    source = restore_sources.Source("ssh", remote=restore_sources.Remote(
        protocol="ssh", host="host", port=22, panel=panel))
    # Listed and picked as this panel's own kind.
    assert restore_sources.check_ref(source, restore_sources.KIND_OPANEL, "bob") == "bob"
    # A foreign kind off a native source is refused.
    with pytest.raises(ValueError):
        restore_sources.check_ref(source, restore_sources.KIND_CPANEL, "bob")


def test_bnix_source_probes_both_panel_clis():
    # The auto-detecting "bnix" source tries both OPanel's and BPanel's CLI names,
    # so whichever the old server runs answers -- the operator need not know.
    cmd = migrate_ssh._panelctl_cmd("bnix", "list-accounts")
    for name in ("opanelctl", "bpanelctl", "opanel", "bpanel"):
        assert name in cmd
    assert "bnix" in migrate_ssh.NATIVE_PANELS
