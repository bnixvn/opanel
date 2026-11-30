"""
OpenLiteSpeed (OLS) webserver service layer for OPanel.

Manages vhost configs under /usr/local/lsws/conf/opanel/,
included from the main httpd_config.conf.
Replaces the former nginx.py service.
"""

import os
import re
import tempfile
from pathlib import Path, PurePosixPath
from typing import Iterable, Optional

from jinja2 import Environment, FileSystemLoader

from app.core.config import settings
from app.services import site_users
from app.services.shell import shell

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
OLS_CONF_ROOT = Path("/usr/local/lsws/conf")
OPANEL_CONF_DIR = OLS_CONF_ROOT / "opanel"
OPANEL_VHOSTS_DIR = OPANEL_CONF_DIR / "vhosts"
OPANEL_MODSEC_DIR = OPANEL_CONF_DIR / "waf"
OPANEL_CUSTOM_DIR = OPANEL_CONF_DIR / "custom"
OPANEL_SSL_DIR = OPANEL_CONF_DIR / "ssl" / "sites"
TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates" / "openlitespeed"

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
ALLOWED_PHP_VERSIONS = {"5.6", "7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"}
ALLOWED_APP_TYPES = {"wordpress", "php", "static", "proxy"}
ALLOWED_REWRITE_MODES = {"none", "front_controller", "laravel", "codeigniter", "seohburl"}
ALLOWED_LOG_KINDS = {"access", "error"}
DOMAIN_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
MAX_FULL_CONFIG_BYTES = 128 * 1024

ACME_WEBROOT = "/var/www/opanel-acme"

# script-src takes data: and blob: too. Optimisation plugins (LiteSpeed Cache,
# Autoptimize, WP Rocket) rewrite inline scripts into data: URIs, and a
# WooCommerce storefront then loaded with its scripts blocked. The policy
# already allowed 'unsafe-inline' and any https: script, so this widens it
# by nothing an attacker could not already do.
WORDPRESS_CSP = (
    "default-src 'self' https: data: blob:; "
    "script-src 'self' 'unsafe-inline' 'unsafe-eval' https: data: blob:; "
    "style-src 'self' 'unsafe-inline' https:; "
    "img-src 'self' data: https: blob:; "
    "font-src 'self' data: https:; "
    "connect-src 'self' https:; "
    "frame-src 'self' https: blob:; "
    "worker-src 'self' blob:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self' https:; "
    "upgrade-insecure-requests"
)

# No Permissions-Policy. The old one denied fullscreen, autoplay, payment and
# more to every site and every frame it embeds (an embedded video player could
# not go fullscreen). Which features a site needs is the site's call: one that
# wants the header sets it in its own .htaccess.
SECURITY_HEADERS = (
    "X-Content-Type-Options: nosniff\n"
    "Referrer-Policy: strict-origin-when-cross-origin"
)
HSTS_HEADER = "Strict-Transport-Security: max-age=31536000; includeSubDomains"

# ---------------------------------------------------------------------------
# Jinja2 renderer
# ---------------------------------------------------------------------------
_jinja_env: Optional[Environment] = None


def _get_jinja_env() -> Environment:
    global _jinja_env
    if _jinja_env is None:
        _jinja_env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            keep_trailing_newline=True,
            trim_blocks=True,
            lstrip_blocks=True,
        )
    return _jinja_env


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _safe_domain(domain: str) -> str:
    safe_domain = (domain or "").strip().lower()
    if not DOMAIN_RE.fullmatch(safe_domain):
        raise ValueError("Invalid domain")
    return safe_domain


def _safe_alias_domains(aliases: list[str] | tuple[str, ...] | None) -> list[str]:
    safe_aliases: list[str] = []
    seen: set[str] = set()
    for alias in aliases or []:
        safe_alias = _safe_domain(str(alias))
        if safe_alias in seen:
            continue
        safe_aliases.append(safe_alias)
        seen.add(safe_alias)
    return safe_aliases


def _safe_redirects(redirects, target_domain: str) -> list[dict]:
    """Normalise redirects to the {source,target,code} shape the template reads.

    The API passes plain domain strings. Jinja renders a missing attribute as an
    empty string, so those produced `RewriteCond %{HTTP_HOST} ^(www\\.)?$` --
    a condition no real host can match, and the redirect silently did nothing.
    """
    normalised: list[dict] = []
    seen: set[str] = set()
    for entry in redirects or []:
        if isinstance(entry, dict):
            source = _safe_domain(str(entry.get("source", "")))
            target = str(entry.get("target") or f"https://{target_domain}").rstrip("/")
            code = int(entry.get("code") or 301)
        else:
            source = _safe_domain(str(entry))
            target = f"https://{target_domain}"
            code = 301
        if source in seen:
            continue
        seen.add(source)
        if code not in {301, 302, 307, 308}:
            code = 301
        normalised.append(
            # `host` goes in vhAliases so LiteSpeed routes the old domain to this
            # vhost at all; `source` is the regex-escaped form for RewriteCond.
            {"host": source, "source": re.escape(source), "target": target, "code": code}
        )
    return normalised


def _safe_hostnames(hostnames: Iterable[str]) -> list[str]:
    safe_hosts: list[str] = []
    seen: set[str] = set()
    for hostname in hostnames:
        try:
            safe_hostname = _safe_domain(str(hostname))
        except ValueError:
            continue
        if safe_hostname in seen:
            continue
        safe_hosts.append(safe_hostname)
        seen.add(safe_hostname)
    return safe_hosts


def _redirect_source_domains(redirects: list | tuple | None) -> list[str]:
    domains: list[str] = []
    for redirect in redirects or []:
        if isinstance(redirect, dict):
            source = redirect.get("source") or redirect.get("domain")
        else:
            source = redirect
        if source:
            domains.append(str(source))
    return domains


def _vhost_hostnames(domain: str, aliases: list[str] | tuple[str, ...] | None, redirects: list | tuple | None) -> list[str]:
    return _safe_hostnames([domain, *(aliases or []), *_redirect_source_domains(redirects)])


def _check_php_version(php_version: str | None) -> str | None:
    if php_version is None:
        return None
    if php_version not in ALLOWED_PHP_VERSIONS:
        raise ValueError(f"Unsupported PHP version: {php_version}")
    return php_version


def _check_app_type(app_type: str) -> str:
    if app_type not in ALLOWED_APP_TYPES:
        raise ValueError(f"Unsupported app type: {app_type}")
    return app_type


def _check_rewrite_mode(mode: str | None) -> str:
    value = (mode or "none").strip().lower()
    if value not in ALLOWED_REWRITE_MODES:
        raise ValueError(f"Unsupported rewrite mode: {mode}")
    return value


def _check_log_kind(kind: str) -> str:
    value = (kind or "").strip().lower()
    if value not in ALLOWED_LOG_KINDS:
        raise ValueError("Log kind must be access or error")
    return value


def _check_tail_lines(lines: int) -> int:
    try:
        value = int(lines)
    except (TypeError, ValueError) as exc:
        raise ValueError("Log lines must be a number") from exc
    if value < 1 or value > 5000:
        raise ValueError("Log lines must be between 1 and 5000")
    return value


def _effective_document_root(document_root: str, rewrite_mode: str) -> str:
    safe_root = site_users.validate_document_root(document_root)
    if rewrite_mode in {"laravel", "codeigniter"} and safe_root.rstrip("/") == "public_html":
        return "public_html/public"
    return safe_root


def _lsphp_binary(php_version: str) -> str:
    """Return the path to the LSPHP binary for a given PHP version."""
    ver = php_version.replace(".", "")
    return f"/usr/local/lsws/lsphp{ver}/bin/lsphp"


def _lsphp_listener_name(php_version: str) -> str:
    """Return the OLS external app / listener name for a PHP version."""
    ver = php_version.replace(".", "")
    return f"lsphp{ver}"


# ---------------------------------------------------------------------------
# WAF paths
# ---------------------------------------------------------------------------
def waf_rules_file(domain: str) -> str:
    safe_domain = _safe_domain(domain)
    return (OPANEL_MODSEC_DIR / "sites" / f"{safe_domain}.conf").as_posix()


# ---------------------------------------------------------------------------
# Config paths
# ---------------------------------------------------------------------------
def _vhost_dir(domain: str) -> Path:
    safe_domain = _safe_domain(domain)
    return OPANEL_VHOSTS_DIR / safe_domain


def _vhost_conf_path(domain: str) -> Path:
    return _vhost_dir(domain) / "vhost.conf"


def _log_path(domain: str, kind: str) -> Path:
    safe_domain = _safe_domain(domain)
    safe_kind = _check_log_kind(kind)
    return Path("/var/log/openlitespeed") / f"{safe_domain}.{safe_kind}.log"


# PHP's error logs live outside /var/log/openlitespeed. That directory is 2770
# www-data:opanel-sites because OLS writes every vhost's access log there 0644,
# and a site user able to traverse it could read other tenants' request lines.
# The site's PHP runs as that site user, so a php_error.log under it could not
# be opened either: every PHP error went to the server-wide stderr.log and the
# panel's Error tab stayed empty. This root is 0711 root:root (traverse, no
# listing) and each site's directory in it is 0750 and owned by the site user.
PHP_LOG_ROOT = Path("/var/log/opanel-php")


def _php_error_log_path(domain: str) -> Path:
    """PHP's own error_log. The site's PHP runs as its Linux user, which cannot
    write the OLS-owned ``<domain>.error.log`` -- so PHP logs into a per-domain
    directory the site user owns, under PHP_LOG_ROOT."""
    return PHP_LOG_ROOT / _safe_domain(domain) / "php_error.log"


# ---------------------------------------------------------------------------
# Custom config validation
# ---------------------------------------------------------------------------
DANGEROUS_DIRECTIVES_RE = re.compile(
    r"(?mi)^\s*("
    r"include\b|"
    r"loadModule\b|"
    r"user\s|"
    r"daemon\s|"
    r"pid\s|"
    r"workingDir\b|"
    r"extprocessor\s|"
    r"context\s|"
    r"vhDomain\s|"
    r"docRoot\s|"
    r"errorlog\s|"
    r"accesslog\s|"
    r"realm\s|"
    r"authName\s|"
    r"allowOverride\s"
    r")"
)


def validate_custom_directives(content: Optional[str]) -> str:
    """Sanitize and validate custom OLS directives."""
    if not content:
        return ""
    text = content.replace("\r\n", "\n").strip()
    if len(text) > 16 * 1024:
        raise ValueError("Custom directives block is too large")
    if "\x00" in text:
        raise ValueError("Custom directives block contains a NUL byte")
    # Check for balanced braces
    depth = 0
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if depth < 0:
            raise ValueError("Unbalanced braces in custom directives block")
    if depth != 0:
        raise ValueError("Unbalanced braces in custom directives block")
    # Reject dangerous directives
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if DANGEROUS_DIRECTIVES_RE.match(stripped):
            raise ValueError(f"Dangerous directive rejected: {stripped.split()[0] if stripped.split() else stripped}")
    return text


# A site's own rules: RewriteCond and RewriteRule lines for the vhost's rewrite
# block, and "Name: value" response headers - nothing else, and nothing that
# could leave the heredoc or the block it is written into. A flag that hands
# the request elsewhere (proxy, handler, type, environment) is refused.
CUSTOM_MAX_LINES = 100
CUSTOM_HEADER_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9-]{0,63})[ \t]*:[ \t]*(\S.{0,1500})$")
CUSTOM_REWRITE_RE = re.compile(r"^(RewriteCond|RewriteRule)[ \t]+\S")
CUSTOM_REWRITE_FLAGS = {
    "L", "LAST", "NC", "NOCASE", "OR", "ORNEXT", "QSA", "QSAPPEND", "QSD", "QSDISCARD", "NE", "NOESCAPE",
    "F", "FORBIDDEN", "G", "GONE", "END", "NS", "NOSUBREQ", "R", "REDIRECT",
    "R=301", "R=302", "R=303", "R=307", "R=308", "REDIRECT=301", "REDIRECT=302", "REDIRECT=307", "REDIRECT=308",
}
CUSTOM_BLOCKED_HEADERS = {"content-length", "transfer-encoding", "connection", "host", "status", "content-encoding"}
CUSTOM_VARIABLE_RE = re.compile(r"%\{[A-Za-z0-9_:]{1,64}\}")
CUSTOM_FORBIDDEN_TEXT = ("<<<", "END_RULES", "END_HEADERS", "END_param", "{", "}", "`", "\x00")


def parse_custom_rules(content: Optional[str]) -> tuple[list[str], list[str]]:
    """A site's custom rules split into rewrite lines and header lines; ValueError names the bad line."""
    rewrites: list[str] = []
    headers: list[str] = []
    for number, raw in enumerate((content or "").replace("\r\n", "\n").split("\n"), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # A server variable, %{HTTP_HOST}, is the one place a brace belongs.
        bare = CUSTOM_VARIABLE_RE.sub("", line)
        if len(line) > 1500 or any(token in bare for token in CUSTOM_FORBIDDEN_TEXT):
            raise ValueError(f"Line {number}: braces, backticks and heredoc markers are not allowed")
        if CUSTOM_REWRITE_RE.match(line):
            flags = re.search(r"\[([^\]]*)\]\s*$", line)
            for flag in (flags.group(1).split(",") if flags else []):
                if flag.strip().upper() not in CUSTOM_REWRITE_FLAGS:
                    raise ValueError(f"Line {number}: the flag [{flag.strip()}] is not allowed")
            rewrites.append(line)
            continue
        header = CUSTOM_HEADER_RE.match(line)
        if header:
            if header.group(1).lower() in CUSTOM_BLOCKED_HEADERS:
                raise ValueError(f"Line {number}: the {header.group(1)} header is LiteSpeed's to set")
            headers.append(f"{header.group(1)}: {header.group(2)}")
            continue
        raise ValueError(f"Line {number}: only RewriteCond, RewriteRule and \"Header-Name: value\" lines are allowed")
    if len(rewrites) + len(headers) > CUSTOM_MAX_LINES:
        raise ValueError(f"At most {CUSTOM_MAX_LINES} rules")
    return rewrites, headers


def _header_lines(panel: list[str], custom: list[str]) -> list[str]:
    """The panel's headers, less any the site sets itself, then the site's."""
    overridden = {line.split(":", 1)[0].strip().lower() for line in custom}
    return [line for line in panel if line.split(":", 1)[0].strip().lower() not in overridden] + custom


def validate_full_config(content: Optional[str]) -> str:
    """Validate a full OLS vhost config block."""
    if not content:
        raise ValueError("Config is required")
    text = content.replace("\r\n", "\n").strip()
    if len(text) > MAX_FULL_CONFIG_BYTES:
        raise ValueError("Config is too large")
    if "\x00" in text:
        raise ValueError("Config contains a NUL byte")
    # Must contain a vhost definition
    if "docRoot" not in text and "vhRoot" not in text:
        raise ValueError("Config must contain a vhost definition with docRoot or vhRoot")
    return text


# ---------------------------------------------------------------------------
# Rewrite rules per mode
# ---------------------------------------------------------------------------
# Kept for callers that still read it; the renderer no longer emits context-scope
# rewrites, see REWRITE_RULE_LINES and _build_context.
REWRITE_RULES = {mode: "" for mode in ALLOWED_REWRITE_MODES}

# The same rules as bare lines, for emitting at vhost scope instead of inside
# `context /`.  Inside a context, LiteSpeed fails to resolve %{REQUEST_FILENAME}
# once the document root sits below the site root (Laravel's public_html/public),
# so !-f never matches and *every* request — including real static assets — is
# rewritten to index.php.  At vhost scope the file tests resolve correctly.
# Targets are absolute here because there is no context prefix to resolve against.
REWRITE_RULE_LINES = {
    "none": "",
    "front_controller": (
        "RewriteCond %{REQUEST_FILENAME} !-f\n"
        "RewriteCond %{REQUEST_FILENAME} !-d\n"
        "RewriteRule ^(.*)$ /index.php [QSA,L]"
    ),
    "laravel": (
        "RewriteCond %{REQUEST_FILENAME} !-f\n"
        "RewriteCond %{REQUEST_FILENAME} !-d\n"
        "RewriteRule ^(.*)$ /index.php [QSA,L]"
    ),
    "codeigniter": (
        "RewriteCond %{REQUEST_FILENAME} !-f\n"
        "RewriteCond %{REQUEST_FILENAME} !-d\n"
        "RewriteCond $1 !^(index\\.php)\n"
        "RewriteRule ^(.*)$ /index.php/$1 [QSA,L]"
    ),
    "seohburl": (
        "RewriteCond %{REQUEST_FILENAME} !-f\n"
        "RewriteCond %{REQUEST_FILENAME} !-d\n"
        "RewriteRule ^([^?]*) /index.php?_url_=$1 [QSA,L]"
    ),
}


# A WordPress in a first-level folder of the website (example.com/blog).
WP_FOLDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_WP_FOLDERS = 20


def _wordpress_folders(root_path: str, document_root: str) -> list[str]:
    """The folders right under the public folder that hold a WordPress of their own."""
    try:
        base = Path(root_path) / document_root
        found = [
            entry.name for entry in sorted(base.iterdir(), key=lambda item: item.name)
            if WP_FOLDER_RE.fullmatch(entry.name) and not entry.is_symlink()
            and entry.is_dir() and (entry / "wp-settings.php").is_file()
        ]
    except OSError:
        return []
    return found[:MAX_WP_FOLDERS]


def _wordpress_folder_rules(folders: list[str]) -> str:
    """Each folder's pretty links to its own index.php; real files and folders
    still win. Its xmlrpc.php is refused as the website's own is."""
    rules = []
    for folder in folders:
        pattern = folder.replace(".", "\\.")
        rules.append(
            f"RewriteRule ^{pattern}/xmlrpc\\.php($|/) - [F,L]\n"
            "RewriteCond %{REQUEST_FILENAME} !-f\n"
            "RewriteCond %{REQUEST_FILENAME} !-d\n"
            f"RewriteRule ^{pattern}/ /{folder}/index.php [QSA,L]"
        )
    return "\n".join(rules)


# ---------------------------------------------------------------------------
# Core rendering
# ---------------------------------------------------------------------------
PHP_SESSION_ROOT = "/var/lib/php/sessions"
PHP_UPLOAD_ROOT = "/var/lib/php/uploads"
# One directory of PHP settings per site user, read after the version's own
# (PHP_INI_SCAN_DIR in the site's extprocessor). Root-owned: the user cannot
# write its own php.ini. It holds the OPcache file cache path, so a PHP process
# that starts cold loads compiled scripts from /var/lib/php/opcache/<user>
# instead of compiling WordPress again: 1.7 s -> 0.5 s for the first request
# after an idle spell, measured on .41 (2026-10-23).
PHP_USER_INI_ROOT = "/etc/opanel/php-users"


def _linux_user_from_root_path(root_path: str) -> str:
    """Recover the site's Linux user from /home/<linux-user>/<domain>.

    Mirrors site_users.require_site_linux_user's derivation, and defers to that
    module's validator so the reserved-account list has one definition. Returns
    "" when the path is not a managed site root.
    """
    try:
        parts = PurePosixPath(root_path or "").parts
    except (TypeError, ValueError):
        return ""
    # ("/", "home", "<user>", "<domain>", ...)
    if len(parts) < 4 or parts[0] != "/" or parts[1] != "home":
        return ""
    candidate = parts[2]
    # site_users is already imported above, so use its definitions rather
    # than a second copy -- a duplicated invariant is the bug class this
    # whole audit kept finding.
    try:
        return site_users.validate_linux_user(candidate)
    except ValueError:
        return ""
    return candidate


def _php_runtime_dirs(linux_user: str | None) -> tuple[str, str]:
    """Per-site PHP session and upload directories.

    Only a real site Linux user gets them; the www-data fallback shares the
    system defaults and must not be handed another account's directory.
    """
    if not linux_user or linux_user == "www-data":
        return "", ""
    return f"{PHP_SESSION_ROOT}/{linux_user}", f"{PHP_UPLOAD_ROOT}/{linux_user}"


def php2shell_ini(php_version: str | None) -> list[tuple[str, str]]:
    """PHP's mitigation for php2shell (CVE-2026-109619 and -115560): session
    upload progress off, and on 8.5 fatal error backtraces off."""
    if not php_version:
        return []
    settings = [("session.upload_progress.enabled", "0")]
    major, _, minor = php_version.partition(".")
    if (int(major), int(minor or 0)) >= (8, 5):
        settings.append(("fatal_error_backtraces", "0"))
    return settings


def _php_open_basedir(root_path: str, session_dir: str, upload_dir: str) -> str:
    """Build the open_basedir list for one site.

    This has to be rendered into the vhost's own phpIniOverride block rather
    than into a file under the LSPHP build's etc/. The build's ini scan
    directory is shared by every site on that PHP version, so a per-site value
    written there is either read by every site or -- as was the case until this
    was fixed -- read by none, because the scan directory only loads *.ini and
    the pool fragments are written as *.conf. phpIniOverride is scoped to one
    virtual host by construction, which is the property this needs.
    """
    parts = [root_path]
    if session_dir:
        parts.append(session_dir)
    if upload_dir:
        parts.append(upload_dir)
    parts.append("/usr/share/php")
    return ":".join(parts)


# What an upstream may look like: scheme, host (a name, IPv4 or [IPv6]), an
# optional port and path. Nothing LiteSpeed would read as syntax - no spaces,
# quotes, ;, {}, $ or % - since it lands in an external app and a rewrite rule.
PROXY_URL_RE = re.compile(
    r"^https?://(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~!*'()+,=:@/-]*)?$"
)


def validate_proxy_url(url: str | None, allow_private: bool = True) -> str:
    """The address a "proxy" website forwards to.

    allow_private=False is a customer's: only an address that resolves to the
    public internet. A customer pointing a domain at 127.0.0.1 or the LAN
    would publish what the server keeps to itself - the panel's API, Rspamd,
    another customer's PHP.
    """
    import ipaddress
    import socket
    from urllib.parse import urlsplit

    value = (url or "").strip()
    if not value:
        raise ValueError("Enter the address to proxy to, for example http://127.0.0.1:3000")
    if len(value) > 500 or not PROXY_URL_RE.fullmatch(value):
        raise ValueError("Not a proxy address: use http:// or https://, a host, an optional :port and path")
    parts = urlsplit(value)
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("The port must be between 1 and 65535") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("The port must be between 1 and 65535")
    host = (parts.hostname or "").strip("[]").lower()
    if not host:
        raise ValueError("The proxy address has no host")
    if not allow_private:
        if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".lan")):
            raise ValueError("Only an administrator can proxy to this server or a private network")
        try:
            addresses = {ipaddress.ip_address(host)}
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, port or (443 if parts.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
            except OSError as exc:
                raise ValueError(f"{host} does not resolve") from exc
            addresses = {ipaddress.ip_address(info[4][0]) for info in infos}
        if not addresses or any(not address.is_global for address in addresses):
            raise ValueError("Only an administrator can proxy to this server or a private network")
    return value


def _proxy_context(domain: str, proxy_url: str, preserve_host: bool) -> dict:
    """The external app and rewrite target a proxy vhost needs."""
    from urllib.parse import urlsplit

    parts = urlsplit(proxy_url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    hostport = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return {
        "proxy_url": proxy_url,
        "proxy_app": "opanel_proxy_" + re.sub(r"[^a-z0-9]+", "_", domain.lower()).strip("_"),
        # An https upstream is named with its scheme; LiteSpeed speaks TLS to it.
        "proxy_address": f"https://{hostport}" if parts.scheme == "https" else hostport,
        "proxy_path": (parts.path or "").rstrip("/"),
        "proxy_preserve_host": bool(preserve_host),
        # The upstream's own name when the visitor's is not sent.
        "proxy_host": host if port in (80, 443) else f"{host}:{port}",
        # WebSocket upgrades go straight to a plain upstream - with the
        # visitor's path as it is, so only where the address has none.
        "proxy_ws_address": hostport if parts.scheme == "http" and not (parts.path or "").strip("/") else "",
    }


def _chained_certificate(cert_path: str | None, ca_path: str | None) -> str | None:
    """The certificate file OpenLiteSpeed should serve: with a CA bundle, the
    fullchain.crt the helper writes next to cert.crt (certificate + CA).

    OLS sends exactly what certFile holds (certChain 1); there is no separate
    CA-bundle setting. The templates used caBundlePath, which OLS 1.9.4 refuses
    ("Not support [cabundlepath]"), so every site with an uploaded certificate
    and a CA bundle sent its leaf certificate alone after the 1.9.4 upgrade:
    browsers that do not fetch the intermediate themselves refused the site
    (found on a production box, 2026-11-20).

    The CA path is not needed to decide: the helper writes fullchain.crt with
    every cert.crt (certificate + CA, or the certificate alone when there is no
    CA), so it always pairs with the key. Callers that did not pass the CA --
    the DirectAdmin import's own HTTPS rewrite -- served the leaf alone
    (36.50.27.63, 2026-11-30).
    """
    if not cert_path:
        return cert_path
    cert = PurePosixPath(cert_path)
    if cert.name != "cert.crt":
        return cert_path
    chained = str(cert.with_name("fullchain.crt"))
    # Never point OLS at a file that is not there: that takes the site down.
    # update.sh writes the missing ones before the per-site refresh.
    return chained if os.path.isfile(chained) else cert_path


def _build_context(
    domain: str,
    root_path: str,
    *,
    app_type: str = "wordpress",
    php_version: str | None = "8.4",
    document_root: str = "public_html",
    rewrite_mode: str = "none",
    custom_directives: str = "",
    ssl_enabled: bool = False,
    ssl_cert_path: str | None = None,
    ssl_key_path: str | None = None,
    ssl_ca_path: str | None = None,
    aliases: list[str] | None = None,
    redirects: list[dict] | None = None,
    waf_enabled: bool = False,
    linux_user: str | None = None,
    lsphp_socket_override: str | None = None,
    lscache: bool = True,
    custom_rules: str = "",
    open_basedir: bool = False,
    proxy_url: str | None = None,
    proxy_preserve_host: bool = True,
) -> dict:
    """Build the template context for vhost rendering."""
    custom_rewrites, custom_headers = parse_custom_rules(custom_rules)
    safe_domain = _safe_domain(domain)
    checked_app = _check_app_type(app_type)
    checked_php = _check_php_version(php_version) if checked_app not in {"static", "proxy"} else None
    # Who may name a private address is the caller's to check; here only that
    # it is an address LiteSpeed can take.
    proxy = (_proxy_context(safe_domain, validate_proxy_url(proxy_url), proxy_preserve_host)
             if checked_app == "proxy" else {})
    checked_rewrite = _check_rewrite_mode(rewrite_mode)
    safe_doc_root = _effective_document_root(document_root, checked_rewrite)
    safe_aliases = _safe_alias_domains(aliases)
    has_ssl = bool(ssl_cert_path and ssl_key_path)
    ssl_cert_path = _chained_certificate(ssl_cert_path, ssl_ca_path)

    # Determine LSPHP external app
    lsphp_app = ""
    lsphp_path = ""
    lsphp_socket = ""
    if checked_php and checked_app not in {"static", "proxy"}:
        lsphp_app = _lsphp_listener_name(checked_php)
        lsphp_path = _lsphp_binary(checked_php)
        lsphp_socket = lsphp_socket_override or f"/tmp/lshttpd/{lsphp_app}.sock"

    # Front-controller rules go at vhost scope, never inside `context /`.
    # Inside the context LiteSpeed stops resolving %{REQUEST_FILENAME}, so the
    # !-f guard never matches and every request -- real static files included --
    # is handed to index.php. Measured on a live install for all four modes.
    rewrite_block = ""
    vhost_rewrite_rules = REWRITE_RULE_LINES.get(checked_rewrite, "")
    # A WordPress in a folder of the website answers its own pretty links. The
    # site's front controller took /blog/hello-world/ and the root WordPress
    # answered it -- found live on .41 -- and a plain PHP site had no rule at
    # all. The folder's rule goes first: in `context /` beside the website's own
    # WordPress rules, at vhost scope beside the other front controllers.
    wp_folder_rules = ""
    if checked_app not in {"static", "proxy"}:
        folder_rules = _wordpress_folder_rules(_wordpress_folders(root_path, safe_doc_root))
        if checked_app == "wordpress":
            wp_folder_rules = folder_rules
        elif folder_rules:
            vhost_rewrite_rules = folder_rules + ("\n" + vhost_rewrite_rules if vhost_rewrite_rules else "")

    # Resolve the site's own uid before anything reads it. `linux_user or
    # "www-data"` was the last place in the codebase that still elected the
    # shared account: Website.linux_user is nullable with no backfill, so every
    # row created before that column keeps NULL forever, and those vhosts
    # rendered extUser/extGroup www-data. www-data is a member of every panel
    # user's private group, so with /home/<user> at 0750 that uid traverses into
    # every tenant's tree -- the exact access the 0750 change was made to close.
    #
    # The site root encodes the answer (/home/<linux-user>/<domain>), which is
    # what site_users.require_site_linux_user recovers, so a legacy row gets a
    # real uid and full confinement instead of a downgrade. Deriving it here
    # also keeps open_basedir and the per-site session/upload directories
    # consistent: emitting open_basedir while falling back to the system session
    # path would point PHP at a directory now outside its own open_basedir and
    # unwritable, breaking session_start() on exactly those legacy sites.
    site_user = linux_user
    if not site_user or site_user == "www-data":
        derived = _linux_user_from_root_path(root_path)
        site_user = derived or site_user

    # open_basedir only means anything where PHP actually runs, and only for a
    # site that asks for it (off by default, operator 2026-10-22): it turns
    # PHP's realpath cache off, which cost about a fifth of every uncached
    # WordPress page on .41. Tenants stay apart without it - each site's PHP
    # runs as its own user and /home/<user> is 0750.
    php_session_dir, php_upload_dir = ("", "")
    php_open_basedir = ""
    php_ini_scan_dir = ""
    if lsphp_app:
        php_session_dir, php_upload_dir = _php_runtime_dirs(site_user)
        if open_basedir:
            php_open_basedir = _php_open_basedir(root_path, php_session_dir, php_upload_dir)
        if php_session_dir:
            # A leading ":" keeps the version's own scan directory first.
            php_ini_scan_dir = f":{PHP_USER_INI_ROOT}/{site_user}"
    # php2shell: as php_admin_value, which a site's .user.ini cannot undo
    # (opanel-helper's ensure_php2shell_ini says why).
    php_hardening = php2shell_ini(checked_php) if lsphp_app else []

    return {
        "domain": safe_domain,
        "root_path": root_path,
        "document_root": safe_doc_root,
        "app_type": checked_app,
        "php_version": checked_php,
        "lsphp_app": lsphp_app,
        "lsphp_path": lsphp_path,
        "lsphp_socket": lsphp_socket,
        "rewrite_mode": checked_rewrite,
        "rewrite_block": rewrite_block,
        "vhost_rewrite_rules": vhost_rewrite_rules,
        "wp_folder_rules": wp_folder_rules,
        "custom_directives": "",
        "ssl_enabled": ssl_enabled,
        "has_ssl": has_ssl,
        "ssl_cert_path": ssl_cert_path or "",
        "ssl_key_path": ssl_key_path or "",
        "ssl_ca_path": ssl_ca_path or "",
        "aliases": safe_aliases,
        "redirects": _safe_redirects(redirects, safe_domain),
        "waf_enabled": waf_enabled,
        "waf_rules_file": waf_rules_file(safe_domain) if waf_enabled else "",
        "lscache": bool(lscache),
        "lscache_dir": lscache_dir(safe_domain),
        "linux_user": site_user or "www-data",
        "access_log": _log_path(safe_domain, "access").as_posix(),
        "error_log": _log_path(safe_domain, "error").as_posix(),
        "php_error_log": _php_error_log_path(safe_domain).as_posix(),
        "acme_webroot": ACME_WEBROOT,
        "php_open_basedir": php_open_basedir,
        "php_ini_scan_dir": php_ini_scan_dir,
        "php_hardening": php_hardening,
        "php_session_path": php_session_dir,
        "php_upload_tmp": php_upload_dir,
        "security_headers": SECURITY_HEADERS,
        "hsts_header": HSTS_HEADER if has_ssl else "",
        "csp_header": WORDPRESS_CSP if checked_app == "wordpress" else "",
        "custom_rewrites": custom_rewrites,
        # Every response header the site sends: the panel's, less those the
        # site sets itself, then the site's own.
        "header_lines": _header_lines(
            ([HSTS_HEADER] if has_ssl else []) + SECURITY_HEADERS.split("\n")
            + ([f"Content-Security-Policy: {WORDPRESS_CSP}"] if checked_app == "wordpress" else []),
            custom_headers,
        ),
        "legacy_rlimits": not _cgroup_limits_enforced(),
        # Per account, not per site, and no more than the CPU and the memory
        # can run: see php_workers.
        "php_workers": _php_workers(safe_domain) if lsphp_app else 0,
        **proxy,
    }


def _php_workers(domain: str) -> int:
    from app.services import php_workers

    return php_workers.for_domain(domain)


def _cgroup_limits_enforced() -> bool:
    """Whether the Resource limits addon bounds each account with a cgroup.

    Until then lsphp carries rlimits of ours (memSoftLimit, procSoftLimit,
    procHardLimit) as a safety net. While the addon runs they go, and the
    account's memory and process limits take over: RLIMIT_AS at 2 GB and
    RLIMIT_NPROC at 1000 on the site's uid only got in the way of them.
    Installing, removing, starting or stopping the addon re-renders every
    vhost (resource_limits.refresh_vhosts).

    Measured on .41 (2026-10-04): without the directives lsphp runs with no
    address-space limit and with RLIMIT_NPROC 2800, OpenLiteSpeed's own
    default for an external app (procSoftLimit 0 gives the same). That stays
    as the floor against a fork bomb in an account with no process limit;
    only an explicit value raises it.
    """
    from app.services import resource_limits

    return resource_limits.enforcing()


def render_vhost(
    domain: str,
    root_path: str,
    *,
    app_type: str = "wordpress",
    php_version: str | None = "8.4",
    document_root: str = "public_html",
    rewrite_mode: str = "none",
    custom_directives: str = "",
    ssl_enabled: bool = False,
    ssl_cert_path: str | None = None,
    ssl_key_path: str | None = None,
    ssl_ca_path: str | None = None,
    aliases: list[str] | None = None,
    redirects: list[dict] | None = None,
    waf_enabled: bool = False,
    linux_user: str | None = None,
    lsphp_socket_override: str | None = None,
    lscache: bool = True,
    custom_rules: str = "",
    open_basedir: bool = False,
    proxy_url: str | None = None,
    proxy_preserve_host: bool = True,
) -> str:
    """Render an OLS vhost config from the template."""
    ctx = _build_context(
        domain, root_path,
        app_type=app_type,
        php_version=php_version,
        document_root=document_root,
        rewrite_mode=rewrite_mode,
        custom_directives=custom_directives,
        ssl_enabled=ssl_enabled,
        ssl_cert_path=ssl_cert_path,
        ssl_key_path=ssl_key_path,
        ssl_ca_path=ssl_ca_path,
        aliases=aliases,
        redirects=redirects,
        waf_enabled=waf_enabled,
        linux_user=linux_user,
        lsphp_socket_override=lsphp_socket_override,
        lscache=lscache,
        custom_rules=custom_rules,
        open_basedir=open_basedir,
        proxy_url=proxy_url,
        proxy_preserve_host=proxy_preserve_host,
    )
    env = _get_jinja_env()
    template_name = f"{ctx['app_type']}.conf.j2"
    try:
        template = env.get_template(template_name)
    except Exception:
        template = env.get_template("php.conf.j2")
    return template.render(**ctx)


def rewrite_vhost(
    domain: str,
    root_path: str,
    **kwargs,
) -> str:
    """Render and write a vhost config to disk, then restart OLS.

    ``defer_reload=True`` stages the vhost file without syncing the main config
    or restarting OpenLiteSpeed. A bulk caller (e.g. the DirectAdmin import,
    which can write dozens of vhosts in one run) must call ``reload_service()``
    once when it is done instead of paying an OLS restart per vhost.
    """
    kwargs.pop("preserve_existing_ssl", None)
    kwargs.pop("include_ssl", None)
    defer_reload = bool(kwargs.pop("defer_reload", False))
    if kwargs.get("ssl_enabled") and not (kwargs.get("ssl_cert_path") and kwargs.get("ssl_key_path")):
        live_dir = Path("/etc/letsencrypt/live") / _safe_domain(domain)
        kwargs["ssl_cert_path"] = str(live_dir / "fullchain.pem")
        kwargs["ssl_key_path"] = str(live_dir / "privkey.pem")
    content = render_vhost(domain, root_path, **kwargs)
    safe_domain = _safe_domain(domain)
    hostnames = _vhost_hostnames(safe_domain, kwargs.get("aliases"), kwargs.get("redirects"))
    subcommand = "ols-vhost-write-defer" if defer_reload else "ols-vhost-write"
    reload_fallback = (
        "true" if defer_reload else
        "(systemctl restart lshttpd.service 2>/dev/null || "
        "/usr/local/lsws/bin/lswsctrl restart 2>/dev/null || true)"
    )
    shell.privileged(
        subcommand,
        helper_args=[safe_domain, *hostnames],
        input=content,
        fallback=[
            "bash", "-lc",
            "mkdir -p /usr/local/lsws/conf/opanel/vhosts/$1 && "
            "cat > /usr/local/lsws/conf/opanel/vhosts/$1/vhost.conf && "
            f"{reload_fallback}",
            "opanel-ols-vhost-write",
            safe_domain,
        ],
    )
    return content

def remove_vhost(domain: str) -> None:
    """Remove a vhost config directory."""
    safe_domain = _safe_domain(domain)
    shell.privileged(
        "ols-vhost-delete",
        helper_args=[safe_domain],
        check=False,
        fallback=[
            "bash", "-lc",
            "rm -rf /usr/local/lsws/conf/opanel/vhosts/$1 && "
            "(systemctl restart lshttpd.service 2>/dev/null || "
            "/usr/local/lsws/bin/lswsctrl restart 2>/dev/null || true)",
            "opanel-ols-vhost-delete",
            safe_domain,
        ],
    )

def suspend_vhost(domain: str) -> None:
    """Suspend a vhost by renaming its config to .conf.suspended and restarting OLS."""
    safe_domain = _safe_domain(domain)
    shell.privileged(
        "ols-vhost-suspend",
        helper_args=[safe_domain],
        fallback=[
            "bash", "-lc",
            "conf=/usr/local/lsws/conf/opanel/vhosts/$1/vhost.conf && "
            "test -f $conf && mv $conf ${conf}.suspended && "
            "(systemctl restart lshttpd.service 2>/dev/null || "
            "/usr/local/lsws/bin/lswsctrl restart 2>/dev/null || true)",
            "opanel-ols-vhost-suspend",
            safe_domain,
        ],
    )

def restore_vhost(domain: str) -> None:
    """Restore a suspended vhost by renaming .conf.suspended back to .conf."""
    safe_domain = _safe_domain(domain)
    shell.privileged(
        "ols-vhost-restore",
        helper_args=[safe_domain],
        fallback=[
            "bash", "-lc",
            "conf=/usr/local/lsws/conf/opanel/vhosts/$1/vhost.conf && "
            "test -f ${conf}.suspended && mv ${conf}.suspended $conf && "
            "(systemctl restart lshttpd.service 2>/dev/null || "
            "/usr/local/lsws/bin/lswsctrl restart 2>/dev/null || true)",
            "opanel-ols-vhost-restore",
            safe_domain,
        ],
    )


def get_vhost_config(domain: str) -> str | None:
    """Read the current vhost config for a domain."""
    conf_path = _vhost_conf_path(domain)
    if conf_path.exists():
        return conf_path.read_text(encoding="utf-8")
    return None


def read_vhost_config(domain: str) -> str:
    """Read the current vhost config for a domain."""
    content = get_vhost_config(domain)
    if content is None:
        raise FileNotFoundError(str(_vhost_conf_path(domain)))
    return content


def _first_match(pattern: str, content: str) -> str | None:
    match = re.search(pattern, content)
    return match.group(1).strip() if match else None


def _config_document_root(content: str) -> tuple[str, str]:
    doc_root = _first_match(r"(?m)^\s*docRoot\s+(.+?)\s*$", content)
    if not doc_root:
        return "", "public_html"
    normalized = doc_root.rstrip("/")
    for marker in ("/public_html/public", "/public_html"):
        if normalized.endswith(marker):
            return normalized[: -len(marker)], marker.lstrip("/")
    parent, _, child = normalized.rpartition("/")
    return parent or normalized, child or "public_html"


def _rewrite_mode_from_config(content: str, app_type: str) -> str:
    if app_type == "wordpress":
        return "front_controller"
    if app_type == "static":
        return "none"
    if "index.php/$1" in content:
        return "codeigniter"
    if "index.php?_url_=$1" in content:
        return "seohburl"
    # Both spellings: the target gained a leading slash when the rules moved to
    # vhost scope, and toggling WAF on an older vhost must not read as "none" --
    # that silently drops the front controller and 404s every route but /.
    if "$ index.php [QSA,L]" in content or "$ /index.php [QSA,L]" in content:
        return "laravel" if "/public_html/public" in content else "front_controller"
    return "none"


def _php_version_from_config(content: str) -> str | None:
    digits = _first_match(r"(?m)^\s*path\s+/usr/local/lsws/lsphp([0-9]+)/bin/lsphp\s*$", content)
    if not digits or len(digits) < 2:
        return None
    return f"{digits[:-1]}.{digits[-1]}"


def _redirects_from_config(content: str, domain: str) -> list[dict]:
    """Read redirects back out of a rendered vhost.

    Handles both the current `RewriteRule ^ <target>%{REQUEST_URI}` form and the
    older `RewriteRule ^(.*)$ <target>$1` one, so re-rendering a vhost written by
    an earlier build does not silently drop its redirects.
    """
    redirects: list[dict] = []
    pattern = re.compile(
        r"RewriteCond\s+%\{HTTP_HOST\}\s+\^\(www\\\.\)\?(.+?)\$\s+\[NC\]\s*\n"
        r"RewriteRule\s+(?:\^\(\.\*\)\$\s+(?P<old>.+?)\$1|\^\s+(?P<new>.+?)%\{REQUEST_URI\})"
        r"\s+\[R=([0-9]+),L\]",
        re.MULTILINE,
    )
    seen: set[str] = set()
    for match in pattern.finditer(content):
        source = match.group(1).replace(r"\.", ".").strip()
        target = (match.group("old") or match.group("new") or "").strip()
        code = int(match.group(4))
        if source and source != domain and source not in seen:
            seen.add(source)
            redirects.append(
                {"host": source, "source": source, "target": target, "code": code}
            )
    return redirects


def _rewrite_existing_vhost(domain: str, **overrides) -> str:
    safe_domain = _safe_domain(domain)
    existing = read_vhost_config(safe_domain)
    root_path, document_root = _config_document_root(existing)
    php_version = _php_version_from_config(existing)
    proxy_target = _first_match(r"(?m)^# OPANEL PROXY TARGET: (\S+)\s*$", existing)
    if proxy_target:
        app_type = "proxy"
    elif "# Static site: no PHP processor needed" in existing:
        app_type = "static"
    else:
        app_type = "wordpress" if "wp-admin" in existing or "wp-content" in existing else "php"
    kwargs = {
        "app_type": app_type,
        "php_version": php_version or ("8.4" if app_type != "static" else None),
        "document_root": document_root,
        "rewrite_mode": _rewrite_mode_from_config(existing, app_type),
        "custom_directives": "",
        # Redirect sources are listed in vhAliases too (LiteSpeed has to route
        # them here at all), so drop them or a redirect would come back as a
        # plain alias and stop redirecting.
        "aliases": [
            host
            for host in re.findall(r"(?m)^\s*vhAliases\s+(.+?)\s*$", existing)
            if host not in {
                entry.get("host") or entry.get("source")
                for entry in _redirects_from_config(existing, safe_domain)
            }
        ],
        "redirects": _redirects_from_config(existing, safe_domain),
        "waf_enabled": "# OPANEL WAF BEGIN" in existing,
        # Off only where the vhost says so; a vhost from before the switch had it on.
        "lscache": not re.search(r"(?s)# OPANEL LSCACHE BEGIN.*?ls_enabled\s+0", existing),
        "linux_user": _first_match(r"(?m)^\s*extUser\s+(.+?)\s*$", existing) or "www-data",
    }
    if proxy_target:
        kwargs.update(proxy_url=proxy_target,
                      proxy_preserve_host="# OPANEL PROXY HOST: upstream" not in existing)
    cert_path = _first_match(r"(?m)^\s*certFile\s+(.+?)\s*$", existing)
    key_path = _first_match(r"(?m)^\s*keyFile\s+(.+?)\s*$", existing)
    ca_path = _first_match(r"(?m)^\s*CACertFile\s+(.+?)\s*$", existing)
    if cert_path and key_path:
        kwargs.update({
            "ssl_cert_path": cert_path,
            "ssl_key_path": key_path,
            "ssl_ca_path": ca_path,
        })
    kwargs.update(overrides)
    return rewrite_vhost(safe_domain, root_path or f"/home/admin/{safe_domain}", **kwargs)


def update_waf_block(domain: str, enabled: bool) -> str:
    """Compatibility API: re-render an OLS vhost with WAF toggled."""
    return _rewrite_existing_vhost(domain, waf_enabled=bool(enabled))


def update_custom_block(domain: str, custom_directives: str) -> str:
    """Per-domain custom OLS directives are disabled; rewrite without them."""
    validate_custom_directives(custom_directives)
    return _rewrite_existing_vhost(domain, custom_directives="")


# ---------------------------------------------------------------------------
# LSCache: LiteSpeed's page cache, per site
# ---------------------------------------------------------------------------
# The cache module is on server-wide and caches what an application marks
# cacheable (the LiteSpeed Cache plugin, an X-LiteSpeed-Cache-Control header).
# Each vhost turns the lookup on or off and keeps what it stores in a folder of
# its own, so one site's cache can be emptied alone - LiteSpeed sets the
# folder's owner itself. Measured on OpenLiteSpeed 1.8 (2026-10-17): `ls_enabled
# 0` in the vhost's module block turns it off; `storagePath` goes in `param`.
LSCACHE_SITES_DIR = "/usr/local/lsws/cachedata/opanel-sites"


def lscache_dir(domain: str) -> str:
    return f"{LSCACHE_SITES_DIR}/{_safe_domain(domain)}"


# ---------------------------------------------------------------------------
# SSL helpers
# ---------------------------------------------------------------------------
def ssl_paths(domain: str) -> dict[str, str]:
    """Return managed SSL paths for a domain."""
    safe_domain = _safe_domain(domain)
    base = (OPANEL_SSL_DIR / safe_domain).as_posix()
    return {
        "cert": f"{base}/cert.crt",
        "key": f"{base}/privkey.key",
        "ca": f"{base}/ca.crt",
    }


# ---------------------------------------------------------------------------
# Config test
# ---------------------------------------------------------------------------
def test_config() -> bool:
    """Test OLS configuration validity."""
    result = shell.privileged("ols-config-test", check=False, fallback=[
        "bash", "-lc",
        "systemctl restart lshttpd.service 2>/dev/null || "
        "/usr/local/lsws/bin/lswsctrl restart 2>/dev/null",
    ])
    return result.returncode == 0


def reload_service() -> None:
    """Reload OpenLiteSpeed."""
    shell.privileged("ols-reload", check=False, fallback=[
        "bash", "-lc",
        "systemctl restart lshttpd.service 2>/dev/null || "
        "/usr/local/lsws/bin/lswsctrl restart 2>/dev/null || "
        "/usr/local/lsws/bin/openlitespeed restart 2>/dev/null || true",
    ])


# ---------------------------------------------------------------------------
# Log helpers
# ---------------------------------------------------------------------------
def read_log(domain: str, kind: str = "access", lines: int = 200) -> str:
    """Read the last N lines of a site log."""
    safe_domain = _safe_domain(domain)
    safe_kind = _check_log_kind(kind)
    log_file = _log_path(safe_domain, safe_kind)
    if not log_file.exists():
        return ""
    try:
        count = int(lines)
    except (TypeError, ValueError):
        raise ValueError("Log lines must be a number")
    if count < 1 or count > 5000:
        raise ValueError("Log lines must be between 1 and 5000")
    try:
        result = shell.run(["tail", "-n", str(count), str(log_file)], check=False)
        return result.stdout
    except FileNotFoundError:
        return ""


def read_site_log(domain: str, kind: str = "access", lines: int = 200) -> dict:
    safe_domain = _safe_domain(domain)
    safe_kind = _check_log_kind(kind)
    safe_lines = _check_tail_lines(lines)
    path = _log_path(safe_domain, safe_kind)
    if safe_kind == "error":
        # The Error tab merges PHP's error_log (application errors) with the OLS
        # server error log -- see the helper's read_site_log.
        php_log = _php_error_log_path(safe_domain)
        display_path = f"{php_log.as_posix()} + {path.as_posix()}"
        fallback = ["bash", "-lc",
                    f"tail -n {safe_lines} {php_log.as_posix()} {path.as_posix()} 2>/dev/null || true"]
    else:
        display_path = str(path)
        fallback = ["tail", "-n", str(safe_lines), str(path)]
    result = shell.privileged(
        "site-log-read",
        helper_args=[safe_domain, safe_kind, str(safe_lines)],
        check=False,
        fallback=fallback,
    )
    missing = "opanel_LOG_MISSING=1" in (result.stderr or "")
    if result.returncode != 0 and not missing:
        raise RuntimeError((result.stderr or result.stdout or "Cannot read log file").strip())
    return {
        "domain": safe_domain,
        "kind": safe_kind,
        "path": display_path,
        "lines": safe_lines,
        "content": result.stdout or "",
        "exists": not missing,
    }


# ---------------------------------------------------------------------------
# Cache management
# ---------------------------------------------------------------------------
def purge_site_cache(domain: str) -> int:
    """Empty one site's LiteSpeed page cache; how many cached pages it held."""
    safe_domain = _safe_domain(domain)
    result = shell.privileged("lscache-purge", helper_args=[safe_domain], fallback=["echo", '{"files": 0}'])
    try:
        import json as _json
        return int(_json.loads((result.stdout or "").strip() or "{}").get("files", 0))
    except (ValueError, TypeError, AttributeError):
        return 0
