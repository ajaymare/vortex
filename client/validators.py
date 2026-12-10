"""Input validators for values that end up in subprocess argv or shell strings."""
import re
import ipaddress

_HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?'
    r'(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$')
_USERNAME_RE = re.compile(r'^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$')


def valid_host(value):
    """True for a hostname or IP literal. Never starts with '-', no shell metachars."""
    if not isinstance(value, str) or not value or value.startswith('-'):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(_HOSTNAME_RE.match(value))


def valid_username(value):
    return isinstance(value, str) and bool(_USERNAME_RE.match(value))


def valid_port(value):
    try:
        return 1 <= int(value) <= 65535
    except (TypeError, ValueError):
        return False


def check_job_config(config):
    """Validate host-like fields of a traffic job config. Returns an error string or None."""
    host = config.get('host')
    if host not in (None, '') and not valid_host(host):
        return f"Invalid host: {host!r}"
    user = config.get('username')
    if user not in (None, '') and not valid_username(user):
        return f"Invalid username: {user!r}"
    proxy = config.get('_proxy')
    if proxy:
        if not valid_host(proxy.get('host', '')):
            return f"Invalid proxy host: {proxy.get('host')!r}"
        if not valid_port(proxy.get('port', 0)):
            return "Invalid proxy port"
    for key in ('url', 'urls'):
        raw = config.get(key)
        if isinstance(raw, str):
            for u in raw.replace(',', '\n').split('\n'):
                u = u.strip()
                if u and not re.match(r'^https?://', u, re.I):
                    return f"Invalid URL (must start with http:// or https://): {u[:80]!r}"
    return None
