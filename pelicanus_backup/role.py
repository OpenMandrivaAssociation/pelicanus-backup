# SPDX-License-Identifier: GPL-3.0-only
"""Host id, bind address, and session checks for the gateway."""

import os
import re
import stat

# A dotted FQDN. One label may not start or end with a hyphen.
HOST_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
HEX_NAME = re.compile(r"^[0-9a-f]{64}$")
SHARD = re.compile(r"^[0-9a-f]{2}$")
SIZE_RE = re.compile(r"^(\d+)([KMG])?$", re.IGNORECASE)
TYPES = ("data", "index", "keys", "locks", "snapshots")
_SUFFIX = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}


def valid_host_id(value):
    if not isinstance(value, str):
        return False
    if value in ("", ".", "..") or "/" in value or len(value) > 253:
        return False
    return HOST_RE.fullmatch(value) is not None


def parse_bind(text):
    """Return (host, port) for 127.0.0.1 only. Port 0 lets tests pick one."""
    host, sep, port_s = str(text).rpartition(":")
    if sep != ":" or host != "127.0.0.1" or not port_s.isdigit():
        return None
    port = int(port_s)
    if port > 65535:
        return None
    return host, port


def parse_size(text):
    match = SIZE_RE.fullmatch(str(text).strip())
    if match is None:
        return None
    suffix = (match.group(2) or "").upper()
    value = int(match.group(1)) * _SUFFIX[suffix]
    if value <= 0:
        return None
    return value


def private_file(path):
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600


def _auth_problem(username, password):
    """True when a basic-auth pair must not be used as an HTTP header."""
    if not username or not password:
        return True
    if ":" in username:
        return True
    for value in (username, password):
        if any(char in value for char in ("\r", "\n", "\x00")):
            return True
    return False


def role_problem(mod, cfg, host_id, role, append_only):
    """Return a short error string, or None when the session may be used.

    ``chroot_parts`` comes from the loaded synccom module so a path that
    only looks right after dot-segment removal is judged the same way the
    client walks it.
    """
    if role not in ("host", "admin"):
        return "role must be host or admin"
    if role == "host" and not append_only:
        return "host role requires append-only"
    if role == "admin" and append_only:
        return "admin role refuses append-only"
    if not valid_host_id(host_id):
        return "host id must be a dotted name"
    try:
        parts = mod.chroot_parts(cfg)
    except Exception as exc:
        return str(exc)
    if parts != ["Pelicanus", "Backups", host_id]:
        return "session is not confined to this host"
    if mod.cfg_bool(cfg, "allow_files", True):
        return "files access is enabled"
    if role == "host":
        if not mod.cfg_bool(cfg, "allow_vault", True):
            return "vault access is disabled"
        if cfg.get("default_root") != "vault":
            return "default root is not the vault"
    return None
