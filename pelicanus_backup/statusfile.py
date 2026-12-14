# SPDX-License-Identifier: GPL-3.0-only
"""Atomic /var/lib/pelicanus-backup/status.json updates."""

import json
import os
import re
import tempfile

from pelicanus_backup.clock import format_z, now_utc
from pelicanus_backup.role import valid_host_id

_SECRET = re.compile(
    r"(access_token|access_secret|meta_key|priv_key_pem|password)"
    r"[\"']?\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_AUTH = re.compile(
    r"Authorization:\s*(?:[Bb]asic\s+)?\S+",
    re.IGNORECASE,
)
_SESSION = re.compile(r"\S*/\.config/synccom\S*")


def redact(text):
    """Shorten a restic or gateway line and drop credential-shaped text."""
    if not text:
        return ""
    flat = " ".join(str(text).split())
    flat = _SESSION.sub("[session]", flat)
    flat = _AUTH.sub("Authorization:[redacted]", flat)
    flat = _SECRET.sub(r"\1=[redacted]", flat)
    if len(flat) > 180:
        flat = flat[:180]
    return flat


def _load(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, json.JSONDecodeError, UnicodeError):
        return {}
    return doc if isinstance(doc, dict) else {}


def atomic_json(path, doc, mode=0o644):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o755, exist_ok=True)
    os.chmod(directory, 0o755)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".status-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def write_status(path, host_id, error, *, success=False, snapshot_id=None,
                 data_added=None, data_added_packed=None, moment=None):
    """Rewrite the status file. A failed run keeps the previous success."""
    previous = _load(path)
    when = format_z(moment or now_utc())
    stored_host = host_id if valid_host_id(host_id) else None
    doc = {
        "host_id": stored_host,
        "last_attempt": when,
        "last_success": previous.get("last_success"),
        "snapshot_id": previous.get("snapshot_id"),
        "data_added": previous.get("data_added"),
        "data_added_packed": previous.get("data_added_packed"),
        "error": error,
    }
    if success:
        doc["last_success"] = when
        doc["snapshot_id"] = snapshot_id
        doc["data_added"] = data_added
        doc["data_added_packed"] = data_added_packed
    atomic_json(path, doc)
    return doc
