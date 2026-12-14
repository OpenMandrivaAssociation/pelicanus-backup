# SPDX-License-Identifier: GPL-3.0-only
"""Alert when a host snapshot is older than 36 hours, or the count jumps."""

import datetime
import json
import os
import subprocess
import sys

from pelicanus_backup.admin import (
    cloud_env,
    open_admin,
    password_path,
    session_path,
    settings,
)
from pelicanus_backup.clock import format_z, now_utc, parse_time
from pelicanus_backup.role import private_file, valid_host_id
from pelicanus_backup.runner import REST_FLAGS
from pelicanus_backup.statusfile import atomic_json

MAX_AGE = datetime.timedelta(hours=36)
MAX_JUMP = 2


def _previous_count(value):
    """Stored counts are ints. Anything else is treated as a first run."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdecimal():
        return int(value)
    return None


def judge(snapshots, previous_count, now):
    """Return (ok, snapshot_id, time_text, count, reason)."""
    if not isinstance(snapshots, list) or not snapshots:
        return False, None, None, 0, "no-snapshot"
    newest = None
    newest_time = None
    for item in snapshots:
        if not isinstance(item, dict) or "time" not in item:
            return False, None, None, len(snapshots), "bad-snapshot"
        try:
            moment = parse_time(item["time"])
        except (TypeError, ValueError):
            return False, None, None, len(snapshots), "bad-snapshot"
        if newest_time is None or moment > newest_time:
            newest_time = moment
            newest = item
    count = len(snapshots)
    snapshot_id = newest.get("id") or newest.get("short_id")
    time_text = newest.get("time")
    previous = _previous_count(previous_count)
    if previous is not None and count - previous > MAX_JUMP:
        return False, snapshot_id, time_text, count, "count-jump"
    if now - newest_time > MAX_AGE:
        return False, snapshot_id, time_text, count, "stale"
    return True, snapshot_id, time_text, count, None


def _hosts(keys_root):
    try:
        names = os.listdir(keys_root)
    except OSError:
        return []
    found = []
    for name in names:
        if not valid_host_id(name):
            continue
        if not os.path.isdir(os.path.join(keys_root, name)):
            continue
        found.append(name)
    return sorted(found)


def _load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, json.JSONDecodeError, UnicodeError):
        return {}
    hosts = doc.get("hosts") if isinstance(doc, dict) else None
    return hosts if isinstance(hosts, dict) else {}


def _log(line):
    print(line, file=sys.stderr)
    try:
        subprocess.run(
            ["logger", "-t", "pelicanus-freshness", "-p", "user.err", "--", line],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return


def _snapshots(cfg, session, host_id, password):
    cache = os.path.join(cfg.admin_root, host_id, "restic")
    env = cloud_env(session, password, cache)
    from pelicanus_backup.runner import run_captured
    proc = run_captured(
        [
            cfg.restic, "snapshots",
            "--host", host_id,
            "--json",
            "--repo", session.repo_url,
            "--password-file", password,
            *REST_FLAGS,
        ],
        env,
    )
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return None
    return data


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in (["-h"], ["--help"]):
        print(
            "usage: pelicanus-freshness\n"
            "\n"
            "For each host under /root/pelicanus-keys, list snapshots through\n"
            "that host's admin gateway. Exit 1 when the newest snapshot is\n"
            "older than 36 hours, or when the count grew by more than 2 since\n"
            "the last successful check. The timer is installed and not enabled.\n"
        )
        return 0
    if argv:
        print("error: pelicanus-freshness takes no arguments", file=sys.stderr)
        return 2
    cfg = settings()
    hosts = _hosts(cfg.keys_root)
    if not hosts:
        _log("no hosts")
        return 1
    state = _load_state(cfg.freshness_state)
    now = now_utc()
    failed = False
    for host_id in hosts:
        password = password_path(cfg.keys_root, host_id)
        session_file = session_path(cfg.keys_root, host_id)
        if not private_file(password) or not private_file(session_file):
            _log(f"host={host_id} snapshot_id= time= count=0")
            failed = True
            continue
        session = open_admin(cfg, host_id, password)
        if session is None:
            _log(f"host={host_id} snapshot_id= time= count=0")
            failed = True
            continue
        try:
            snapshots = _snapshots(cfg, session, host_id, password)
        finally:
            session.close()
        previous = state.get(host_id) if isinstance(state.get(host_id), dict) else {}
        previous_count = previous.get("count") if isinstance(previous, dict) else None
        if snapshots is None:
            _log(f"host={host_id} snapshot_id= time= count=0")
            failed = True
            continue
        ok, snapshot_id, time_text, count, reason = judge(snapshots, previous_count, now)
        if not ok:
            _log(
                f"host={host_id} snapshot_id={snapshot_id or ''} "
                f"time={time_text or ''} count={count}"
            )
            failed = True
            continue
        state[host_id] = {
            "count": count,
            "snapshot_id": snapshot_id,
            "time": time_text,
        }
    try:
        atomic_json(cfg.freshness_state, {"hosts": state})
    except OSError:
        print("status-unwritable", file=sys.stderr)
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
