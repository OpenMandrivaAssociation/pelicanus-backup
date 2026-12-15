# SPDX-License-Identifier: GPL-3.0-only
"""Push one new login to every backup host without changing its chroot."""

import json
import os
import stat
import subprocess
import sys
import tempfile

from pelicanus_backup.admin import session_path, settings
from pelicanus_backup.freshness import _hosts
from pelicanus_backup.provision import _install_session
from pelicanus_backup.role import private_file, valid_host_id
from pelicanus_backup.runner import destroy_file, run_captured, shred_tree
from pelicanus_backup.statusfile import redact

POLICY = ("default_root", "chroot", "allow_files", "allow_vault")
REQUIRED = ("access_token", "access_secret", "meta_key", "priv_key_pem")

# Runs on the backup host. The login fields arrive on stdin. The chroot
# already in the host file is written back unchanged.
_REMOTE = """
import json, os, stat, sys
PATH = __PATH__
EXPECTED = {
    "chroot": __CHROOT__,
    "allow_files": False,
    "allow_vault": True,
    "default_root": "vault",
}
POLICY = ("default_root", "chroot", "allow_files", "allow_vault")
REQUIRED = ("access_token", "access_secret", "meta_key", "priv_key_pem")

def fail(msg):
    sys.stderr.write("error: " + msg + "\\n")
    raise SystemExit(1)

try:
    info = os.lstat(PATH)
except OSError:
    fail("missing-session")
if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
    fail("bad-mode")
try:
    with open(PATH, "r", encoding="utf-8") as handle:
        dest = json.load(handle)
    fields = json.load(sys.stdin)
except (OSError, json.JSONDecodeError):
    fail("bad-session")
if not isinstance(dest, dict) or not isinstance(fields, dict):
    fail("bad-session")
if "password" in dest or "password" in fields:
    fail("bad-session")
if any(dest.get(key) != value for key, value in EXPECTED.items()):
    fail("policy-mismatch")
for key in REQUIRED:
    if not isinstance(fields.get(key), str) or not fields[key]:
        fail("bad-session")
merged = dict(dest)
for key, value in fields.items():
    if key in POLICY:
        continue
    merged[key] = value
for key, value in EXPECTED.items():
    merged[key] = dest[key]
tmp = PATH + ".tmp"
try:
    if os.path.lexists(tmp) and not os.path.isdir(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(merged, handle, indent=None)
        handle.write("\\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, PATH)
    os.chmod(PATH, 0o600)
except OSError:
    fail("write-failed")
sys.stdout.write("kept chroot=" + dest["chroot"] + "\\n")
"""


def expected_policy(host_id):
    return {
        "chroot": f"/Pelicanus/Backups/{host_id}",
        "allow_files": False,
        "allow_vault": True,
        "default_root": "vault",
    }


def remote_program(path, host_id):
    """Python program that applies a login on one host."""
    policy = expected_policy(host_id)
    return (
        _REMOTE
        .replace("__PATH__", json.dumps(path))
        .replace("__CHROOT__", json.dumps(policy["chroot"]))
    )


def session_fields(cfg):
    """Login fields from one synccom config. Policy keys are not included."""
    if not isinstance(cfg, dict) or "password" in cfg:
        raise ValueError("bad-session")
    for key in REQUIRED:
        if not isinstance(cfg.get(key), str) or not cfg[key]:
            raise ValueError("bad-session")
    return {key: value for key, value in cfg.items() if key not in POLICY}


def _load(path):
    if not private_file(path):
        raise ValueError("bad-mode")
    with open(path, "r", encoding="utf-8") as handle:
        cfg = json.load(handle)
    if not isinstance(cfg, dict):
        raise ValueError("bad-session")
    return cfg


def _policy_ok(cfg, host_id):
    expected = expected_policy(host_id)
    return all(cfg.get(key) == value for key, value in expected.items())


def remote_config(host_id):
    if not valid_host_id(host_id):
        raise ValueError(host_id)
    pattern = os.environ.get(
        "PELICANUS_REMOTE_CONFIG", "/root/.config/synccom/config.json")
    if "{host}" in pattern:
        return pattern.format(host=host_id)
    return pattern


def _login(synccom, email):
    workdir = tempfile.mkdtemp(prefix="pelicanus-refresh-")
    os.chmod(workdir, 0o700)
    try:
        conf_dir = os.path.join(workdir, ".config", "synccom")
        os.makedirs(conf_dir, mode=0o700)
        os.chmod(os.path.join(workdir, ".config"), 0o700)
        seed = os.path.join(conf_dir, "config.json")
        fd = os.open(seed, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("{}\n")
        env = os.environ.copy()
        env["HOME"] = workdir
        env.pop("RESTIC_PASSWORD", None)
        logged = run_captured([synccom, "login", email], env)
        if logged.returncode != 0 or not private_file(seed):
            return None
        try:
            with open(seed, "r", encoding="utf-8") as handle:
                saved = json.load(handle)
            return session_fields(saved)
        except (OSError, json.JSONDecodeError, ValueError):
            return None
    finally:
        shred_tree(workdir)


def _push(ssh, host_id, fields):
    path = remote_config(host_id)
    script = remote_program(path, host_id)
    proc = subprocess.run(
        [
            ssh, "-o", "BatchMode=yes", "-o", "ConnectTimeout=20",
            f"root@{host_id}", "python", "-c", script,
        ],
        input=json.dumps(fields).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        close_fds=True,
    )
    out = proc.stdout.decode("utf-8", "replace")
    err = redact(proc.stderr.decode("utf-8", "replace"))
    chroot = expected_policy(host_id)["chroot"]
    if proc.returncode != 0 or f"kept chroot={chroot}" not in out.splitlines():
        detail = err.strip() or "ssh-failed"
        print(f"error: {host_id} {detail}", file=sys.stderr)
        return False
    print(f"{host_id} kept chroot={chroot}")
    return True


def _usage():
    print(
        "usage: pelicanus-refresh [--dry-run]\n"
        "\n"
        "SYNC_EMAIL is the account address. The Sync password is the only\n"
        "line on stdin. It is not an argument and it is not written to disk.\n"
        "One login is copied to every host under /root/pelicanus-keys and\n"
        "to root@HOST:/root/.config/synccom/config.json.\n"
        "Each host keeps its own chroot and confinement flags.\n"
        "Backup hosts never log in. --dry-run does not log in and does not\n"
        "contact the hosts.\n"
        "A previous token stays valid until logout prints: "
        "Remote session invalidated."
    )


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in (["-h"], ["--help"]):
        _usage()
        return 0
    if argv not in ([], ["--dry-run"]):
        _usage()
        return 2
    dry = argv == ["--dry-run"]
    cfg = settings()
    hosts = _hosts(cfg.keys_root)
    if not hosts:
        print("error: no hosts", file=sys.stderr)
        return 1
    local = []
    for host_id in hosts:
        path = session_path(cfg.keys_root, host_id)
        try:
            current = _load(path)
        except (OSError, json.JSONDecodeError, ValueError):
            print(f"error: {host_id} bad-mode", file=sys.stderr)
            return 1
        if not _policy_ok(current, host_id):
            print(f"error: {host_id} policy-mismatch", file=sys.stderr)
            return 1
        local.append((host_id, path, current))
    if dry:
        for host_id, _path, current in local:
            print(f"{host_id} chroot={current['chroot']}")
        print("dry-run: no login and no host was changed")
        return 0
    email = os.environ.get("SYNC_EMAIL", "")
    if not email or any(char in email for char in ("\n", "\r", "\x00", " ", ":")):
        print("error: SYNC_EMAIL is missing", file=sys.stderr)
        return 2
    fields = _login(cfg.synccom, email)
    if fields is None:
        print("error: login did not open a session", file=sys.stderr)
        return 1
    ssh = os.environ.get("PELICANUS_SSH", "ssh")
    failed = False
    for host_id, path, _current in local:
        if not _push(ssh, host_id, fields):
            failed = True
            continue
        owned, merged_path = tempfile.mkstemp(prefix="pelicanus-session-")
        try:
            os.chmod(merged_path, 0o600)
            current = _load(path)
            if not _policy_ok(current, host_id):
                print(f"error: {host_id} policy-mismatch", file=sys.stderr)
                failed = True
                continue
            merged = dict(current)
            for key, value in fields.items():
                if key in POLICY:
                    continue
                merged[key] = value
            for key, value in expected_policy(host_id).items():
                merged[key] = current[key]
            with os.fdopen(owned, "w", encoding="utf-8") as handle:
                owned = None
                json.dump(merged, handle)
                handle.write("\n")
            if not _install_session(merged_path, path) or not private_file(path):
                print(f"error: {host_id} keys copy was not installed", file=sys.stderr)
                failed = True
                continue
        finally:
            if owned is not None:
                try:
                    os.close(owned)
                except OSError:
                    pass
            destroy_file(merged_path)
        try:
            installed = _load(path)
        except (OSError, json.JSONDecodeError, ValueError):
            print(f"error: {host_id} keys copy was not installed", file=sys.stderr)
            failed = True
            continue
        if not _policy_ok(installed, host_id):
            print(f"error: {host_id} policy-mismatch", file=sys.stderr)
            failed = True
    if failed:
        return 1
    print("Previous tokens stay valid until logout prints: Remote session invalidated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
