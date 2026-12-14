# SPDX-License-Identifier: GPL-3.0-only
"""Mint one chrooted session. The Sync password is not stored."""

import json
import os
import stat
import subprocess
import sys
import tempfile

from pelicanus_backup.admin import (
    MIRROR_HELP,
    password_path,
    refuse_host,
    session_path,
    settings,
)
from pelicanus_backup.clock import format_z, now_utc
from pelicanus_backup.dumps import DumpFailure, parse_databases, parse_includes
from pelicanus_backup.role import private_file
from pelicanus_backup.runner import run_captured, shred_tree

_POLICY = ("chroot", "allow_files", "allow_vault", "default_root")


def _read_text(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _ready(cfg):
    if not os.path.isfile(cfg.includes):
        print("error: no-includes", file=sys.stderr)
        return False
    try:
        paths = parse_includes(_read_text(cfg.includes))
    except (OSError, ValueError):
        print("error: bad-include", file=sys.stderr)
        return False
    if not paths:
        print("error: no-includes", file=sys.stderr)
        return False
    if not os.path.isfile(cfg.databases):
        print("error: missing-databases", file=sys.stderr)
        return False
    try:
        parse_databases(_read_text(cfg.databases))
    except (OSError, DumpFailure):
        print("error: bad-database", file=sys.stderr)
        return False
    return True


def _seed(host_id):
    return {
        "chroot": f"/Pelicanus/Backups/{host_id}",
        "allow_files": False,
        "allow_vault": True,
        "default_root": "vault",
    }


def _policy_ok(cfg, host_id):
    if not isinstance(cfg, dict) or "password" in cfg:
        return False
    expected = _seed(host_id)
    if any(cfg.get(key) != expected[key] for key in _POLICY):
        return False
    for key in ("access_token", "access_secret", "meta_key", "priv_key_pem"):
        if not isinstance(cfg.get(key), str) or not cfg[key]:
            return False
    return True


def _install_session(src, dest):
    directory = os.path.dirname(dest)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    # dest is <keys>/<host>/.config/synccom/config.json
    host_dir = os.path.dirname(os.path.dirname(directory))
    for folder in (host_dir, os.path.dirname(directory), directory):
        os.chmod(folder, 0o700)
    if os.path.lexists(dest):
        info = os.lstat(dest)
        if not stat.S_ISREG(info.st_mode):
            return False
        stamp = format_z(now_utc()).replace(":", "")
        kept = None
        for number in range(100):
            suffix = stamp if number == 0 else f"{stamp}-{number}"
            previous = os.path.join(
                host_dir, "previous-" + suffix, ".config", "synccom")
            target = os.path.join(previous, "config.json")
            if os.path.lexists(target):
                continue
            try:
                os.makedirs(previous, mode=0o700, exist_ok=True)
                os.chmod(previous, 0o700)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with open(dest, "rb") as handle:
                    data = handle.read()
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
            except FileExistsError:
                continue
            except OSError:
                return False
            os.chmod(target, 0o600)
            kept = target
            break
        if kept is None:
            return False
        print(f"Previous session kept at {kept}")
        print(
            "Keep that copy until logout prints: Remote session invalidated. "
            "A network error removes the local file the same way a failed "
            "revocation does. Do not log out the new session."
        )
    with open(src, "rb") as handle:
        data = handle.read()
    tmp = dest + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
    os.chmod(dest, 0o600)
    return True


def _password(path):
    if os.path.lexists(path):
        if not private_file(path) or os.path.getsize(path) == 0:
            print("error: bad-mode", file=sys.stderr)
            return False
        print(f"Restic password: {path}")
        return True
    parent = os.path.dirname(path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    os.chmod(parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        proc = subprocess.run(
            ["openssl", "rand", "-base64", "48"],
            stdout=fd,
            stderr=subprocess.PIPE,
            check=False,
        )
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    if proc.returncode != 0 or os.path.getsize(path) == 0:
        try:
            os.unlink(path)
        except OSError:
            pass
        print("error: password was not created", file=sys.stderr)
        return False
    print(f"Restic password: {path}")
    return True


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in ([], ["-h"], ["--help"]):
        print(
            "usage: pelicanus-provision HOST_ID\n"
            "\n"
            "HOST_ID is the FQDN. SYNC_EMAIL is the account address.\n"
            "The Sync password is the only line on stdin. It is not an\n"
            "argument and it is not written to disk.\n"
            "\n"
            + MIRROR_HELP
        )
        return 0 if argv else 2
    if len(argv) != 1 or not refuse_host(argv[0]):
        return 2
    host_id = argv[0]
    email = os.environ.get("SYNC_EMAIL", "")
    if not email or any(char in email for char in ("\n", "\r", "\x00", " ", ":")):
        print("error: SYNC_EMAIL is missing", file=sys.stderr)
        return 2
    cfg = settings()
    if not _ready(cfg):
        return 1
    password = password_path(cfg.keys_root, host_id)
    if os.path.lexists(password) and not private_file(password):
        print("error: bad-mode", file=sys.stderr)
        return 1
    dest = session_path(cfg.keys_root, host_id)
    if os.path.lexists(dest) and os.path.islink(dest):
        print("error: session path is a symlink", file=sys.stderr)
        return 1

    if not _password(password):
        return 1
    print(f"synccom mkdir -p /Pelicanus/Backups/{host_id}")
    made = run_captured(
        [cfg.synccom, "mkdir", "-p", f"/Pelicanus/Backups/{host_id}"],
        os.environ.copy(),
        stdin=subprocess.DEVNULL,
    )
    if made.returncode != 0:
        print("error: mkdir failed", file=sys.stderr)
        return 1

    workdir = tempfile.mkdtemp(prefix="pelicanus-provision-")
    os.chmod(workdir, 0o700)
    try:
        conf_dir = os.path.join(workdir, ".config", "synccom")
        os.makedirs(conf_dir, mode=0o700)
        os.chmod(os.path.join(workdir, ".config"), 0o700)
        os.chmod(conf_dir, 0o700)
        seed_path = os.path.join(conf_dir, "config.json")
        fd = os.open(seed_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(_seed(host_id), handle)
            handle.write("\n")
        print(f"HOME={workdir} synccom login {email}")
        env = os.environ.copy()
        env["HOME"] = workdir
        env.pop("RESTIC_PASSWORD", None)
        logged = run_captured([cfg.synccom, "login", email], env)
        if logged.returncode != 0 or not private_file(seed_path):
            print("error: login did not open a session", file=sys.stderr)
            return 1
        try:
            with open(seed_path, "r", encoding="utf-8") as handle:
                saved = json.load(handle)
        except (OSError, json.JSONDecodeError):
            print("error: session file is unusable", file=sys.stderr)
            return 1
        if not _policy_ok(saved, host_id):
            print("error: session is not confined", file=sys.stderr)
            return 1
        if not _install_session(seed_path, dest) or not private_file(dest):
            print("error: session was not installed", file=sys.stderr)
            return 1
    finally:
        shred_tree(workdir)

    print(f"Installed session: {dest}")
    print(f"Copy the session to root@{host_id}:/root/.config/synccom/config.json mode 0600.")
    print(f"Copy the restic password to root@{host_id}:/etc/pelicanus-backup/password mode 0600.")
    print("Copy includes and databases, and set HOST_ID in backup.conf.")
    print("Do not copy the Sync password to the host. Backup hosts never log in.")
    print(
        "Keep a second copy of an old session until logout prints: "
        "Remote session invalidated. A network error removes the local file "
        "the same way a failed revocation does. Do not log out the new session."
    )
    print("The host is ready for a hand run of pelicanus-backup. The timer stays disabled.")
    print(MIRROR_HELP)
    return 0


if __name__ == "__main__":
    sys.exit(main())
