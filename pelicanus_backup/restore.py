# SPDX-License-Identifier: GPL-3.0-only
"""Restore one snapshot. The host does not have to be up."""

import os
import re
import sys

from pelicanus_backup.admin import (
    MIRROR_HELP,
    cloud_env,
    mirror_path,
    mirror_ready,
    open_admin,
    password_path,
    refuse_host,
    run_restic,
    settings,
)
from pelicanus_backup.role import private_file
from pelicanus_backup.runner import REST_FLAGS

_SNAPSHOT = re.compile(r"^[0-9a-f]{8,64}$")


def _target_ok(target):
    if not target.startswith("/") or target == "/":
        return False
    parts = target.split("/")
    return not any(part in ("", ".", "..") for part in parts[1:])


def _include_ok(path):
    if not path or "\n" in path or "\r" in path or "\x00" in path:
        return False
    return ".." not in path.split("/")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    from_mirror = False
    include = None
    args = []
    index = 0
    while index < len(argv):
        item = argv[index]
        if item in ("-h", "--help"):
            print(
                "usage: pelicanus-restore [--from-mirror] HOST_ID SNAPSHOT TARGET [--include PATH]\n"
                "\n"
                "SNAPSHOT is the restic id. TARGET is an absolute directory.\n"
                "The admin gateway uses /root/pelicanus-keys/HOST_ID as HOME.\n"
                "--from-mirror reads /var/backup/pelicanus/HOST_ID and does not\n"
                "open the cloud repository.\n"
                "\n"
                + MIRROR_HELP
            )
            return 0
        if item == "--from-mirror":
            from_mirror = True
            index += 1
            continue
        if item == "--include":
            if index + 1 >= len(argv):
                return 2
            include = argv[index + 1]
            index += 2
            continue
        args.append(item)
        index += 1
    if len(args) != 3 or not refuse_host(args[0]):
        print("error: usage: pelicanus-restore HOST_ID SNAPSHOT TARGET", file=sys.stderr)
        return 2
    host_id, snapshot, target = args
    if _SNAPSHOT.fullmatch(snapshot) is None:
        print("error: snapshot id is not hex", file=sys.stderr)
        return 2
    if not _target_ok(target) or (include is not None and not _include_ok(include)):
        print("error: target is refused", file=sys.stderr)
        return 2
    cfg = settings()
    password = password_path(cfg.keys_root, host_id)
    if not private_file(password):
        print("error: bad-mode", file=sys.stderr)
        return 1
    if os.path.lexists(target) and os.path.islink(target):
        print("error: target is a symlink", file=sys.stderr)
        return 1
    os.makedirs(target, mode=0o700, exist_ok=True)

    local = mirror_path(cfg.mirror_root, host_id)
    if from_mirror:
        if not mirror_ready(local):
            print("error: mirror is absent", file=sys.stderr)
            print(MIRROR_HELP, file=sys.stderr)
            return 1
        argv = [
            cfg.restic, "restore", snapshot,
            "--repo", local,
            "--password-file", password,
            "--target", target,
        ]
        if include:
            argv.extend(["--include", include])
        env = os.environ.copy()
        env.pop("RESTIC_PASSWORD", None)
        env.pop("RESTIC_REPOSITORY", None)
        env.pop("RESTIC_REPOSITORY_FILE", None)
        env["RESTIC_PASSWORD_FILE"] = password
        env["RESTIC_REPOSITORY"] = local
        return run_restic(argv, env)

    session = open_admin(cfg, host_id, password)
    if session is None:
        return 1
    try:
        argv = [
            cfg.restic, "restore", snapshot,
            "--repo", session.repo_url,
            "--password-file", password,
            "--target", target,
            *REST_FLAGS,
        ]
        if include:
            argv.extend(["--include", include])
        cache = os.path.join(cfg.admin_root, host_id, "restic")
        return run_restic(argv, cloud_env(session, password, cache))
    finally:
        session.close()


if __name__ == "__main__":
    sys.exit(main())
