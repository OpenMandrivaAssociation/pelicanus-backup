# SPDX-License-Identifier: GPL-3.0-only
"""Copy one cloud repository onto the local disk. This does not prune."""

import os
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
from pelicanus_backup.runner import REST_FLAGS, _private_dir


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in (["-h"], ["--help"]):
        print(
            "usage: pelicanus-mirror HOST_ID\n"
            "\n"
            "Copy the cloud repository into /var/backup/pelicanus/HOST_ID.\n"
            "The copy does not prune. Run pelicanus-retain afterwards.\n"
            "The first run inits the local repository with this host's\n"
            "restic password. That is a new master key, not a byte copy.\n"
            "\n"
            + MIRROR_HELP
        )
        return 0
    if len(argv) != 1 or not refuse_host(argv[0]):
        print("error: usage: pelicanus-mirror HOST_ID", file=sys.stderr)
        return 2
    host_id = argv[0]
    cfg = settings()
    password = password_path(cfg.keys_root, host_id)
    if not private_file(password):
        print("error: bad-mode", file=sys.stderr)
        return 1
    local = mirror_path(cfg.mirror_root, host_id)
    if os.path.islink(local) or os.path.islink(os.path.join(local, "config")):
        print("error: mirror path is a symlink", file=sys.stderr)
        return 1
    _private_dir(os.path.dirname(local))
    if not mirror_ready(local):
        _private_dir(local)
        env = os.environ.copy()
        env.pop("RESTIC_PASSWORD", None)
        env.pop("RESTIC_REPOSITORY", None)
        env.pop("RESTIC_REPOSITORY_FILE", None)
        env["RESTIC_PASSWORD_FILE"] = password
        env["RESTIC_REPOSITORY"] = local
        code = run_restic(
            [cfg.restic, "init", "--repo", local, "--password-file", password],
            env,
        )
        if code != 0:
            return code
    session = open_admin(cfg, host_id, password)
    if session is None:
        return 1
    try:
        cache = os.path.join(cfg.admin_root, host_id, "restic")
        code = run_restic(
            [
                cfg.restic, "copy",
                "--from-repo", session.repo_url,
                "--from-password-file", password,
                "--repo", local,
                "--password-file", password,
                *REST_FLAGS,
            ],
            cloud_env(session, password, cache),
        )
    finally:
        session.close()
    if code != 0:
        return code
    print("Copy finished. pelicanus-mirror does not prune.")
    print("Run pelicanus-retain " + host_id + " and read the plan before --commit.")
    print(MIRROR_HELP)
    return 0


if __name__ == "__main__":
    sys.exit(main())
