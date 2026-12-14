# SPDX-License-Identifier: GPL-3.0-only
"""Forget and prune one host. The default is a dry run."""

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
from pelicanus_backup.runner import KEEP, REST_FLAGS


def _forget(cfg, host_id, password, repo, *, cloud, commit, env):
    argv = [
        cfg.restic, "forget",
        "--repo", repo,
        "--password-file", password,
        "--host", host_id,
        "--group-by", "host",
        *KEEP,
    ]
    if cloud:
        argv.extend(REST_FLAGS)
    if not commit:
        argv.append("--dry-run")
    return run_restic(argv, env)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    commit = False
    cloud = True
    local = True
    host_id = None
    for item in argv:
        if item in ("-h", "--help"):
            print(
                "usage: pelicanus-retain HOST_ID [--commit] [--cloud-only|--local-only]\n"
                "\n"
                "The default is a dry run. It prints the keep and remove plan and\n"
                "does not change either repository. --commit applies it. Run pelicanus-mirror\n"
                "before the first cloud --commit.\n"
                "\n"
                "Keep every snapshot from the last 14 days, then 14 dailies,\n"
                "12 monthlies, and 3 yearlies. Prune removes only packs that\n"
                "nothing references.\n"
                "\n"
                + MIRROR_HELP
            )
            return 0
        if item == "--commit":
            commit = True
            continue
        if item == "--cloud-only":
            local = False
            continue
        if item == "--local-only":
            cloud = False
            continue
        if item.startswith("-") or host_id is not None:
            print("error: usage: pelicanus-retain HOST_ID", file=sys.stderr)
            return 2
        host_id = item
    if not cloud and not local:
        print("error: --cloud-only and --local-only cannot be combined", file=sys.stderr)
        return 2
    if host_id is None:
        print("error: usage: pelicanus-retain HOST_ID", file=sys.stderr)
        return 2
    if not refuse_host(host_id):
        return 2
    cfg = settings()
    password = password_path(cfg.keys_root, host_id)
    if not private_file(password):
        print("error: bad-mode", file=sys.stderr)
        return 1
    local_repo = mirror_path(cfg.mirror_root, host_id)
    has_mirror = mirror_ready(local_repo)
    if local and not has_mirror:
        print("error: mirror is absent", file=sys.stderr)
        print(MIRROR_HELP, file=sys.stderr)
        return 1
    if cloud and commit and not has_mirror:
        print("error: refusing to forget the cloud repository without a mirror", file=sys.stderr)
        print(MIRROR_HELP, file=sys.stderr)
        return 1

    if cloud:
        session = open_admin(cfg, host_id, password)
        if session is None:
            return 1
        try:
            cache = os.path.join(cfg.admin_root, host_id, "restic")
            code = _forget(
                cfg, host_id, password, session.repo_url,
                cloud=True, commit=commit,
                env=cloud_env(session, password, cache),
            )
        finally:
            session.close()
        if code != 0:
            return code
    if local:
        env = os.environ.copy()
        env.pop("RESTIC_PASSWORD", None)
        env.pop("RESTIC_REPOSITORY", None)
        env.pop("RESTIC_REPOSITORY_FILE", None)
        env["RESTIC_PASSWORD_FILE"] = password
        env["RESTIC_REPOSITORY"] = local_repo
        env["RESTIC_HOST"] = host_id
        code = _forget(
            cfg, host_id, password, local_repo,
            cloud=False, commit=commit, env=env,
        )
        if code != 0:
            return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
