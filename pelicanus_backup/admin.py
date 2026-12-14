# SPDX-License-Identifier: GPL-3.0-only
"""Paths and process helpers shared by the trusted-machine commands."""

import os
import sys

from pelicanus_backup.role import valid_host_id
from pelicanus_backup.runner import GatewayError, GatewaySession, run_captured
from pelicanus_backup.statusfile import redact


class Settings:
    def __init__(self):
        self.etc = os.environ.get("PELICANUS_ETC", "/etc/pelicanus-backup")
        self.keys_root = os.environ.get("PELICANUS_KEYS_ROOT", "/root/pelicanus-keys")
        self.mirror_root = os.environ.get("PELICANUS_MIRROR_ROOT", "/var/backup/pelicanus")
        self.admin_root = os.environ.get("PELICANUS_ADMIN_ROOT", "/var/cache/pelicanus-admin")
        self.gateway = os.environ.get("PELICANUS_GATEWAY", "/usr/libexec/pelicanus-sync-gateway")
        self.restic = os.environ.get("PELICANUS_RESTIC", "restic")
        self.synccom = os.environ.get("PELICANUS_SYNCCOM", "synccom")
        self.bind = os.environ.get("PELICANUS_BIND", "127.0.0.1:44124")
        self.freshness_state = os.environ.get(
            "PELICANUS_FRESHNESS_STATE", "/var/lib/pelicanus-backup/freshness.json")
        self.includes = os.environ.get(
            "PELICANUS_INCLUDES", os.path.join(self.etc, "includes"))
        self.databases = os.environ.get(
            "PELICANUS_DATABASES", os.path.join(self.etc, "databases"))


def settings():
    return Settings()


def refuse_host(host_id):
    if not valid_host_id(host_id):
        print("error: host id must be a dotted name", file=sys.stderr)
        return False
    return True


def host_path(root, host_id):
    path = os.path.join(root, host_id)
    if os.path.basename(path) != host_id:
        raise ValueError(host_id)
    return path


def session_path(root, host_id):
    return os.path.join(host_path(root, host_id), ".config", "synccom", "config.json")


def password_path(root, host_id):
    return os.path.join(host_path(root, host_id), "password")


def mirror_path(root, host_id):
    return host_path(root, host_id)


def mirror_ready(path):
    return os.path.isfile(os.path.join(path, "config")) and not os.path.islink(os.path.join(path, "config"))


MIRROR_HELP = (
    "Deletion protection starts when the mirror exists. "
    "Until then, root on one host can delete another host's objects."
)


def run_restic(argv, env):
    proc = run_captured(argv, env)
    if proc.stdout:
        sys.stdout.buffer.write(proc.stdout)
    if proc.returncode != 0:
        message = redact(proc.stderr.decode("utf-8", "replace")) or "restic-failed"
        print(message, file=sys.stderr)
    return proc.returncode


def open_admin(cfg, host_id, password_file):
    home = host_path(cfg.keys_root, host_id)
    cache = os.path.join(cfg.admin_root, host_id, "objects")
    spool = os.path.join(cfg.admin_root, host_id, "spool")
    try:
        session = GatewaySession(
            role="admin",
            host_id=host_id,
            password_file=password_file,
            bind=cfg.bind,
            cache=cache,
            cache_limit="50G",
            spool=spool,
            home=home,
            gateway=cfg.gateway,
            synccom=cfg.synccom if os.path.isabs(cfg.synccom) else None,
        )
    except GatewayError as exc:
        print(redact(exc.message) or "gateway-failed", file=sys.stderr)
        return None
    try:
        session.start()
        session.probe()
    except GatewayError as exc:
        session.close()
        print(redact(exc.message) or "gateway-failed", file=sys.stderr)
        return None
    return session


def cloud_env(session, password_file, cache_dir):
    from pelicanus_backup.runner import restic_cloud_env
    return restic_cloud_env(session, password_file, cache_dir)
