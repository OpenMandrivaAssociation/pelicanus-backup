# SPDX-License-Identifier: GPL-3.0-only
"""Daily host backup. No login, no forget, and no prune."""

import json
import os
import sys

from pelicanus_backup.clock import format_z, now_utc
from pelicanus_backup.dumps import (
    DumpFailure,
    execute,
    parse_databases,
    parse_includes,
    validate,
)
from pelicanus_backup.httpapi import HttpFailure, delete, list_names
from pelicanus_backup.plan import init_action
from pelicanus_backup.role import HEX_NAME, parse_bind, private_file, valid_host_id
from pelicanus_backup.runner import (
    GatewayError,
    GatewaySession,
    quote_path,
    restic_cloud_env,
    run_captured,
)
from pelicanus_backup.statusfile import redact, write_status

_CONF_KEYS = ("HOST_ID", "INCLUDES", "DATABASES", "DUMP_DIR", "EXCLUDE_FILE")
_BLOCKED = {
    "blocked-no-config": "snapshots exist and config does not",
    "blocked-empty-keys": "snapshots exist and keys are empty",
}


class JobError(Exception):
    def __init__(self, code, error, journal=None):
        super().__init__(error)
        self.code = int(code)
        self.error = error
        self.journal = error if journal is None else journal


def parse_conf(text):
    found = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key in _CONF_KEYS:
            found[key] = value.strip()
    return found


def _summary(stdout):
    found = None
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("message_type") == "summary":
            found = obj
    return found


class HostJob:
    def __init__(self):
        etc = os.environ.get("PELICANUS_ETC", "/etc/pelicanus-backup")
        self.etc = etc
        self.conf_path = os.environ.get("PELICANUS_BACKUP_CONF", os.path.join(etc, "backup.conf"))
        self.password_file = os.environ.get(
            "PELICANUS_PASSWORD_FILE", os.path.join(etc, "password"))
        self.sync_config = os.environ.get(
            "PELICANUS_SYNC_CONFIG", "/root/.config/synccom/config.json")
        self.status_path = os.environ.get(
            "PELICANUS_STATUS", "/var/lib/pelicanus-backup/status.json")
        self.gateway_bin = os.environ.get(
            "PELICANUS_GATEWAY", "/usr/libexec/pelicanus-sync-gateway")
        self.restic_bin = os.environ.get("PELICANUS_RESTIC", "restic")
        self.synccom_bin = os.environ.get("PELICANUS_SYNCCOM", "synccom")
        self.bind = os.environ.get("PELICANUS_BIND", "127.0.0.1:44124")
        self.cache = os.environ.get(
            "PELICANUS_CACHE", "/var/cache/pelicanus-backup/objects")
        self.spool = os.environ.get(
            "PELICANUS_SPOOL", "/var/cache/pelicanus-backup/spool")
        self.restic_cache = os.environ.get(
            "PELICANUS_RESTIC_CACHE", "/var/cache/pelicanus-backup/restic")
        self.defaults_file = os.environ.get(
            "PELICANUS_MARIADB_CNF", os.path.join(etc, "mariadb-dump.cnf"))
        self.host_id = None
        self.home = None
        self.includes = []
        self.entries = []
        self.dump_dir = None
        self.exclude_file = None
        self.dumped = False
        self.session = None
        self._wrote = False

    def close(self):
        if self.session is not None:
            self.session.close()
            self.session = None

    def _record(self, error, success=False, snapshot_id=None,
                data_added=None, data_added_packed=None):
        try:
            write_status(
                self.status_path,
                self.host_id,
                error,
                success=success,
                snapshot_id=snapshot_id,
                data_added=data_added,
                data_added_packed=data_added_packed,
            )
            self._wrote = True
        except OSError:
            print("status-unwritable", file=sys.stderr)

    def _need_file(self, path, error):
        if not os.path.lexists(path):
            raise JobError(1, error)

    def _need_private(self, path, missing, bad):
        if not os.path.lexists(path):
            raise JobError(1, missing)
        if not private_file(path):
            raise JobError(1, bad)
        try:
            if os.path.getsize(path) == 0:
                raise JobError(1, bad)
        except OSError as exc:
            raise JobError(1, bad) from exc

    def _load_config(self):
        self._need_file(self.conf_path, "missing-backup-conf")
        try:
            with open(self.conf_path, "r", encoding="utf-8") as handle:
                conf = parse_conf(handle.read())
        except OSError as exc:
            raise JobError(1, "missing-backup-conf") from exc
        self.host_id = conf.get("HOST_ID") or None
        if not valid_host_id(self.host_id):
            self.host_id = None
            raise JobError(1, "bad-host-id")
        self.dump_dir = conf.get("DUMP_DIR") or ""
        self.exclude_file = conf.get("EXCLUDE_FILE") or ""
        includes_path = conf.get("INCLUDES") or ""
        databases_path = conf.get("DATABASES") or ""
        if not includes_path or not os.path.lexists(includes_path):
            raise JobError(1, "no-includes")
        if not databases_path or not os.path.lexists(databases_path):
            raise JobError(1, "missing-databases")
        if not self.exclude_file or not os.path.lexists(self.exclude_file):
            raise JobError(1, "missing-excludes")
        if not self.dump_dir:
            raise JobError(1, "bad-conf")
        try:
            with open(includes_path, "r", encoding="utf-8") as handle:
                self.includes = parse_includes(handle.read())
        except ValueError as exc:
            raise JobError(1, "bad-include") from exc
        if not self.includes:
            raise JobError(1, "no-includes")
        try:
            with open(databases_path, "r", encoding="utf-8") as handle:
                self.entries = parse_databases(handle.read())
            if self.entries:
                validate(self.entries, self.dump_dir, self.defaults_file)
        except DumpFailure as exc:
            raise JobError(
                1, "dump-failed", f"dump-failed {exc.kind} {exc.name}") from exc

    def _session_home(self):
        suffix = "/.config/synccom/config.json"
        if not self.sync_config.endswith(suffix):
            raise JobError(1, "bad-session-path")
        home = self.sync_config[:-len(suffix)]
        if not home.startswith("/"):
            raise JobError(1, "bad-session-path")
        self.home = home

    def _preflight(self):
        env = os.environ.copy()
        env["HOME"] = self.home
        env.pop("RESTIC_PASSWORD", None)
        proc = run_captured([self.synccom_bin, "ls", "/"], env)
        if proc.returncode == 0:
            return
        err = proc.stderr.decode("utf-8", "replace")
        if "Session expired" in err:
            raise JobError(
                2,
                "session-expired",
                "Session expired. Renew the session on the trusted machine. "
                "Do not log in on this host.",
            )
        raise JobError(1, "synccom-ls-failed", "synccom ls failed")

    def _open_gateway(self):
        if parse_bind(self.bind) is None or parse_bind(self.bind)[1] == 0:
            raise JobError(1, "bad-bind")
        try:
            self.session = GatewaySession(
                role="host",
                host_id=self.host_id,
                password_file=self.password_file,
                bind=self.bind,
                cache=self.cache,
                cache_limit="2G",
                spool=self.spool,
                home=self.home,
                gateway=self.gateway_bin,
                synccom=self.synccom_bin,
            )
            self.session.start()
            return self.session.probe()
        except GatewayError as exc:
            raise JobError(1, redact(exc.message) or "gateway-failed") from exc

    def _lists(self):
        try:
            keys = list_names(
                self.session.base, "keys",
                self.session.username, self.session.password)
            snaps = list_names(
                self.session.base, "snapshots",
                self.session.username, self.session.password)
        except HttpFailure as exc:
            raise JobError(1, "list-failed") from exc
        return keys, snaps

    def _delete(self, path):
        try:
            status = delete(
                self.session.base, path,
                self.session.username, self.session.password)
        except HttpFailure as exc:
            raise JobError(1, "repair-delete-failed") from exc
        if status != 200:
            raise JobError(1, "repair-delete-failed")

    def _init_repo(self, config_status):
        keys, snaps = self._lists()
        action = init_action(config_status, keys, snaps)
        if action in _BLOCKED:
            raise JobError(1, "init-blocked", _BLOCKED[action])
        if action == "bad-state":
            raise JobError(1, "bad-state")
        if action == "delete-config":
            self._delete("/config")
        elif action == "delete-keys":
            for name in keys:
                if HEX_NAME.fullmatch(name) is None:
                    raise JobError(1, "list-failed")
                self._delete("/keys/" + quote_path(name))
        if action == "ready":
            return
        code, _out, err = self._restic(["init", "--stuck-request-timeout", "30m", "-o", "rest.connections=1"])
        if code != 0:
            message = redact(err.decode("utf-8", "replace")) or "restic-init-failed"
            raise JobError(1, message)

    def _restic(self, args):
        env = restic_cloud_env(self.session, self.password_file, self.restic_cache)
        proc = run_captured([self.restic_bin, *args], env)
        return proc.returncode, proc.stdout, proc.stderr

    def _backup(self):
        day = os.environ.get("PELICANUS_DATE") or format_z(now_utc())[:10]
        argv = [
            "backup",
            "--host", self.host_id,
            "--group-by", "host",
            "--tag", "daily",
            "--tag", day,
            "--exclude-file", self.exclude_file,
        ]
        for entry in self.entries:
            argv.extend(["--exclude", entry["live"]])
            if entry["kind"] == "sqlite":
                argv.extend([
                    "--exclude", entry["live"] + "-wal",
                    "--exclude", entry["live"] + "-shm",
                ])
        argv.extend([
            "--exclude-caches",
            "--one-file-system",
            "--retry-lock", "15m",
            "--stuck-request-timeout", "30m",
            "-o", "rest.connections=1",
            "--json",
            *self.includes,
        ])
        if self.dumped:
            argv.append(self.dump_dir)
        code, out, err = self._restic(argv)
        if code not in (0, 3):
            message = redact(err.decode("utf-8", "replace")) or "restic-failed"
            raise JobError(1, message)
        summary = _summary(out.decode("utf-8", "replace"))
        snapshot = None if summary is None else summary.get("snapshot_id")
        if not isinstance(snapshot, str) or HEX_NAME.fullmatch(snapshot) is None:
            raise JobError(1, "restic-summary-missing")
        added = summary.get("data_added")
        packed = summary.get("data_added_packed")
        if type(added) is not int or type(packed) is not int:
            raise JobError(1, "restic-summary-missing")
        error = None if code == 0 else "incomplete"
        self._record(
            error,
            success=True,
            snapshot_id=snapshot,
            data_added=added,
            data_added_packed=packed,
        )
        print(json.dumps({
            "message_type": "summary",
            "snapshot_id": snapshot,
            "data_added": added,
            "data_added_packed": packed,
        }))
        if code == 3:
            warning = redact(err.decode("utf-8", "replace"))
            print("warning: restic backup incomplete " + warning, file=sys.stderr)
        return code

    def run(self):
        self._need_private(self.password_file, "missing-password", "bad-mode")
        self._need_private(self.sync_config, "missing-session", "bad-mode")
        self._load_config()
        self._session_home()
        self._preflight()
        config_status = self._open_gateway()
        self._init_repo(config_status)
        if self.entries:
            try:
                execute(self.entries, self.dump_dir, self.defaults_file)
            except DumpFailure as exc:
                raise JobError(
                    1, "dump-failed",
                    f"dump-failed {exc.kind} {exc.name}") from exc
            self.dumped = True
        return self._backup()


def main(argv=None):
    if argv:
        print("error: pelicanus-backup takes its settings from files", file=sys.stderr)
        return 2
    job = HostJob()
    code = 1
    try:
        code = job.run()
    except JobError as exc:
        if not job._wrote:
            job._record(exc.error)
        if exc.journal:
            print(exc.journal, file=sys.stderr)
        code = exc.code
    except Exception as exc:
        if not job._wrote:
            job._record("internal-error")
        print(type(exc).__name__, file=sys.stderr)
        code = 1
    finally:
        job.close()
    return code


if __name__ == "__main__":
    sys.exit(main())
