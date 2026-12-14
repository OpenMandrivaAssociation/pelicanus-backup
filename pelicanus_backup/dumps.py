# SPDX-License-Identifier: GPL-3.0-only
"""Per-host database dumps that run before restic backup."""

import os
import re
import shutil
import stat
import subprocess

from pelicanus_backup.role import private_file

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_KNOWN = {
    ("postgres", "pg_dumpall"): "cluster",
    ("postgres", "pg_dump"): "named",
    ("mariadb", "mariadb-dump"): "named",
    ("lmdb", "mdb_copy"): "named",
    ("sqlite", ".backup"): "named",
}


class DumpFailure(Exception):
    def __init__(self, kind, name):
        super().__init__(f"{kind} {name}".strip())
        self.kind = kind or "-"
        self.name = name or "-"


def path_parts(path):
    """Components of an absolute path. A trailing slash is ignored.

    Return None when the path is relative or a component is empty, ``.``,
    or ``..``.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    body = path.split("/")[1:]
    if body and body[-1] == "":
        body = body[:-1]
    if any(part in ("", ".", "..") for part in body):
        return None
    return body


def parse_includes(text):
    """Absolute paths, one per line. Comments and blank lines are skipped."""
    paths = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if path_parts(line) is None:
            raise ValueError(line)
        paths.append(line)
    return paths


def parse_databases(text):
    """Return dump entries. An empty file means this host has no databases."""
    entries = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 4:
            raise DumpFailure("-", "-")
        kind, tool, live, name = fields
        shape = _KNOWN.get((kind, tool))
        if shape is None:
            raise DumpFailure(kind, name)
        if shape == "cluster":
            if name != "-":
                raise DumpFailure(kind, name)
        elif not _NAME.fullmatch(name):
            raise DumpFailure(kind, name)
        entries.append({
            "kind": kind,
            "tool": tool,
            "live": live,
            "name": name,
        })
    return entries


def bad_live(path, dump_dir):
    if path_parts(path) is None:
        return True
    live = os.path.normpath(path)
    dump = os.path.normpath(dump_dir)
    if live == "/" or live == dump or dump.startswith(live + os.sep):
        return True
    return False


def _too_shallow(dump_dir):
    norm = os.path.normpath(dump_dir)
    if not norm.startswith("/"):
        return True
    if ".." in norm.split("/"):
        return True
    # /var/backups/pelicanus has three slashes. Shallower paths are refused
    # so a bad DUMP_DIR cannot wipe /tmp or /var.
    return norm.count("/") < 3


def output_path(entry, dump_dir):
    kind = entry["kind"]
    name = entry["name"]
    if kind == "postgres" and entry["tool"] == "pg_dumpall":
        return os.path.join(dump_dir, "postgres", "cluster.sql")
    if kind == "postgres":
        return os.path.join(dump_dir, "postgres", name + ".sql")
    if kind == "mariadb":
        return os.path.join(dump_dir, "mariadb", name + ".sql")
    if kind == "lmdb":
        return os.path.join(dump_dir, "lmdb", name)
    if kind == "sqlite":
        return os.path.join(dump_dir, "sqlite", name + ".db")
    raise DumpFailure(kind, name)


def command(entry, dump_dir, defaults_file):
    """Argv for one dump. Postgres stdout is redirected by the caller."""
    dest = output_path(entry, dump_dir)
    kind = entry["kind"]
    name = entry["name"]
    live = entry["live"]
    if kind == "postgres" and entry["tool"] == "pg_dumpall":
        argv = ["runuser", "-u", "postgres", "--", "pg_dumpall"]
        return argv, dest, True
    if kind == "postgres":
        argv = ["runuser", "-u", "postgres", "--", "pg_dump", name]
        return argv, dest, True
    if kind == "mariadb" and name == "all":
        argv = [
            "mariadb-dump",
            "--defaults-extra-file=" + defaults_file,
            "--result-file=" + dest,
            "--all-databases",
        ]
        return argv, dest, False
    if kind == "mariadb":
        argv = [
            "mariadb-dump",
            "--defaults-extra-file=" + defaults_file,
            "--result-file=" + dest,
            name,
        ]
        return argv, dest, False
    if kind == "lmdb":
        return ["mdb_copy", live, dest], dest, False
    if kind == "sqlite":
        return ["sqlite3", live, ".backup " + dest], dest, False
    raise DumpFailure(kind, name)


def _binary(entry):
    if entry["kind"] == "postgres":
        return entry["tool"]
    if entry["kind"] == "sqlite":
        return "sqlite3"
    return entry["tool"]


def validate(entries, dump_dir, defaults_file):
    """Check lines, binaries, and the MariaDB defaults file. Do not delete."""
    if _too_shallow(dump_dir):
        raise DumpFailure("-", "-")
    if os.path.lexists(dump_dir):
        info = os.lstat(dump_dir)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise DumpFailure("-", "-")
    mariadb = None
    for entry in entries:
        if bad_live(entry["live"], dump_dir):
            raise DumpFailure(entry["kind"], entry["name"])
        binary = _binary(entry)
        if shutil.which(binary) is None:
            raise DumpFailure(entry["kind"], entry["name"])
        if entry["kind"] == "postgres" and shutil.which("runuser") is None:
            raise DumpFailure(entry["kind"], entry["name"])
        if entry["kind"] == "mariadb" and mariadb is None:
            mariadb = entry
    if mariadb is not None and not private_file(defaults_file):
        raise DumpFailure(mariadb["kind"], mariadb["name"])


def _dump_env():
    """Database tools do not need the repository password or the basic secret."""
    env = os.environ.copy()
    for key in ("RESTIC_PASSWORD", "RESTIC_REST_PASSWORD", "PELICANUS_REST_PASSWORD"):
        env.pop(key, None)
    return env


def _reset_dir(dump_dir):
    if os.path.lexists(dump_dir):
        info = os.lstat(dump_dir)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise DumpFailure("-", "-")
        shutil.rmtree(dump_dir)
    os.makedirs(dump_dir, mode=0o700)
    os.chmod(dump_dir, 0o700)


def execute(entries, dump_dir, defaults_file):
    """Wipe the dump directory and run every line. Stop at the first failure."""
    validate(entries, dump_dir, defaults_file)
    if not entries:
        return
    _reset_dir(dump_dir)
    for entry in entries:
        argv, dest, capture = command(entry, dump_dir, defaults_file)
        os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
        os.chmod(os.path.dirname(dest), 0o700)
        try:
            env = _dump_env()
            if capture:
                with open(dest, "wb") as handle:
                    proc = subprocess.run(
                        argv, stdout=handle, stderr=subprocess.PIPE,
                        env=env, check=False)
            else:
                proc = subprocess.run(
                    argv, stderr=subprocess.PIPE, env=env, check=False)
        except OSError as exc:
            raise DumpFailure(entry["kind"], entry["name"]) from exc
        if proc.returncode != 0 or not os.path.isfile(dest) or os.path.getsize(dest) == 0:
            raise DumpFailure(entry["kind"], entry["name"])
