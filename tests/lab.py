# SPDX-License-Identifier: GPL-3.0-only
"""Temp directories and fake commands for host and operator tests.

These tests must not read the operator's Sync session and must not run
the real synccom client.
"""

import contextlib
import io
import json
import os
import shlex
import shutil
import socket
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKEBIN = os.path.join(ROOT, "tests", "fakebin.py")
HEX = "ab" * 32
HEX_B = "cd" * 32
SYNC_SECRET = "sync-secret-value"
REPO_SECRET = "repo-password-value"


def write_private(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o600)


def write_text(path, text, mode=0o644):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o755, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, mode)


def free_port():
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def jsonl(path):
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def run_main(func, argv=None):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = func() if argv is None else func(argv)
    return code, out.getvalue(), err.getvalue()


def install_fakes(root):
    bindir = os.path.join(root, "bin")
    os.makedirs(bindir, mode=0o755)
    paths = {}
    for role in ("gateway", "restic", "synccom"):
        path = os.path.join(bindir, role)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/bash\n")
            handle.write(
                f"exec python {shlex.quote(FAKEBIN)} {role} \"$@\"\n")
        os.chmod(path, 0o755)
        paths[role] = path
    return paths


class Tree:
    """One isolated home, config dir, and fake control directory."""

    def __init__(self, case):
        self.case = case
        self.root = tempfile.mkdtemp(prefix="pelicanus-test-")
        case.addCleanup(lambda: shutil.rmtree(self.root, ignore_errors=True))
        self._saved = os.environ.copy()
        case.addCleanup(self._restore_env)
        self.home = os.path.join(self.root, "home")
        self.etc = os.path.join(self.root, "etc")
        self.fake = os.path.join(self.root, "fake")
        self.cache = os.path.join(self.root, "cache")
        self.spool = os.path.join(self.cache, "spool")
        self.restic_cache = os.path.join(self.cache, "restic")
        self.status_path = os.path.join(self.root, "status.json")
        self.keys = os.path.join(self.root, "keys")
        self.mirror = os.path.join(self.root, "mirror")
        self.admin = os.path.join(self.root, "admin")
        self.freshness_path = os.path.join(self.root, "freshness.json")
        self.dump = os.path.join(self.root, "var", "backups", "pelicanus")
        self.include = os.path.join(self.root, "data")
        os.makedirs(self.home, mode=0o700)
        os.makedirs(self.etc, mode=0o755)
        os.makedirs(self.fake, mode=0o755)
        os.makedirs(self.include, mode=0o755)
        os.makedirs(self.keys, mode=0o700)
        os.makedirs(self.mirror, mode=0o700)
        os.makedirs(self.admin, mode=0o700)
        write_text(os.path.join(self.include, "file"), "hello\n")
        self.fakes = install_fakes(self.root)
        self.port = free_port()
        self._base_env()

    def _restore_env(self):
        os.environ.clear()
        os.environ.update(self._saved)

    def _base_env(self):
        os.environ.clear()
        os.environ.update({
            "PATH": "/usr/bin:/bin",
            "HOME": self.home,
            "LANG": "C",
            "LC_ALL": "C",
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PELICANUS_FAKE_DIR": self.fake,
            "PELICANUS_GATEWAY": self.fakes["gateway"],
            "PELICANUS_RESTIC": self.fakes["restic"],
            "PELICANUS_SYNCCOM": self.fakes["synccom"],
            "PELICANUS_BIND": f"127.0.0.1:{self.port}",
            "PELICANUS_PROBE_TIMEOUT": "2",
            "PELICANUS_ETC": self.etc,
            "PELICANUS_KEYS_ROOT": self.keys,
            "PELICANUS_MIRROR_ROOT": self.mirror,
            "PELICANUS_ADMIN_ROOT": self.admin,
            "PELICANUS_FRESHNESS_STATE": self.freshness_path,
            "PELICANUS_INCLUDES": os.path.join(self.etc, "includes"),
            "PELICANUS_DATABASES": os.path.join(self.etc, "databases"),
            "PELICANUS_NOW": "2026-12-14T03:00:00Z",
            "PELICANUS_DATE": "2026-12-14",
        })

    def host_env(self):
        os.environ.update({
            "PELICANUS_BACKUP_CONF": os.path.join(self.etc, "backup.conf"),
            "PELICANUS_PASSWORD_FILE": os.path.join(self.etc, "password"),
            "PELICANUS_SYNC_CONFIG": os.path.join(
                self.home, ".config", "synccom", "config.json"),
            "PELICANUS_STATUS": self.status_path,
            "PELICANUS_CACHE": os.path.join(self.cache, "objects"),
            "PELICANUS_SPOOL": self.spool,
            "PELICANUS_RESTIC_CACHE": self.restic_cache,
            "PELICANUS_MARIADB_CNF": os.path.join(self.etc, "mariadb-dump.cnf"),
            "PELICANUS_LOCK": os.path.join(self.root, "backup.lock"),
        })

    def write_host_files(self, includes=None, databases="# none\n", host_id="test1.com"):
        if includes is None:
            includes = self.include + "\n"
        conf = os.path.join(self.etc, "backup.conf")
        write_text(conf, "".join([
            f"HOST_ID={host_id}\n",
            f"INCLUDES={os.path.join(self.etc, 'includes')}\n",
            f"DATABASES={os.path.join(self.etc, 'databases')}\n",
            f"DUMP_DIR={self.dump}\n",
            f"EXCLUDE_FILE={os.path.join(self.etc, 'excludes')}\n",
        ]))
        write_text(os.path.join(self.etc, "includes"), includes)
        write_text(os.path.join(self.etc, "databases"), databases)
        write_text(os.path.join(self.etc, "excludes"), "/tmp\n")
        write_private(os.path.join(self.etc, "password"), REPO_SECRET + "\n")
        write_private(
            os.path.join(self.home, ".config", "synccom", "config.json"),
            "{}\n")
        write_text(os.path.join(self.fake, "config.status"), "404\n")
        write_text(os.path.join(self.fake, "keys.json"), "[]\n")
        write_text(os.path.join(self.fake, "snapshots.json"), "[]\n")
        write_text(os.path.join(self.fake, "backup-summary.json"), json.dumps({
            "message_type": "summary",
            "snapshot_id": HEX,
            "data_added": 100,
            "data_added_packed": 40,
        }))

    def write_operator(self, host="test1.com", password=True):
        write_text(os.path.join(self.etc, "includes"), self.include + "\n")
        write_text(os.path.join(self.etc, "databases"), "# none\n")
        if password:
            write_private(os.path.join(self.keys, host, "password"), REPO_SECRET + "\n")
        write_private(
            os.path.join(self.keys, host, ".config", "synccom", "config.json"),
            json.dumps({
                "chroot": f"/Pelicanus/Backups/{host}",
                "allow_files": False,
                "allow_vault": True,
                "default_root": "vault",
            }) + "\n")
        write_text(os.path.join(self.fake, "config.status"), "200\n")

    def mirror_config(self, host="test1.com"):
        write_text(os.path.join(self.mirror, host, "config"), "fake\n")

    def restic_log(self):
        return jsonl(os.path.join(self.fake, "restic.jsonl"))

    def gateway_log(self):
        return jsonl(os.path.join(self.fake, "gateway.jsonl"))

    def synccom_log(self):
        return jsonl(os.path.join(self.fake, "synccom.jsonl"))

    def commands(self):
        return [row["command"] for row in self.restic_log()]

    def requests(self):
        return [
            (row["method"], row["path"])
            for row in self.gateway_log()
            if row.get("event") == "request"
        ]

    def read_status(self):
        with open(self.status_path, encoding="utf-8") as handle:
            return json.load(handle)

    def assert_no_secrets(self, *extra):
        blobs = list(extra)
        for name in ("restic.jsonl", "gateway.jsonl", "synccom.jsonl"):
            path = os.path.join(self.fake, name)
            if os.path.exists(path):
                with open(path, encoding="utf-8") as handle:
                    blobs.append(handle.read())
        if os.path.exists(self.status_path):
            with open(self.status_path, encoding="utf-8") as handle:
                blobs.append(handle.read())
        for blob in blobs:
            self.case.assertNotIn(SYNC_SECRET, blob)
            self.case.assertNotIn(REPO_SECRET, blob)
