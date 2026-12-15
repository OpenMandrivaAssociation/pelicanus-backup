# SPDX-License-Identifier: GPL-3.0-only
"""Token refresh tests. The fake login never contacts Sync."""

import json
import os
import stat
import subprocess
import unittest

from pelicanus_backup import refresh
from pelicanus_backup.admin import session_path

from lab import ROOT, SYNC_SECRET, Tree, write_private, write_text


def _session(host, token="old-token", **extra):
    cfg = {
        "chroot": f"/Pelicanus/Backups/{host}",
        "allow_files": False,
        "allow_vault": True,
        "default_root": "vault",
        "access_token": token,
        "access_secret": "old-secret",
        "meta_key": "old-meta",
        "priv_key_pem": "old-key",
        "uid": 7,
    }
    cfg.update(extra)
    return json.dumps(cfg) + "\n"


def _install_ssh(tree):
    path = os.path.join(tree.root, "ssh")
    text = """#!/usr/bin/python
import json, os, subprocess, sys
host = ""
script = ""
args = sys.argv[1:]
for index, arg in enumerate(args):
    if arg.startswith("root@"):
        host = arg.split("@", 1)[1]
    if arg == "-c" and index + 1 < len(args):
        script = args[index + 1]
raw = sys.stdin.read()
log_path = os.environ["PELICANUS_SSH_LOG"]
with open(log_path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({"host": host, "argv": args, "stdin": raw}) + "\\n")
if os.environ.get("PELICANUS_SSH_FAIL") == host:
    sys.stderr.write("ssh failed\\n")
    raise SystemExit(255)
if "token-1" in script or "secret-1" in script:
    sys.stderr.write("token in argv\\n")
    raise SystemExit(2)
proc = subprocess.run(
    [sys.executable, "-c", script],
    input=raw.encode(),
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    check=False,
)
sys.stdout.buffer.write(proc.stdout)
sys.stderr.buffer.write(proc.stderr)
raise SystemExit(proc.returncode)
"""
    # The wrapper source is a normal file. The \\n above is one escaped newline
    # in this generator string, which is what the wrapper's json line needs.
    write_text(path, text)
    os.chmod(path, 0o755)
    return path


class TestMerge(unittest.TestCase):
    def test_fields_omit_policy_and_reject_a_password(self):
        fields = refresh.session_fields({
            "access_token": "new",
            "access_secret": "sec",
            "meta_key": "meta",
            "priv_key_pem": "key",
            "chroot": "/elsewhere",
            "uid": 9,
            "default_root": "files",
        })
        self.assertNotIn("chroot", fields)
        self.assertNotIn("default_root", fields)
        self.assertEqual(fields["uid"], 9)
        with self.assertRaises(ValueError):
            refresh.session_fields({
                "access_token": "new",
                "access_secret": "sec",
                "meta_key": "meta",
                "priv_key_pem": "key",
                "password": "nope",
            })

    def test_remote_program_keeps_chroot_and_refuses_a_loose_file(self):
        path = self._file("test1.com")
        proc = self._apply(path, "test1.com", {
            "access_token": "new-token",
            "access_secret": "new-secret",
            "meta_key": "new-meta",
            "priv_key_pem": "new-key",
            "chroot": "/evil",
            "uid": 4,
        })
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("kept chroot=/Pelicanus/Backups/test1.com", proc.stdout)
        with open(path, encoding="utf-8") as handle:
            saved = json.load(handle)
        self.assertEqual(saved["chroot"], "/Pelicanus/Backups/test1.com")
        self.assertIs(saved["allow_files"], False)
        self.assertEqual(saved["access_token"], "new-token")
        self.assertEqual(saved["uid"], 4)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        os.chmod(path, 0o644)
        refused = self._apply(path, "test1.com", {
            "access_token": "other",
            "access_secret": "new-secret",
            "meta_key": "new-meta",
            "priv_key_pem": "new-key",
        })
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("bad-mode", refused.stderr)
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["access_token"], "new-token")

    def _file(self, host):
        import tempfile
        fd, path = tempfile.mkstemp(prefix="pelicanus-remote-")
        os.close(fd)
        os.chmod(path, 0o600)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(_session(host, token="kept-token", uid=3))
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        return path

    def _apply(self, path, host, fields):
        script = refresh.remote_program(path, host)
        self.assertNotIn("new-token", script)
        return subprocess.run(
            ["python", "-c", script],
            input=json.dumps(fields),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
        )


class TestRefresh(unittest.TestCase):
    def test_dry_run_lists_chroot_and_does_not_log_in(self):
        tree = Tree(self)
        tree.write_operator("test1.com")
        tree.write_operator("test2.com")
        write_text(os.path.join(tree.keys, "notes.txt"), "skip\n")
        os.makedirs(os.path.join(tree.keys, "previous-copy"), mode=0o700)
        proc = self._run(tree, ["--dry-run"], "")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("test1.com chroot=/Pelicanus/Backups/test1.com", proc.stdout)
        self.assertIn("test2.com chroot=/Pelicanus/Backups/test2.com", proc.stdout)
        self.assertIn("dry-run", proc.stdout)
        self.assertNotIn("notes.txt", proc.stdout)
        self.assertNotIn("previous-copy", proc.stdout)
        self.assertEqual(tree.synccom_log(), [])
        self.assertNotIn(SYNC_SECRET, proc.stdout + proc.stderr)

    def test_rejects_a_loose_local_session_before_login(self):
        tree = Tree(self)
        tree.write_operator("test1.com")
        path = session_path(tree.keys, "test1.com")
        with open(path, encoding="utf-8") as handle:
            cfg = json.load(handle)
        cfg["chroot"] = "/Pelicanus/Backups/other.example"
        write_private(path, json.dumps(cfg) + "\n")
        proc = self._run(tree, [], SYNC_SECRET + "\n")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("policy-mismatch", proc.stderr)
        self.assertEqual(tree.synccom_log(), [])

    def test_copies_the_login_and_keeps_each_chroot(self):
        tree = Tree(self)
        self._arm(tree, "test1.com", "old-1")
        self._arm(tree, "test2.com", "old-2")
        proc = self._run(tree, [], SYNC_SECRET + "\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("token-1", proc.stdout)
        self.assertNotIn("secret-1", proc.stdout + proc.stderr)
        self.assertNotIn(SYNC_SECRET, proc.stdout + proc.stderr)
        self.assertIn("kept chroot=/Pelicanus/Backups/test1.com", proc.stdout)
        self.assertIn("kept chroot=/Pelicanus/Backups/test2.com", proc.stdout)
        login = tree.synccom_log()
        self.assertEqual(len(login), 1)
        self.assertEqual(login[0]["argv"][:2], ["login", "ops@example.com"])
        self.assertGreater(login[0]["stdin_len"], 0)
        self.assertNotIn("/root/pelicanus-keys", login[0]["home"])
        for host, old in (("test1.com", "old-1"), ("test2.com", "old-2")):
            with open(session_path(tree.keys, host), encoding="utf-8") as handle:
                saved = json.load(handle)
            self.assertEqual(saved["chroot"], f"/Pelicanus/Backups/{host}")
            self.assertIs(saved["allow_files"], False)
            self.assertEqual(saved["access_token"], "token-1")
            self.assertEqual(saved["uid"], 7)
            remote = os.path.join(tree.root, "remotes", host, "config.json")
            with open(remote, encoding="utf-8") as handle:
                pushed = json.load(handle)
            self.assertEqual(pushed["chroot"], saved["chroot"])
            self.assertEqual(pushed["access_token"], "token-1")
            self.assertEqual(stat.S_IMODE(os.stat(remote).st_mode), 0o600)
            previous = os.path.join(tree.keys, host, "previous-2026-12-14T030000Z")
            with open(os.path.join(previous, ".config", "synccom", "config.json"), encoding="utf-8") as handle:
                kept = json.load(handle)
            self.assertEqual(kept["access_token"], old)
            self.assertEqual(kept["chroot"], saved["chroot"])
        with open(os.environ["PELICANUS_SSH_LOG"], encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual(sorted(row["host"] for row in rows), ["test1.com", "test2.com"])
        for row in rows:
            self.assertIn("BatchMode=yes", row["argv"])
            self.assertNotIn("token-1", " ".join(row["argv"]))
            self.assertIn("token-1", row["stdin"])

    def test_one_unreachable_host_does_not_block_the_other(self):
        tree = Tree(self)
        self._arm(tree, "test1.com", "old-1")
        self._arm(tree, "test2.com", "old-2")
        os.environ["PELICANUS_SSH_FAIL"] = "test2.com"
        proc = self._run(tree, [], SYNC_SECRET + "\n")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("test2.com", proc.stderr)
        with open(session_path(tree.keys, "test1.com"), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["access_token"], "token-1")
        with open(session_path(tree.keys, "test2.com"), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["access_token"], "old-2")
        remote = os.path.join(tree.root, "remotes", "test2.com", "config.json")
        with open(remote, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["access_token"], "old-2")

    def _arm(self, tree, host, token):
        tree.write_operator(host)
        write_private(session_path(tree.keys, host), _session(host, token))
        remote = os.path.join(tree.root, "remotes", host, "config.json")
        write_private(remote, _session(host, token))

    def _run(self, tree, args, stdin):
        os.environ["SYNC_EMAIL"] = "ops@example.com"
        os.environ["PELICANUS_SSH"] = _install_ssh(tree)
        os.environ["PELICANUS_SSH_LOG"] = os.path.join(tree.root, "ssh.jsonl")
        os.environ["PELICANUS_REMOTE_CONFIG"] = os.path.join(
            tree.root, "remotes", "{host}", "config.json")
        return subprocess.run(
            [os.environ.get("PYTHON", "python"), "-m", "pelicanus_backup.refresh", *args],
            cwd=ROOT,
            env=os.environ.copy(),
            input=stdin,
            text=True,
            timeout=30,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
