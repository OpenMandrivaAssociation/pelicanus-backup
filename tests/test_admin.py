# SPDX-License-Identifier: GPL-3.0-only
"""Operator-tool tests. The fake clients never contact Sync."""

import datetime
import json
import os
import stat
import subprocess
import unittest

from pelicanus_backup import freshness, mirror, provision, restore, retain
from pelicanus_backup.clock import parse_time
from pelicanus_backup.runner import KEEP, REST_FLAGS

from lab import (
    HEX,
    ROOT,
    SYNC_SECRET,
    Tree,
    run_main,
    write_private,
    write_text,
)


def _snap(when, count=1):
    rows = []
    for number in range(count):
        rows.append({
            "time": when,
            "id": f"{number:064x}",
            "short_id": f"{number:08x}",
            "hostname": "test1.com",
        })
    return rows


class TestJudge(unittest.TestCase):
    def test_age_and_jump(self):
        now = parse_time("2026-12-14T12:00:00Z")
        exact = _snap("2026-12-13T00:00:00Z")
        ok, _sid, _when, count, reason = freshness.judge(exact, None, now)
        self.assertTrue(ok)
        self.assertEqual(count, 1)
        self.assertIsNone(reason)
        older = _snap("2026-12-12T23:59:59Z")
        ok, _sid, _when, _count, reason = freshness.judge(older, None, now)
        self.assertFalse(ok)
        self.assertEqual(reason, "stale")
        naive = _snap("2026-12-14T00:00:00")
        ok, _sid, _when, _count, _reason = freshness.judge(naive, None, now)
        self.assertTrue(ok)
        offset = _snap("2026-12-14T02:00:00+02:00")
        ok, _sid, _when, _count, _reason = freshness.judge(offset, None, now)
        self.assertTrue(ok)
        jumped = _snap("2026-12-14T11:00:00Z", count=4)
        ok, _sid, _when, _count, reason = freshness.judge(jumped, 2, now)
        self.assertTrue(ok)
        self.assertIsNone(reason)
        jumped = _snap("2026-12-14T11:00:00Z", count=5)
        ok, _sid, _when, _count, reason = freshness.judge(jumped, "2", now)
        self.assertFalse(ok)
        self.assertEqual(reason, "count-jump")
        ok, _sid, _when, _count, reason = freshness.judge(exact, "nope", now)
        self.assertTrue(ok)
        ok, _sid, _when, count, reason = freshness.judge([], None, now)
        self.assertFalse(ok)
        self.assertEqual(reason, "no-snapshot")
        self.assertEqual(count, 0)
        self.assertEqual(freshness.MAX_AGE, datetime.timedelta(hours=36))
        self.assertEqual(freshness.MAX_JUMP, 2)


class TestProvision(unittest.TestCase):
    def test_help_and_refusals(self):
        tree = Tree(self)
        code, out, _err = run_main(provision.main, [])
        self.assertEqual(code, 2)
        self.assertIn("stdin", out)
        self.assertIn("Deletion protection starts when the mirror exists.", out)
        code, out, _err = run_main(provision.main, ["--help"])
        self.assertEqual(code, 0)
        self.assertIn("not an", out)
        for bad in ("test1", "a/b.com", "../test1.com"):
            code, _out, err = run_main(provision.main, [bad])
            self.assertEqual(code, 2, err)
        self.assertEqual(tree.synccom_log(), [])
        self.assertEqual(os.listdir(tree.keys), [])
        os.environ["SYNC_EMAIL"] = "bad email"
        code, _out, err = run_main(provision.main, ["test1.com"])
        self.assertEqual(code, 2)
        self.assertIn("SYNC_EMAIL", err)
        os.environ["SYNC_EMAIL"] = "ops@example.com"
        write_text(os.path.join(tree.etc, "includes"), "# empty\n")
        write_text(os.path.join(tree.etc, "databases"), "# none\n")
        code, _out, err = run_main(provision.main, ["test1.com"])
        self.assertEqual(code, 1)
        self.assertIn("no-includes", err)
        self.assertEqual(tree.synccom_log(), [])
        self.assertFalse(os.path.exists(os.path.join(tree.keys, "test1.com", "password")))
        write_text(os.path.join(tree.etc, "includes"), tree.include + "\n")
        os.unlink(os.path.join(tree.etc, "databases"))
        code, _out, err = run_main(provision.main, ["test1.com"])
        self.assertEqual(code, 1)
        self.assertIn("missing-databases", err)
        self.assertEqual(tree.synccom_log(), [])

    def _run(self, host="test1.com"):
        return subprocess.run(
            ["python", "-m", "pelicanus_backup.provision", host],
            cwd=ROOT,
            env=os.environ.copy(),
            input=SYNC_SECRET + "\n",
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_installs_a_confined_session_without_storing_the_password(self):
        tree = Tree(self)
        os.environ["SYNC_EMAIL"] = "ops@example.com"
        write_text(os.path.join(tree.etc, "includes"), tree.include + "\n")
        write_text(os.path.join(tree.etc, "databases"), "# none\n")
        proc = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(SYNC_SECRET, proc.stdout)
        self.assertNotIn(SYNC_SECRET, proc.stderr)
        self.assertIn("Deletion protection starts when the mirror exists.", proc.stdout)
        self.assertIn("Backup hosts never log in.", proc.stdout)
        self.assertIn("/root/.config/synccom/config.json", proc.stdout)
        password = os.path.join(tree.keys, "test1.com", "password")
        session = os.path.join(tree.keys, "test1.com", ".config", "synccom", "config.json")
        self.assertEqual(stat.S_IMODE(os.stat(password).st_mode), 0o600)
        self.assertGreater(os.path.getsize(password), 0)
        self.assertEqual(stat.S_IMODE(os.stat(session).st_mode), 0o600)
        with open(session, encoding="utf-8") as handle:
            saved = json.load(handle)
        self.assertEqual(saved["chroot"], "/Pelicanus/Backups/test1.com")
        self.assertIs(saved["allow_files"], False)
        self.assertIs(saved["allow_vault"], True)
        self.assertEqual(saved["default_root"], "vault")
        self.assertEqual(saved["access_token"], "token-1")
        self.assertNotIn("password", saved)
        self.assertNotIn(SYNC_SECRET, json.dumps(saved))
        mkdir = next(row for row in tree.synccom_log() if row["argv"][0] == "mkdir")
        login = next(row for row in tree.synccom_log() if row["argv"][0] == "login")
        self.assertEqual(mkdir["argv"], ["mkdir", "-p", "/Pelicanus/Backups/test1.com"])
        self.assertEqual(mkdir["stdin_len"], 0)
        self.assertEqual(mkdir["home"], tree.home)
        self.assertEqual(login["argv"], ["login", "ops@example.com"])
        self.assertGreater(login["stdin_len"], 0)
        self.assertNotEqual(login["home"], tree.home)
        self.assertTrue(login["home"].startswith("/tmp/") or login["home"].startswith("/var/tmp/"))
        with open(password, "rb") as handle:
            first_password = handle.read()
        proc = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Previous session kept at", proc.stdout)
        with open(password, "rb") as handle:
            self.assertEqual(handle.read(), first_password)
        with open(session, encoding="utf-8") as handle:
            saved = json.load(handle)
        self.assertEqual(saved["access_token"], "token-2")
        previous = proc.stdout.split("Previous session kept at ", 1)[1].splitlines()[0]
        with open(previous, encoding="utf-8") as handle:
            old = json.load(handle)
        self.assertEqual(old["access_token"], "token-1")
        self.assertEqual(stat.S_IMODE(os.stat(previous).st_mode), 0o600)
        tree.assert_no_secrets(proc.stdout, proc.stderr)

    def test_login_failure_does_not_install_a_session(self):
        tree = Tree(self)
        os.environ["SYNC_EMAIL"] = "ops@example.com"
        write_text(os.path.join(tree.etc, "includes"), tree.include + "\n")
        write_text(os.path.join(tree.etc, "databases"), "# none\n")
        write_text(os.path.join(tree.fake, "login-mode"), "fail\n")
        proc = self._run()
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(os.path.exists(
            os.path.join(tree.keys, "test1.com", ".config", "synccom", "config.json")))
        self.assertTrue(os.path.exists(os.path.join(tree.keys, "test1.com", "password")))
        write_text(os.path.join(tree.fake, "login-mode"), "password\n")
        proc = self._run()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("not confined", proc.stderr)
        self.assertNotIn(SYNC_SECRET, proc.stdout + proc.stderr)


class TestRestore(unittest.TestCase):
    def test_cloud_and_mirror(self):
        tree = Tree(self)
        code, out, _err = run_main(restore.main, ["--help"])
        self.assertEqual(code, 0)
        self.assertIn("Deletion protection starts when the mirror exists.", out)
        code, _out, err = run_main(restore.main, ["test1.com", "abc", "/tmp/out"])
        self.assertEqual(code, 2, err)
        code, _out, _err = run_main(restore.main, ["test1.com", "abcdabcd", "/"])
        self.assertEqual(code, 2)
        tree.write_operator()
        target = os.path.join(tree.root, "restore")
        os.symlink(tree.root, target)
        code, _out, err = run_main(
            restore.main, ["test1.com", HEX[:8], target])
        self.assertEqual(code, 1)
        self.assertIn("symlink", err)
        self.assertEqual(tree.gateway_log(), [])
        os.unlink(target)
        code, _out, err = run_main(
            restore.main, ["--from-mirror", "test1.com", HEX[:8], target])
        self.assertEqual(code, 1)
        self.assertIn("mirror is absent", err)
        self.assertEqual(tree.gateway_log(), [])
        tree.mirror_config()
        code, _out, err = run_main(restore.main, [
            "--from-mirror", "test1.com", HEX[:8], target, "--include", "/etc/hosts",
        ])
        self.assertEqual(code, 0, err)
        argv = tree.restic_log()[-1]["argv"]
        self.assertEqual(argv[0], "restore")
        self.assertIn(HEX[:8], argv)
        self.assertIn(target, argv)
        self.assertIn("/etc/hosts", argv)
        self.assertNotIn("--stuck-request-timeout", argv)
        self.assertNotIn("rest.connections=1", argv)
        self.assertEqual(tree.gateway_log(), [])
        code, _out, err = run_main(
            restore.main, ["test1.com", HEX, target])
        self.assertEqual(code, 0, err)
        start = next(row for row in tree.gateway_log() if row["event"] == "start")
        self.assertEqual(start["role"], "admin")
        self.assertFalse(start["append_only"])
        self.assertTrue(start["auth_match"])
        argv = tree.restic_log()[-1]["argv"]
        self.assertIn("--stuck-request-timeout", argv)
        self.assertIn("rest.connections=1", argv)
        self.assertTrue(any(arg.startswith("rest:http://127.0.0.1:") for arg in argv))
        os.chmod(os.path.join(tree.keys, "test1.com", "password"), 0o644)
        before = len(tree.gateway_log())
        code, _out, err = run_main(restore.main, ["test1.com", HEX, target])
        self.assertEqual(code, 1)
        self.assertIn("bad-mode", err)
        self.assertEqual(len(tree.gateway_log()), before)


class TestRetain(unittest.TestCase):
    def test_dry_run_and_mirror_guard(self):
        tree = Tree(self)
        code, out, _err = run_main(retain.main, ["--help"])
        self.assertEqual(code, 0)
        self.assertIn("dry run", out)
        self.assertIn("Deletion protection starts when the mirror exists.", out)
        self.assertIn("14 days", out)
        code, _out, err = run_main(
            retain.main, ["test1.com", "--cloud-only", "--local-only"])
        self.assertEqual(code, 2, err)
        tree.write_operator()
        code, _out, err = run_main(retain.main, ["test1.com"])
        self.assertEqual(code, 1)
        self.assertIn("mirror is absent", err)
        self.assertEqual(tree.gateway_log(), [])
        self.assertEqual(tree.commands(), [])
        code, _out, err = run_main(retain.main, ["test1.com", "--commit", "--cloud-only"])
        self.assertEqual(code, 1)
        self.assertIn("without a mirror", err)
        self.assertEqual(tree.gateway_log(), [])
        code, _out, err = run_main(retain.main, ["test1.com", "--cloud-only"])
        self.assertEqual(code, 0, err)
        argv = tree.restic_log()[-1]["argv"]
        self.assertEqual(argv[0], "forget")
        self.assertIn("--dry-run", argv)
        for flag in KEEP:
            self.assertIn(flag, argv)
        for flag in REST_FLAGS:
            self.assertIn(flag, argv)
        self.assertEqual(tree.commands(), ["forget"])
        start = next(row for row in tree.gateway_log() if row["event"] == "start")
        self.assertEqual(start["role"], "admin")
        self.assertFalse(start["append_only"])
        tree.mirror_config()
        code, _out, err = run_main(retain.main, ["test1.com"])
        self.assertEqual(code, 0, err)
        self.assertEqual(tree.commands()[-2:], ["forget", "forget"])
        cloud, local = tree.restic_log()[-2:]
        self.assertIn("--dry-run", cloud["argv"])
        self.assertIn("rest.connections=1", cloud["argv"])
        self.assertIn("--dry-run", local["argv"])
        self.assertNotIn("rest.connections=1", local["argv"])
        self.assertNotIn("--stuck-request-timeout", local["argv"])
        self.assertTrue(local["repository"].startswith(tree.mirror))
        code, _out, err = run_main(retain.main, ["test1.com", "--commit", "--local-only"])
        self.assertEqual(code, 0, err)
        argv = tree.restic_log()[-1]["argv"]
        self.assertNotIn("--dry-run", argv)
        self.assertNotIn("--stuck-request-timeout", argv)


class TestMirror(unittest.TestCase):
    def test_copy_does_not_prune(self):
        tree = Tree(self)
        code, out, _err = run_main(mirror.main, ["--help"])
        self.assertEqual(code, 0)
        self.assertIn("does not prune", out)
        self.assertIn("Deletion protection starts when the mirror exists.", out)
        code, _out, _err = run_main(mirror.main, ["test1"])
        self.assertEqual(code, 2)
        tree.write_operator()
        code, _out, err = run_main(mirror.main, ["test1.com"])
        self.assertEqual(code, 0, err)
        self.assertEqual(tree.commands()[:2], ["init", "copy"])
        init, copy = tree.restic_log()[:2]
        self.assertNotIn("--stuck-request-timeout", init["argv"])
        self.assertNotIn("--insecure-no-password", init["argv"])
        self.assertNotIn("rest.connections=1", init["argv"])
        self.assertTrue(init["repository"].startswith(tree.mirror))
        self.assertIn("--from-repo", copy["argv"])
        self.assertIn("--from-password-file", copy["argv"])
        self.assertIn("rest.connections=1", copy["argv"])
        self.assertNotIn("forget", copy["argv"])
        self.assertNotIn("prune", copy["argv"])
        start = next(row for row in tree.gateway_log() if row["event"] == "start")
        self.assertEqual(start["role"], "admin")
        self.assertFalse(start["append_only"])
        self.assertTrue(os.path.isfile(os.path.join(tree.mirror, "test1.com", "config")))
        code, _out, err = run_main(mirror.main, ["test1.com"])
        self.assertEqual(code, 0, err)
        self.assertEqual(tree.commands()[-1], "copy")
        self.assertNotEqual(tree.commands()[-2], "init")
        link = os.path.join(tree.mirror, "test2.com")
        os.symlink(tree.root, link)
        write_private(os.path.join(tree.keys, "test2.com", "password"), "x\n")
        code, _out, err = run_main(mirror.main, ["test2.com"])
        self.assertEqual(code, 1)
        self.assertIn("symlink", err)


class TestFreshness(unittest.TestCase):
    def _snaps(self, when, count=1):
        write_text(
            os.path.join(self.tree.fake, "snapshots.json"),
            json.dumps(_snap(when, count)) + "\n")

    def test_hosts(self):
        tree = Tree(self)
        self.tree = tree
        code, _out, err = run_main(freshness.main, [])
        self.assertEqual(code, 1)
        self.assertIn("no hosts", err)
        os.makedirs(os.path.join(tree.keys, "previous-2026"))
        os.makedirs(os.path.join(tree.keys, "nodot"))
        write_text(os.path.join(tree.keys, "file.com"), "nope\n")
        code, _out, err = run_main(freshness.main, [])
        self.assertEqual(code, 1)
        self.assertIn("no hosts", err)
        tree.write_operator("test1.com")
        tree.write_operator("test2.com")
        self._snaps("2026-12-14T00:00:00Z")
        os.environ["PELICANUS_NOW"] = "2026-12-14T12:00:00Z"
        code, _out, err = run_main(freshness.main, [])
        self.assertEqual(code, 0, err)
        with open(tree.freshness_path, encoding="utf-8") as handle:
            state = json.load(handle)
        self.assertEqual(set(state["hosts"]), {"test1.com", "test2.com"})
        self.assertEqual(state["hosts"]["test1.com"]["count"], 1)
        starts = [row for row in tree.gateway_log() if row["event"] == "start"]
        self.assertEqual([row["host_id"] for row in starts], ["test1.com", "test2.com"])
        self.assertTrue(all(row["role"] == "admin" and not row["append_only"] for row in starts))
        # Exactly 36 hours is still fresh. One second older is not.
        self._snaps("2026-12-13T00:00:00Z")
        code, _out, err = run_main(freshness.main, [])
        self.assertEqual(code, 0, err)
        self._snaps("2026-12-12T23:59:59Z")
        code, _out, err = run_main(freshness.main, [])
        self.assertEqual(code, 1)
        self.assertIn("host=test1.com", err)
        with open(tree.freshness_path, encoding="utf-8") as handle:
            state = json.load(handle)
        self.assertEqual(state["hosts"]["test1.com"]["count"], 1)
        self._snaps("2026-12-14T11:00:00Z", count=3)
        code, _out, err = run_main(freshness.main, [])
        self.assertEqual(code, 0, err)
        with open(tree.freshness_path, encoding="utf-8") as handle:
            state = json.load(handle)
        self.assertEqual(state["hosts"]["test1.com"]["count"], 3)
        self._snaps("2026-12-14T11:30:00Z", count=6)
        code, _out, err = run_main(freshness.main, [])
        self.assertEqual(code, 1)
        self.assertIn("count=6", err)
        with open(tree.freshness_path, encoding="utf-8") as handle:
            state = json.load(handle)
        self.assertEqual(state["hosts"]["test1.com"]["count"], 3)
        os.chmod(os.path.join(tree.keys, "test1.com", "password"), 0o644)
        code, _out, err = run_main(freshness.main, [])
        self.assertEqual(code, 1)
        self.assertIn("host=test1.com snapshot_id= time= count=0", err)
        self.assertNotIn(SYNC_SECRET, err)

    def test_help(self):
        code, out, _err = run_main(freshness.main, ["--help"])
        self.assertEqual(code, 0)
        self.assertIn("36 hours", out)
        code, _out, err = run_main(freshness.main, ["test1.com"])
        self.assertEqual(code, 2, err)


if __name__ == "__main__":
    unittest.main()
