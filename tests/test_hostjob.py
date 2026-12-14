# SPDX-License-Identifier: GPL-3.0-only
"""Host job tests. The fake clients never contact Sync."""

import json
import os
import stat
import subprocess
import time
import unittest

from pelicanus_backup import dumps, hostjob, plan
from pelicanus_backup.clock import parse_time
from pelicanus_backup.dumps import DumpFailure
from pelicanus_backup.statusfile import redact

from lab import HEX, HEX_B, REPO_SECRET, ROOT, Tree, run_main, write_text


class TestPlan(unittest.TestCase):
    def test_actions(self):
        key = ["a" * 64]
        snap = ["b" * 64]
        self.assertEqual(plan.init_action(200, key, []), "ready")
        self.assertEqual(plan.init_action(200, [], []), "delete-config")
        self.assertEqual(plan.init_action(200, [], snap), "blocked-empty-keys")
        self.assertEqual(plan.init_action(404, [], snap), "blocked-no-config")
        self.assertEqual(plan.init_action(404, key, snap), "blocked-no-config")
        self.assertEqual(plan.init_action(404, key, []), "delete-keys")
        self.assertEqual(plan.init_action(404, [], []), "init")
        self.assertEqual(plan.init_action(500, [], []), "bad-state")
        self.assertNotIn("snapshot", plan.init_action(404, key, []))


class TestRedact(unittest.TestCase):
    def test_secrets(self):
        text = (
            "see /root/.config/synccom/config.json "
            "password=hunter2 Authorization: Basic abcdef "
            "access_token=TOKENVALUE"
        )
        out = redact(text)
        self.assertNotIn("hunter2", out)
        self.assertNotIn("config.json", out)
        self.assertNotIn("abcdef", out)
        self.assertNotIn("TOKENVALUE", out)
        self.assertIn("[session]", out)
        self.assertIn("password=[redacted]", out)
        self.assertIn("Authorization:[redacted]", out)

    def test_truncates(self):
        self.assertEqual(len(redact("x" * 400)), 180)


class TestPaths(unittest.TestCase):
    def test_includes(self):
        paths = dumps.parse_includes("# c\n\n/var/lib/my dir\n/tmp/\n")
        self.assertEqual(paths, ["/var/lib/my dir", "/tmp/"])
        for bad in ("relative", "../etc", "/var/../etc", "/var/./lib", "/var//lib"):
            with self.assertRaises(ValueError):
                dumps.parse_includes(bad + "\n")

    def test_databases(self):
        rows = dumps.parse_databases(
            "# c\n"
            "postgres pg_dumpall /var/lib/pgsql -\n"
            "sqlite .backup /var/lib/app/app.db app\n"
        )
        self.assertEqual(len(rows), 2)
        with self.assertRaises(DumpFailure):
            dumps.parse_databases("postgres pg_dump /var/lib/pgsql\n")
        with self.assertRaises(DumpFailure):
            dumps.parse_databases("postgres pg_dumpall /var/lib/pgsql cluster\n")
        self.assertTrue(dumps.bad_live("/var/backups", "/var/backups/pelicanus"))
        self.assertTrue(dumps.bad_live("/", "/var/backups/pelicanus"))
        self.assertFalse(dumps.bad_live("/var/lib/pgsql", "/var/backups/pelicanus"))

    def test_commands(self):
        dump = "/var/backups/pelicanus"
        defaults = "/etc/pelicanus-backup/mariadb-dump.cnf"
        cluster = {
            "kind": "postgres", "tool": "pg_dumpall",
            "live": "/var/lib/pgsql", "name": "-",
        }
        argv, dest, capture = dumps.command(cluster, dump, defaults)
        self.assertEqual(argv, ["runuser", "-u", "postgres", "--", "pg_dumpall"])
        self.assertEqual(dest, dump + "/postgres/cluster.sql")
        self.assertTrue(capture)
        named = {
            "kind": "postgres", "tool": "pg_dump",
            "live": "/var/lib/pgsql", "name": "app",
        }
        argv, dest, capture = dumps.command(named, dump, defaults)
        self.assertEqual(argv, ["runuser", "-u", "postgres", "--", "pg_dump", "app"])
        self.assertTrue(capture)
        maria = {
            "kind": "mariadb", "tool": "mariadb-dump",
            "live": "/var/lib/mysql", "name": "all",
        }
        argv, dest, capture = dumps.command(maria, dump, defaults)
        self.assertEqual(argv[0], "mariadb-dump")
        self.assertIn("--all-databases", argv)
        self.assertIn("--defaults-extra-file=" + defaults, argv)
        self.assertEqual(dest, dump + "/mariadb/all.sql")
        self.assertFalse(capture)
        one = dict(maria, name="appdb")
        argv, dest, _capture = dumps.command(one, dump, defaults)
        self.assertEqual(argv[-1], "appdb")
        self.assertNotIn("--all-databases", argv)
        lmdb = {
            "kind": "lmdb", "tool": "mdb_copy",
            "live": "/var/lib/powerdns", "name": "pdns",
        }
        argv, dest, capture = dumps.command(lmdb, dump, defaults)
        self.assertEqual(argv, ["mdb_copy", "/var/lib/powerdns", dest])
        self.assertEqual(dest, dump + "/lmdb/pdns")
        sqlite = {
            "kind": "sqlite", "tool": ".backup",
            "live": "/var/lib/app/app.db", "name": "app",
        }
        argv, dest, capture = dumps.command(sqlite, dump, defaults)
        self.assertEqual(
            argv, ["sqlite3", "/var/lib/app/app.db", ".backup " + dest])
        self.assertEqual(dest, dump + "/sqlite/app.db")

    def test_shallow_dump_dir_and_mariadb_mode(self):
        entry = {
            "kind": "sqlite", "tool": ".backup",
            "live": "/var/lib/app/app.db", "name": "app",
        }
        with self.assertRaises(DumpFailure):
            dumps.validate([entry], "/tmp/dumps", "/no/such")
        tree = Tree(self)
        tools = os.path.join(tree.root, "tools")
        os.makedirs(tools)
        write_text(os.path.join(tools, "mariadb-dump"), "#!/bin/bash\nexit 0\n", mode=0o755)
        os.environ["PATH"] = tools + os.pathsep + "/usr/bin:/bin"
        maria = {
            "kind": "mariadb", "tool": "mariadb-dump",
            "live": "/var/lib/mysql", "name": "app",
        }
        path = os.path.join(tree.etc, "mariadb-dump.cnf")
        write_text(path, "[client]\nuser=backup\n", mode=0o644)
        with self.assertRaises(DumpFailure):
            dumps.validate([maria], tree.dump, path)
        os.chmod(path, 0o600)
        dumps.validate([maria], tree.dump, path)


class TestHostRun(unittest.TestCase):
    def _job(self, **kwargs):
        tree = Tree(self)
        tree.host_env()
        tree.write_host_files(**kwargs)
        os.environ["RESTIC_PASSWORD"] = REPO_SECRET
        os.environ["RESTIC_REPOSITORY_FILE"] = "/tmp/not-used"
        return tree

    def test_empty_repo_inits_then_backs_up(self):
        tree = self._job()
        code, out, err = run_main(hostjob.main)
        self.assertEqual(code, 0, err)
        self.assertEqual(tree.commands(), ["init", "backup"])
        self.assertNotIn(("DELETE", "/config"), tree.requests())
        start = next(row for row in tree.gateway_log() if row["event"] == "start")
        self.assertTrue(start["auth_match"])
        self.assertTrue(start["append_only"])
        self.assertEqual(start["role"], "host")
        self.assertEqual(start["host_id"], "test1.com")
        backup = next(row for row in tree.restic_log() if row["command"] == "backup")
        argv = backup["argv"]
        self.assertEqual(argv[:9], [
            "backup", "--host", "test1.com", "--group-by", "host",
            "--tag", "daily", "--tag", "2026-12-14",
        ])
        self.assertIn("--exclude-caches", argv)
        self.assertIn("--one-file-system", argv)
        self.assertEqual(argv[argv.index("--retry-lock") + 1], "15m")
        self.assertIn("--stuck-request-timeout", argv)
        self.assertIn("rest.connections=1", argv)
        self.assertGreater(argv.index(tree.include), argv.index("--json"))
        self.assertNotIn("--repository-version", argv)
        self.assertNotIn("--insecure-no-password", argv)
        self.assertFalse(backup["has_password"])
        self.assertFalse(backup["has_repository_file"])
        self.assertEqual(backup["pack_size"], "64")
        self.assertEqual(backup["compression"], "max")
        self.assertEqual(backup["host"], "test1.com")
        self.assertTrue(backup["repository"].startswith("rest:http://127.0.0.1:"))
        self.assertEqual(tree.synccom_log()[0]["argv"], ["ls", "/"])
        self.assertEqual(tree.synccom_log()[0]["home"], tree.home)
        self.assertNotIn("login", [arg for row in tree.synccom_log() for arg in row["argv"]])
        doc = tree.read_status()
        self.assertEqual(doc["host_id"], "test1.com")
        self.assertEqual(doc["last_attempt"], "2026-12-14T03:00:00Z")
        self.assertEqual(doc["last_success"], "2026-12-14T03:00:00Z")
        self.assertEqual(doc["snapshot_id"], HEX)
        self.assertEqual(doc["data_added"], 100)
        self.assertEqual(doc["data_added_packed"], 40)
        self.assertIsNone(doc["error"])
        self.assertIn(HEX, out)
        tree.assert_no_secrets(out, err)
        self.assertEqual(parse_time(doc["last_success"]).tzinfo.utcoffset(
            parse_time(doc["last_success"])).total_seconds(), 0)

    def test_ready_repository_skips_init(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "config.status"), "200\n")
        write_text(os.path.join(tree.fake, "keys.json"), json.dumps([
            {"name": HEX, "size": 12}]))
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 0, err)
        self.assertEqual(tree.commands(), ["backup"])
        self.assertFalse(any(method == "DELETE" for method, _path in tree.requests()))

    def test_delete_keys_then_init(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "keys.json"), json.dumps([
            {"name": HEX, "size": 12}]))
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 0, err)
        self.assertIn(("DELETE", "/keys/" + HEX), tree.requests())
        self.assertEqual(tree.commands(), ["init", "backup"])

    def test_delete_config_then_init(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "config.status"), "200\n")
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 0, err)
        self.assertIn(("DELETE", "/config"), tree.requests())
        self.assertEqual(tree.commands()[0], "init")

    def test_blocked_when_snapshots_have_no_config(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "snapshots.json"), json.dumps([
            {"name": HEX, "size": 4}]))
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertEqual(tree.read_status()["error"], "init-blocked")
        self.assertIn("snapshots exist and config does not", err)
        self.assertEqual(tree.commands(), [])
        self.assertFalse(any(method == "DELETE" for method, _path in tree.requests()))

    def test_blocked_when_keys_are_empty(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "config.status"), "200\n")
        write_text(os.path.join(tree.fake, "snapshots.json"), json.dumps([
            {"name": HEX, "size": 4}]))
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertIn("snapshots exist and keys are empty", err)
        self.assertEqual(tree.commands(), [])
        self.assertFalse(any(method == "DELETE" for method, _path in tree.requests()))

    def test_repair_delete_failure_does_not_init(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "keys.json"), json.dumps([
            {"name": HEX, "size": 12}]))
        write_text(os.path.join(tree.fake, "delete.status"), "403\n")
        code, _out, _err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertEqual(tree.read_status()["error"], "repair-delete-failed")
        self.assertEqual(tree.commands(), [])

    def test_list_failure_is_not_an_empty_repo(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "keys.json"), "fail\n")
        code, _out, _err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertEqual(tree.read_status()["error"], "list-failed")
        self.assertEqual(tree.commands(), [])

    def test_session_expired(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "ls-stderr"), "API BODY secret-noise Session expired\n")
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 2)
        self.assertEqual(tree.read_status()["error"], "session-expired")
        self.assertIn("Do not log in on this host.", err)
        self.assertNotIn("API BODY", err)
        self.assertNotIn("secret-noise", err)
        self.assertEqual(tree.gateway_log(), [])

    def test_other_synccom_error_is_not_echoed(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "ls-stderr"), "upstream blob secret-noise\n")
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertEqual(tree.read_status()["error"], "synccom-ls-failed")
        self.assertIn("synccom ls failed", err)
        self.assertNotIn("secret-noise", err)

    def test_no_includes_and_bad_paths(self):
        tree = self._job(includes="# nothing yet\n")
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertEqual(tree.read_status()["error"], "no-includes")
        self.assertEqual(tree.synccom_log(), [])
        self.assertIn("no-includes", err)
        tree.write_host_files(includes="../etc\n")
        code, _out, _err = run_main(hostjob.main)
        self.assertEqual(tree.read_status()["error"], "bad-include")
        self.assertEqual(code, 1)

    def test_bad_host_and_password_mode(self):
        tree = self._job(host_id="test1")
        code, _out, _err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertEqual(tree.read_status()["error"], "bad-host-id")
        self.assertIsNone(tree.read_status()["host_id"])
        tree.write_host_files()
        os.chmod(os.environ["PELICANUS_PASSWORD_FILE"], 0o644)
        code, _out, _err = run_main(hostjob.main)
        self.assertEqual(tree.read_status()["error"], "bad-mode")
        self.assertEqual(tree.synccom_log(), [])
        os.unlink(os.environ["PELICANUS_PASSWORD_FILE"])
        code, _out, _err = run_main(hostjob.main)
        self.assertEqual(tree.read_status()["error"], "missing-password")

    def test_incomplete_updates_success_and_failure_does_not(self):
        tree = self._job()
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 0, err)
        os.environ["PELICANUS_NOW"] = "2026-12-14T04:00:00Z"
        write_text(os.path.join(tree.fake, "restic-exit.json"), json.dumps({"backup": 3}))
        write_text(os.path.join(tree.fake, "backup-summary.json"), json.dumps({
            "message_type": "summary",
            "snapshot_id": HEX_B,
            "data_added": 7,
            "data_added_packed": 3,
        }))
        # The repository is now initialized from the gateway's point of view.
        write_text(os.path.join(tree.fake, "config.status"), "200\n")
        write_text(os.path.join(tree.fake, "keys.json"), json.dumps([
            {"name": HEX, "size": 12}]))
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 3, err)
        doc = tree.read_status()
        self.assertEqual(doc["error"], "incomplete")
        self.assertEqual(doc["last_success"], "2026-12-14T04:00:00Z")
        self.assertEqual(doc["snapshot_id"], HEX_B)
        self.assertIn("warning: restic backup incomplete", err)
        write_text(os.path.join(tree.fake, "restic-exit.json"), json.dumps({"backup": 1}))
        write_text(os.path.join(tree.fake, "restic-stderr.txt"), "password=hunter2 failed\n")
        os.environ["PELICANUS_NOW"] = "2026-12-14T05:00:00Z"
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        doc = tree.read_status()
        self.assertEqual(doc["last_success"], "2026-12-14T04:00:00Z")
        self.assertEqual(doc["snapshot_id"], HEX_B)
        self.assertEqual(doc["data_added"], 7)
        self.assertNotIn("hunter2", doc["error"])
        self.assertNotIn("hunter2", err)
        self.assertEqual(doc["last_attempt"], "2026-12-14T05:00:00Z")

    def test_missing_summary_is_not_success(self):
        tree = self._job()
        write_text(os.path.join(tree.fake, "backup-summary.json"), "missing\n")
        code, _out, _err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        doc = tree.read_status()
        self.assertEqual(doc["error"], "restic-summary-missing")
        self.assertIsNone(doc["last_success"])

    def test_dump_is_included_and_failure_skips_backup(self):
        tree = self._job(databases="sqlite .backup /var/lib/app/app.db app\n")
        tools = os.path.join(tree.root, "tools")
        os.makedirs(tools)
        script = os.path.join(tools, "sqlite3")
        write_text(script, "\n".join([
            "#!/bin/bash",
            "if [ -n \"${RESTIC_PASSWORD:-}${PELICANUS_REST_PASSWORD:-}${RESTIC_REST_PASSWORD:-}\" ]; then",
            "\texit 1",
            "fi",
            "dest=\"${2#.backup }\"",
            "printf 'dump\\n' > \"$dest\"",
            "",
        ]), mode=0o755)
        os.environ["PATH"] = tools + os.pathsep + os.environ["PATH"]
        os.environ["RESTIC_PASSWORD"] = REPO_SECRET
        os.makedirs(tree.dump, mode=0o700)
        sentinel = os.path.join(tree.dump, "old-dump")
        write_text(sentinel, "old\n")
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 0, err)
        self.assertFalse(os.path.exists(sentinel))
        dumped = os.path.join(tree.dump, "sqlite", "app.db")
        self.assertGreater(os.path.getsize(dumped), 0)
        backup = next(row for row in tree.restic_log() if row["command"] == "backup")
        argv = backup["argv"]
        self.assertIn(tree.dump, argv)
        self.assertIn("/var/lib/app/app.db", argv)
        self.assertIn("/var/lib/app/app.db-wal", argv)
        self.assertIn("/var/lib/app/app.db-shm", argv)
        # A failing dump still removes the old tree, and does not back up.
        write_text(script, "#!/bin/bash\nexit 1\n", mode=0o755)
        os.makedirs(tree.dump, mode=0o700, exist_ok=True)
        write_text(sentinel, "old\n")
        before = len(tree.restic_log())
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertEqual(tree.read_status()["error"], "dump-failed")
        self.assertIn("dump-failed sqlite app", err)
        self.assertNotIn("backup", [row["command"] for row in tree.restic_log()[before:]])
        self.assertEqual(tree.read_status()["snapshot_id"], HEX)

    def test_missing_dump_binary_does_not_call_synccom(self):
        tree = self._job(databases="sqlite .backup /var/lib/app/app.db app\n")
        os.environ["PATH"] = "/usr/bin:/bin"
        # Hide sqlite3 if the builder has one by using a PATH without it.
        tools = os.path.join(tree.root, "empty-bin")
        os.makedirs(tools)
        os.environ["PATH"] = tools
        os.makedirs(tree.dump, mode=0o700)
        sentinel = os.path.join(tree.dump, "keep")
        write_text(sentinel, "keep\n")
        code, _out, err = run_main(hostjob.main)
        self.assertEqual(code, 1)
        self.assertEqual(tree.read_status()["error"], "dump-failed")
        self.assertIn("dump-failed sqlite app", err)
        self.assertTrue(os.path.exists(sentinel))
        self.assertEqual(tree.synccom_log(), [])
        self.assertEqual(tree.gateway_log(), [])

    def test_wrapper_holds_the_lock(self):
        tree = self._job()
        lock = os.path.join(tree.root, "held.lock")
        holder = subprocess.Popen(
            ["bash", "-c", 'exec 9>"$1"; flock 9; sleep 30', "holder", lock],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(holder.kill)
        held = False
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            probe = subprocess.run(
                ["flock", "-n", lock, "true"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if probe.returncode != 0:
                held = True
                break
            time.sleep(0.05)
        self.assertTrue(held)
        os.environ["PELICANUS_LOCK"] = lock
        proc = subprocess.run(
            [os.path.join(ROOT, "sbin", "pelicanus-backup")],
            cwd=ROOT,
            env=os.environ.copy(),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("already running", proc.stderr)
        self.assertFalse(os.path.exists(tree.status_path))
        holder.kill()
        holder.wait(timeout=5)
        os.unlink(os.environ["PELICANUS_PASSWORD_FILE"])
        os.environ["PELICANUS_LOCK"] = os.path.join(tree.root, "free.lock")
        proc = subprocess.run(
            [os.path.join(ROOT, "sbin", "pelicanus-backup")],
            cwd=ROOT,
            env=os.environ.copy(),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(tree.read_status()["error"], "missing-password")
        mode = os.stat(os.path.join(ROOT, "sbin", "pelicanus-backup")).st_mode
        self.assertTrue(mode & stat.S_IXUSR)


class TestPackageLayout(unittest.TestCase):
    def test_shipped_files_and_spec(self):
        with open(os.path.join(ROOT, "etc", "excludes"), encoding="utf-8") as handle:
            excludes = handle.read().splitlines()
        for line in (
            "/root/.config/synccom",
            "/etc/pelicanus-backup/password",
            "/etc/pelicanus-backup/mariadb-dump.cnf",
            "/var/cache/pelicanus-backup",
            "/var/lib/pelicanus-backup",
            "/var/tmp",
            "/tmp",
            "**/.cache",
        ):
            self.assertIn(line, excludes)
        with open(os.path.join(ROOT, "etc", "backup.conf"), encoding="utf-8") as handle:
            conf = handle.read()
        self.assertIn("HOST_ID=\n", conf)
        self.assertNotIn("password=", conf.lower())
        with open(os.path.join(ROOT, "etc", "includes"), encoding="utf-8") as handle:
            includes = handle.read()
        self.assertTrue(all(line.startswith("#") or not line.strip() for line in includes.splitlines()))
        spec_path = os.path.join(ROOT, "pelicanus-backup.spec")
        if os.path.isfile(spec_path):
            with open(spec_path, encoding="utf-8") as handle:
                spec = handle.read()
            self.assertIn("Version:\t0.2.0", spec)
            self.assertNotIn("systemctl", spec)
            self.assertNotIn("%post", spec)
            self.assertNotIn("%systemd_post", spec)
        with open(os.path.join(ROOT, "systemd", "pelicanus-backup.timer"), encoding="utf-8") as handle:
            timer = handle.read()
        self.assertIn("OnCalendar=*-*-* 02:30:00 UTC", timer)
        self.assertIn("RandomizedDelaySec=30m", timer)
        with open(os.path.join(ROOT, "systemd", "pelicanus-freshness.timer"), encoding="utf-8") as handle:
            fresh = handle.read()
        self.assertIn("OnCalendar=*-*-* 12:00:00 UTC", fresh)
        with open(os.path.join(ROOT, "systemd", "pelicanus-backup.service"), encoding="utf-8") as handle:
            service = handle.read()
        self.assertIn("ExecStart=/usr/sbin/pelicanus-backup", service)
        self.assertNotIn("ProtectSystem", service)
        with open(os.path.join(ROOT, "pelicanus_backup", "hostjob.py"), encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn('"login"', source)
        self.assertNotIn("'login'", source)
        self.assertNotIn("synccom rm", source)


if __name__ == "__main__":
    unittest.main()
