# SPDX-License-Identifier: GPL-3.0-only
"""restic 0.20.0 against the gateway and the in-memory client.

The test fails when the restic binary is missing. It does not skip.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))

import harness


def setUpModule():
    harness.ensure_home()


def restic_binary():
    candidates = []
    override = os.environ.get("RESTIC")
    if override:
        candidates.append(override)
    candidates.extend(("/usr/bin/restic", "/tmp/pelicanus-restic-build/restic"))
    seen = []
    for path in candidates:
        if path in seen or not os.path.isfile(path) or not os.access(path, os.X_OK):
            continue
        seen.append(path)
        result = subprocess.run(
            [path, "version"], check=False, capture_output=True, text=True)
        if result.returncode == 0 and "restic 0.20.0" in result.stdout:
            return path
    raise AssertionError("restic 0.20.0 is not installed")


class ResticTests(unittest.TestCase):
    def test_version_is_0_20_0(self):
        result = subprocess.run(
            [restic_binary(), "version"],
            check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("restic 0.20.0", result.stdout)

    def test_init_backup_and_restore(self):
        binary = restic_binary()
        world = harness.World()
        self.addCleanup(world.close)
        home = tempfile.mkdtemp(prefix="pelicanus-restic-home-")
        cache = os.path.join(home, "cache")
        source = os.path.join(home, "source")
        target = os.path.join(home, "restore")
        os.makedirs(source)
        payload = b"pelicanus-restic-roundtrip\n" + b"0123456789abcdef"
        sample = os.path.join(source, "sample.txt")
        with open(sample, "wb") as handle:
            handle.write(payload)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin"),
            "HOME": home,
            "LANG": "C",
            "LC_ALL": "C",
            "TMPDIR": home,
            "RESTIC_CACHE_DIR": cache,
            "RESTIC_REPOSITORY": f"rest:http://127.0.0.1:{world.port}/",
            "RESTIC_PASSWORD": "repo-password",
            "RESTIC_REST_USERNAME": world.username,
            "RESTIC_REST_PASSWORD": world.password,
        }
        flags = ["--stuck-request-timeout", "30m", "-o", "rest.connections=1"]

        def run(*args):
            result = subprocess.run(
                [binary, *args], check=False, capture_output=True, text=True,
                env=env, timeout=120)
            self.assertEqual(
                result.returncode, 0,
                f"{args}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}",
            )
            return result

        run("init", "--repository-version", "2", *flags)
        trace = world.server.trace
        creates = [
            item for item in trace
            if item["method"] == "POST" and "create=true" in item["query"]
        ]
        self.assertTrue(creates)
        self.assertTrue(all(item["status"] == 200 for item in creates))
        key_at = next(
            index for index, item in enumerate(trace)
            if item["method"] == "POST" and item["path"].startswith("/keys/"))
        config_at = next(
            index for index, item in enumerate(trace)
            if item["method"] == "POST" and item["path"] == "/config")
        self.assertLess(key_at, config_at)

        run("backup", source, *flags)
        run("restore", "latest", "--target", target, *flags)
        restored = os.path.join(target, source.lstrip(os.sep), "sample.txt")
        # restic restores the absolute source path under the target.
        if not os.path.isfile(restored):
            found = []
            for dirpath, _dirs, names in os.walk(target):
                for name in names:
                    found.append(os.path.join(dirpath, name))
            restored = next(
                (path for path in found if path.endswith("sample.txt")), "")
        with open(restored, "rb") as handle:
            self.assertEqual(handle.read(), payload)

        self.assertFalse(any(item["status"] == 204 for item in world.server.trace))
        lock_deletes = [
            item for item in world.server.trace
            if item["method"] == "DELETE" and item["path"].startswith("/locks/")
        ]
        self.assertTrue(lock_deletes)
        self.assertTrue(all(item["status"] == 200 for item in lock_deletes))

        status, body, headers = world.exchange("GET", "/data/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"),
                         "application/vnd.x.restic.rest.v2")
        self.assertEqual(headers.get("server"), "pelicanus-sync-gateway")
        items = json.loads(body)
        self.assertTrue(items)
        name = items[0]["name"]
        self.assertGreaterEqual(items[0]["size"], 16)
        status, whole, whole_headers = world.exchange("GET", "/data/" + name)
        self.assertEqual(status, 200)
        status, sliced, slice_headers = world.exchange(
            "GET", "/data/" + name, headers={"Range": "bytes=0-15"})
        self.assertEqual(status, 206)
        self.assertEqual(sliced, whole[:16])
        self.assertEqual(len(sliced), 16)
        self.assertEqual(slice_headers["content-length"], "16")
        self.assertEqual(whole_headers["content-length"], str(len(whole)))

        before = world.client.calls
        status, _body, headers = world.exchange("GET", "/config", auth=False)
        self.assertEqual(status, 401)
        self.assertEqual(world.client.calls, before)
        self.assertIn("basic", headers["www-authenticate"].lower())

        shutil.rmtree(home, ignore_errors=True)
