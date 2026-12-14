# SPDX-License-Identifier: GPL-3.0-only
"""Fake-client tests for the loopback gateway."""

import io
import json
import logging
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager, redirect_stderr

sys.path.insert(0, os.path.dirname(__file__))

import requests

import harness
from fakesync import MemSync, jailed_client

# The info check is cached. Turn it on before any request thread starts,
# so a line is not dropped as disabled and then kept out by that cache.
logging.getLogger("pelicanus_backup").setLevel(logging.INFO)
from pelicanus_backup.adapter import GatewayError, SynccomError, is_missing, open_jail
from pelicanus_backup.gateway import build_parser, prepare, stop
from pelicanus_backup.role import (
    parse_bind,
    parse_size,
    private_file,
    role_problem,
    valid_host_id,
)


def setUpModule():
    harness.ensure_home()


@contextmanager
def patched_env(**values):
    saved = {}
    for key, value in values.items():
        saved[key] = os.environ.get(key)
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def write_private(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(text)
    os.chmod(path, 0o600)


class RoleTests(unittest.TestCase):
    def setUp(self):
        self.mod = harness.synccom_module()

    def cfg(self, **overrides):
        client, _root = jailed_client()
        values = harness.host_cfg(client)
        values.update(overrides)
        return values

    def test_host_id_accepts_an_fqdn(self):
        self.assertTrue(valid_host_id("test1.com"))
        self.assertTrue(valid_host_id("a.b"))
        self.assertFalse(valid_host_id("test1"))
        self.assertFalse(valid_host_id("test1.com/extra"))
        self.assertFalse(valid_host_id("."))
        self.assertFalse(valid_host_id(".."))
        self.assertFalse(valid_host_id(""))

    def test_bind_is_loopback_only(self):
        self.assertEqual(parse_bind("127.0.0.1:44124"), ("127.0.0.1", 44124))
        self.assertEqual(parse_bind("127.0.0.1:0"), ("127.0.0.1", 0))
        for refused in ("localhost:80", "0.0.0.0:80", "::1:80", "127.0.0.1",
                        "127.0.0.1:99999", "127.0.0.2:80"):
            self.assertIsNone(parse_bind(refused), refused)

    def test_size_units_are_binary(self):
        self.assertEqual(parse_size("2G"), 2 * 1024 ** 3)
        self.assertEqual(parse_size("50g"), 50 * 1024 ** 3)
        self.assertEqual(parse_size("1K"), 1024)
        self.assertIsNone(parse_size("0"))
        self.assertIsNone(parse_size("2GB"))
        self.assertIsNone(parse_size("nope"))

    def test_private_file_rejects_a_symlink_and_an_open_mode(self):
        root = tempfile.mkdtemp()
        path = os.path.join(root, "secret")
        write_private(path, "nope")
        self.assertTrue(private_file(path))
        os.chmod(path, 0o644)
        self.assertFalse(private_file(path))
        os.chmod(path, 0o600)
        link = os.path.join(root, "link")
        os.symlink(path, link)
        self.assertFalse(private_file(link))

    def test_split_host_is_not_this_host(self):
        cfg = self.cfg(chroot="/Pelicanus/Backups/test1/com")
        self.assertEqual(
            role_problem(self.mod, cfg, "test1.com", "host", True),
            "session is not confined to this host",
        )

    def test_dot_segment_is_the_same_directory(self):
        cfg = self.cfg(chroot="/Pelicanus/Backups/./test1.com")
        self.assertIsNone(role_problem(self.mod, cfg, "test1.com", "host", True))

    def test_dotdot_is_refused(self):
        cfg = self.cfg(chroot="/Pelicanus/../Backups/test1.com")
        message = role_problem(self.mod, cfg, "test1.com", "host", True)
        self.assertIn("..", message)

    def test_host_requires_append_only_and_admin_refuses_it(self):
        cfg = self.cfg()
        self.assertIn("append-only", role_problem(self.mod, cfg, "test1.com", "host", False))
        self.assertIn("append-only", role_problem(self.mod, cfg, "test1.com", "admin", True))
        self.assertIsNone(role_problem(self.mod, cfg, "test1.com", "admin", False))

    def test_files_access_must_be_off(self):
        cfg = self.cfg()
        del cfg["allow_files"]
        self.assertEqual(
            role_problem(self.mod, cfg, "test1.com", "host", True),
            "files access is enabled",
        )

    def test_host_requires_the_vault_root_key(self):
        cfg = self.cfg()
        del cfg["default_root"]
        self.assertEqual(
            role_problem(self.mod, cfg, "test1.com", "host", True),
            "default root is not the vault",
        )
        self.assertIsNone(role_problem(self.mod, cfg, "test1.com", "admin", False))

    def test_missing_phrases_are_not_session_failures(self):
        self.assertTrue(is_missing("Not found: /config"))
        self.assertTrue(is_missing("Directory not found: /keys"))
        self.assertFalse(is_missing("Session expired. Run: synccom login"))
        self.assertFalse(is_missing("chroot directory not found: /Pelicanus"))

    def test_open_jail_selects_the_host_directory(self):
        client, root_id = jailed_client("test1.com")
        self.assertEqual(open_jail(self.mod, harness.host_cfg(client), client), root_id)

    def test_open_jail_reports_a_missing_directory(self):
        client = MemSync()
        with self.assertRaises(SynccomError) as caught:
            open_jail(self.mod, harness.host_cfg(client), client)
        self.assertIn("chroot directory not found", str(caught.exception))

    def test_default_synccom_path(self):
        args = build_parser().parse_args([
            "--role", "host", "--host-id", "test1.com", "--password-file", "x",
        ])
        self.assertEqual(args.synccom, "/usr/bin/synccom")
        self.assertEqual(args.bind, "127.0.0.1:44124")
        self.assertEqual(args.cache_limit, "2G")
        self.assertFalse(args.append_only)
        self.assertEqual(args.cache, "/var/cache/pelicanus-backup/objects")
        self.assertEqual(args.spool, "/var/cache/pelicanus-backup/spool")


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.password = os.path.join(self.tmp.name, "password")
        write_private(self.password, "not-the-http-secret")
        self.sentinel = "UNIQUE-PASSWORD-CONTENTS"
        write_private(self.password, self.sentinel)

    def argv(self, *extra):
        return [
            "--role", "host",
            "--append-only",
            "--host-id", "test1.com",
            "--password-file", self.password,
            "--cache", os.path.join(self.tmp.name, "cache"),
            "--spool", os.path.join(self.tmp.name, "spool"),
            "--synccom", "/usr/local/bin/synccom",
            *extra,
        ]

    def run_prepare(self, argv, **env):
        values = {
            "PELICANUS_REST_USERNAME": "restic",
            "PELICANUS_REST_PASSWORD": "secret",
        }
        values.update(env)
        stderr = io.StringIO()
        with patched_env(**values):
            with redirect_stderr(stderr):
                try:
                    server = prepare(argv)
                except SystemExit as exc:
                    return exc.code, stderr.getvalue(), None
        return 0, stderr.getvalue(), server

    def test_bad_bind_exits_2(self):
        code, text, server = self.run_prepare(self.argv("--bind", "0.0.0.0:9"))
        self.assertEqual(code, 2)
        self.assertIsNone(server)
        self.assertIn("127.0.0.1", text)
        self.assertNotIn(self.sentinel, text)

    def test_bad_auth_exits_2_without_printing_the_secret(self):
        code, text, server = self.run_prepare(
            self.argv(),
            PELICANUS_REST_USERNAME="user:name",
            PELICANUS_REST_PASSWORD="line\nsecret",
        )
        self.assertEqual(code, 2)
        self.assertIsNone(server)
        self.assertIn("basic auth is unusable", text)
        self.assertNotIn("line", text)
        self.assertNotIn("user:name", text)

    def test_empty_auth_exits_2(self):
        code, text, _server = self.run_prepare(
            self.argv(),
            PELICANUS_REST_USERNAME="",
            PELICANUS_REST_PASSWORD="",
        )
        self.assertEqual(code, 2)
        self.assertIn("basic auth is unusable", text)

    def test_short_host_id_exits_2(self):
        code, text, _server = self.run_prepare(self.argv("--host-id", "test1"))
        self.assertEqual(code, 2)
        self.assertIn("dotted name", text)

    def test_host_without_append_only_exits_2(self):
        argv = self.argv()
        argv.remove("--append-only")
        code, text, _server = self.run_prepare(argv)
        self.assertEqual(code, 2)
        self.assertIn("append-only", text)

    def test_admin_append_only_exits_2(self):
        argv = self.argv("--role", "admin")
        code, text, _server = self.run_prepare(argv)
        self.assertEqual(code, 2)
        self.assertIn("append-only", text)

    def test_open_password_file_exits_2(self):
        os.chmod(self.password, 0o644)
        code, text, _server = self.run_prepare(self.argv())
        self.assertEqual(code, 2)
        self.assertIn("password file", text)
        self.assertNotIn(self.sentinel, text)

    def test_missing_client_exits_2_without_reading_the_password(self):
        argv = self.argv("--synccom", os.path.join(self.tmp.name, "missing-synccom"))
        code, text, _server = self.run_prepare(argv)
        self.assertEqual(code, 2)
        self.assertIn("synccom client is missing", text)
        self.assertNotIn(self.sentinel, text)

    def test_split_host_exits_before_the_network(self):
        session = os.path.join(harness.ensure_home(), ".config", "synccom", "config.json")
        write_private(session, json.dumps({
            "chroot": "/Pelicanus/Backups/test1/com",
            "allow_files": False,
            "allow_vault": True,
            "default_root": "vault",
        }))
        code, text, server = self.run_prepare(self.argv("--synccom", harness.synccom_path()))
        self.assertEqual(code, 2)
        self.assertIsNone(server)
        self.assertIn("not confined", text)
        self.assertNotIn(self.sentinel, text)

    def test_incomplete_session_exits_2(self):
        session = os.path.join(harness.ensure_home(), ".config", "synccom", "config.json")
        write_private(session, json.dumps({
            "chroot": "/Pelicanus/Backups/test1.com",
            "allow_files": False,
            "allow_vault": True,
            "default_root": "vault",
        }))
        code, text, _server = self.run_prepare(self.argv("--synccom", harness.synccom_path()))
        self.assertEqual(code, 2)
        self.assertIn("incomplete", text)

    def test_session_expired_at_startup_exits_2(self):
        fake = os.path.join(self.tmp.name, "synccom")
        with open(fake, "w") as handle:
            handle.write(FAKE_SYNCCOM)
        os.chmod(fake, 0o755)
        session = os.path.join(harness.ensure_home(), ".config", "synccom", "config.json")
        write_private(session, json.dumps({
            "chroot": "/Pelicanus/Backups/test1.com",
            "allow_files": False,
            "allow_vault": True,
            "default_root": "vault",
            "access_token": "dummy-token",
            "access_secret": "dummy-secret",
            "uid": 1,
            "web_device_id": 2,
            "web_sync_id": 3,
            "pubkey_id": 4,
            "meta_key": "bQ==",
            "priv_key_pem": "pem",
        }))
        code, text, server = self.run_prepare(self.argv("--synccom", fake))
        self.assertEqual(code, 2)
        self.assertIsNone(server)
        self.assertIn("Session expired", text)
        self.assertNotIn("dummy-token", text)
        self.assertNotIn(self.sentinel, text)

    def test_bind_failure_exits_1(self):
        held = socket.socket()
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        self.addCleanup(held.close)
        port = held.getsockname()[1]
        fake = os.path.join(self.tmp.name, "synccom-ok")
        with open(fake, "w") as handle:
            handle.write(FAKE_SYNCCOM.replace(
                'die("Session expired. Run: synccom login")',
                "return 7",
            ))
        os.chmod(fake, 0o755)
        session = os.path.join(harness.ensure_home(), ".config", "synccom", "config.json")
        write_private(session, json.dumps({
            "chroot": "/Pelicanus/Backups/test1.com",
            "allow_files": False,
            "allow_vault": True,
            "default_root": "vault",
            "access_token": "dummy-token",
            "access_secret": "dummy-secret",
            "uid": 1,
            "web_device_id": 2,
            "web_sync_id": 3,
            "pubkey_id": 4,
            "meta_key": "bQ==",
            "priv_key_pem": "pem",
        }))
        code, text, server = self.run_prepare(
            self.argv("--synccom", fake, "--bind", f"127.0.0.1:{port}"))
        if server is not None:
            stop(server)
        self.assertEqual(code, 1)
        self.assertIn("could not listen", text)
        self.assertNotIn("dummy-token", text)


FAKE_SYNCCOM = '''\
import json
import os

CONFIG_PATH = os.path.expanduser("~/.config/synccom/config.json")

def die(msg):
    raise SystemExit(msg)

def load_config():
    with open(CONFIG_PATH) as handle:
        return json.load(handle)

def chroot_parts(cfg):
    parts = []
    for part in (cfg.get("chroot") or "").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            die("chroot must not contain ..")
        parts.append(part)
    return parts

def cfg_bool(cfg, key, default=True):
    if key not in cfg or cfg[key] is None:
        return default
    value = cfg[key]
    if isinstance(value, str):
        return value.strip().lower() not in ("0", "false", "no", "off")
    return bool(value)

def get_root(cfg, args):
    return cfg["web_sync_id"], "Vault"

def jail_root(client, cfg, root_id):
    die("Session expired. Run: synccom login")

def confine_user_path(cfg, path):
    return path

class SyncClient:
    def from_config(self, cfg):
        for key in ("access_token", "access_secret", "uid", "web_device_id",
                    "web_sync_id", "pubkey_id", "meta_key", "priv_key_pem"):
            if key not in cfg:
                raise KeyError(key)
        return self
'''


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.world = harness.World()
        self.addCleanup(self.world.close)

    def exchange(self, method, path, body=None, **kwargs):
        return self.world.exchange(method, path, body=body, **kwargs)

    def post(self, path, body):
        before = len(self.world.client.uploads)
        status, payload, headers = self.exchange("POST", path, body)
        added = len(self.world.client.uploads) - before
        return status, payload, headers, added

    def test_create_empty_body_is_200(self):
        status, _body, _headers = self.exchange("POST", "/?create=true", b"")
        self.assertEqual(status, 200)
        for name in ("data", "index", "keys", "locks", "snapshots"):
            item = self.world.client.find("/" + name, self.world.root_id)
            self.assertEqual(item["type"], "dir", name)
        again, _body, _headers = self.exchange("POST", "/?create=true", b"")
        self.assertEqual(again, 200)

    def test_create_without_length_is_200(self):
        token = self._token()
        raw = (
            "POST /?create=true HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Basic {token}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        self.assertIn(b"HTTP/1.1 200", self._raw(raw))

    def test_chunked_create_keeps_the_next_request(self):
        token = self._token()
        raw = (
            "POST /?create=true HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Basic {token}\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "0\r\n"
            "\r\n"
            "GET / HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Basic {token}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        reply = self._raw(raw)
        self.assertEqual(reply.count(b"HTTP/1.1 200"), 2, reply)
        self.assertIn(b"[]", reply)
        self.assertNotIn(b"Bad request", reply)
        for name in ("data", "index", "keys", "locks", "snapshots"):
            item = self.world.client.find("/" + name, self.world.root_id)
            self.assertEqual(item["type"], "dir", name)

    def test_keepalive_sends_every_response(self):
        token = self._token()
        raw = (
            "GET / HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Basic {token}\r\n"
            "\r\n"
            "GET / HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Basic {token}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        reply = self._raw(raw)
        self.assertEqual(reply.count(b"HTTP/1.1 200"), 2, reply)
        self.assertEqual(reply.count(b"[]"), 2, reply)

    def test_get_root_is_an_empty_list(self):
        status, body, headers = self.exchange("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"[]")
        self.assertEqual(headers["content-type"], "application/vnd.x.restic.rest.v2")
        self.assertNotIn("charset", headers["content-type"])
        self.assertEqual(headers["server"], "pelicanus-sync-gateway")
        self.assertFalse(headers["server"].startswith("rclone/"))

    def test_head_root_has_the_json_length(self):
        status, body, headers = self.exchange("HEAD", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["content-length"], "2")
        self.assertEqual(headers["content-type"], "application/vnd.x.restic.rest.v2")

    def test_delete_root_is_403(self):
        status, _body, _headers = self.exchange("DELETE", "/")
        self.assertEqual(status, 403)
        self.assertEqual(self.world.client.deletes, [])

    def test_unknown_type_is_404(self):
        status, _body, _headers = self.exchange("GET", "/widgets/")
        self.assertEqual(status, 404)

    def test_bad_name_is_400_and_does_not_call_the_client(self):
        before = self.world.client.calls
        status, _body, _headers, added = self.post("/data/not-a-hash", b"hi")
        self.assertEqual(status, 400)
        self.assertEqual(added, 0)
        self.assertEqual(self.world.client.calls, before)

    def test_dotdot_and_encoded_slash_do_not_escape(self):
        before = self.world.client.calls
        status, _body, _headers = self.exchange("GET", "/keys/%2e%2e")
        self.assertEqual(status, 400)
        status, _body, _headers = self.exchange("GET", "/keys/ab%2fcd")
        self.assertEqual(status, 404)
        self.assertEqual(self.world.client.calls, before)
        with self.assertRaises(GatewayError) as caught:
            self.world.adapter.confine("/data/../keys/ab")
        self.assertEqual(caught.exception.status, 400)

    def test_zero_byte_post_is_400(self):
        status, _body, _headers, added = self.post("/keys/" + harness.hx(1), b"")
        self.assertEqual(status, 400)
        self.assertEqual(added, 0)

    def test_missing_length_is_400(self):
        name = harness.hx(2)
        before = len(self.world.client.uploads)
        raw = (
            f"POST /keys/{name} HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Basic {self._token()}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        self.assertIn(b"HTTP/1.1 400", self._raw(raw))
        self.assertEqual(len(self.world.client.uploads), before)

    def test_short_body_is_400(self):
        name = harness.hx(3)
        raw = (
            f"POST /data/{name} HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Basic {self._token()}\r\n"
            "Content-Length: 10\r\n"
            "Connection: close\r\n"
            "\r\n"
            "xxxx"
        ).encode()
        self.assertIn(b"HTTP/1.1 400", self._raw(raw, shutdown=True))
        self.assertEqual(self.world.client.uploads, [])

    def test_post_directory_is_405(self):
        status, _body, _headers, added = self.post("/data/", b"hi")
        self.assertEqual(status, 405)
        self.assertEqual(added, 0)

    def test_data_is_sharded_and_listed_flat(self):
        name = "ab" + ("cd" * 31)
        payload = b"pack-bytes"
        status, _body, _headers, added = self.post("/data/" + name, payload)
        self.assertEqual(status, 200)
        self.assertEqual(added, 1)
        stored = self.world.client.find(f"/data/ab/{name}", self.world.root_id)
        self.assertEqual(stored["type"], "file")
        self.assertEqual(int(stored["size"]), len(payload))
        with self.assertRaises(SynccomError):
            self.world.client.find("/data/" + name, self.world.root_id)
        status, body, headers = self.exchange("GET", "/data/")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/vnd.x.restic.rest.v2")
        listed = json.loads(body)
        self.assertEqual(listed, [{"name": name, "size": len(payload)}])
        self.assertIsInstance(listed[0]["size"], int)


    def test_same_size_post_skips_upload_and_keeps_the_bytes(self):
        name = harness.hx(4)
        status, _body, _headers, added = self.post("/keys/" + name, b"aaaa")
        self.assertEqual(status, 200)
        self.assertEqual(added, 1)
        status, _body, _headers, added = self.post("/keys/" + name, b"bbbb")
        self.assertEqual(status, 200)
        self.assertEqual(added, 0)
        status, body, _headers = self.exchange("GET", "/keys/" + name)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"aaaa")
        self.assertEqual(os.listdir(self.world.spool), [])

    def test_different_size_is_403(self):
        name = harness.hx(5)
        status, _body, _headers, added = self.post("/index/" + name, b"aaaa")
        self.assertEqual(status, 200)
        self.assertEqual(added, 1)
        status, _body, _headers, added = self.post("/index/" + name, b"bbbbb")
        self.assertEqual(status, 403)
        self.assertEqual(added, 0)
        _status, body, _headers = self.exchange("GET", "/index/" + name)
        self.assertEqual(body, b"aaaa")

    def test_config_same_size_skips_upload(self):
        status, _body, _headers, added = self.post("/config", b"v2-config")
        self.assertEqual(status, 200)
        self.assertEqual(added, 1)
        status, _body, _headers, added = self.post("/config", b"v2-config")
        self.assertEqual(status, 200)
        self.assertEqual(added, 0)
        _status, body, _headers = self.exchange("GET", "/config")
        self.assertEqual(body, b"v2-config")

    def test_config_different_size_is_403(self):
        self.post("/config", b"v2-config")
        status, _body, _headers, added = self.post("/config", b"longer-config")
        self.assertEqual(status, 403)
        self.assertEqual(added, 0)
        _status, body, _headers = self.exchange("GET", "/config")
        self.assertEqual(body, b"v2-config")

    def test_fake_would_store_a_second_object(self):
        name = harness.hx(6)
        parent = self.world.client.mkdir_p(["locks"], self.world.root_id)
        path = os.path.join(self.world.tmp.name, "dup")
        with open(path, "wb") as handle:
            handle.write(b"same")
        self.world.client.upload_file(path, name, parent)
        self.world.client.upload_file(path, name, parent)
        matches = [item for item in self.world.client.ls(parent) if item["name"] == name]
        self.assertEqual(len(matches), 2)

    def test_unauthenticated_is_401_and_does_not_touch_the_client(self):
        before = self.world.client.calls
        status, _body, headers = self.exchange("GET", "/config", auth=False)
        self.assertEqual(status, 401)
        self.assertEqual(self.world.client.calls, before)
        self.assertIn("basic", headers["www-authenticate"].lower())

    def test_wrong_password_and_bad_token_are_401(self):
        before = self.world.client.calls
        status, _body, _headers = self.exchange("GET", "/", password="nope")
        self.assertEqual(status, 401)
        status, _body, _headers = self.exchange(
            "GET", "/", auth=False, headers={"Authorization": "Basic %%%"})
        self.assertEqual(status, 401)
        status, _body, _headers = self.exchange(
            "GET", "/", auth=False, headers={"Authorization": "Bearer abc"})
        self.assertEqual(status, 401)
        self.assertEqual(self.world.client.calls, before)

    def test_password_may_contain_a_colon(self):
        world = harness.World(password="sec:ret")
        self.addCleanup(world.close)
        status, body, _headers = world.exchange("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"[]")

    def test_access_log_omits_the_secret(self):
        records = []

        class Grab(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        logger = logging.getLogger("pelicanus_backup")
        handler = Grab()
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.manager._clear_cache()
        self.addCleanup(logger.removeHandler, handler)
        secret = self.world.password
        self.exchange("GET", "/")
        self.assertTrue(records)
        for line in records:
            self.assertNotIn(secret, line)
            self.assertNotIn("Authorization", line)
            self.assertNotIn("token", line)

    def test_session_expired_is_503(self):
        self.world.client.fault = ("ls", SynccomError("Session expired. Run: synccom login"))
        status, body, _headers = self.exchange("GET", "/keys/")
        self.assertEqual(status, 503)
        self.assertIn(b"Session expired", body)
        self.world.client.fault = None
        status, body, _headers = self.exchange("GET", "/keys/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"[]")

    def test_other_synccom_error_is_502(self):
        self.world.client.fault = ("ls", SynccomError("mkdir failed for 'keys'"))
        status, body, _headers = self.exchange("GET", "/keys/")
        self.assertEqual(status, 502)
        self.assertEqual(body, b"upstream failed")
        self.assertNotIn(b"mkdir", body)

    def test_request_exception_is_502(self):
        self.world.client.fault = ("ls", requests.ConnectionError("down"))
        status, body, _headers = self.exchange("GET", "/index/")
        self.assertEqual(status, 502)
        self.assertEqual(body, b"upstream failed")

    def test_json_error_is_502(self):
        self.world.client.fault = ("ls", json.JSONDecodeError("bad", "doc", 0))
        status, body, _headers = self.exchange("GET", "/snapshots/")
        self.assertEqual(status, 502)
        self.assertEqual(body, b"upstream failed")

    def test_system_exit_is_502_and_the_server_stays_up(self):
        self.world.client.fault = ("ls", SystemExit(1))
        status, body, _headers = self.exchange("GET", "/locks/")
        self.assertEqual(status, 502)
        self.assertEqual(body, b"upstream failed")
        self.world.client.fault = None
        status, _body, _headers = self.exchange("GET", "/locks/")
        self.assertEqual(status, 200)

    def test_head_is_size_without_a_body_or_a_download(self):
        name = harness.hx(9)
        payload = b"0123456789abcdef"
        self.world.plant("data", name, payload)
        downloads = self.world.client.downloads
        status, body, headers = self.exchange("HEAD", "/data/" + name)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["content-length"], str(len(payload)))
        self.assertEqual(self.world.client.downloads, downloads)
        status, body, headers = self.exchange(
            "HEAD", "/data/" + name, headers={"Range": "bytes=1-2"})
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["content-length"], str(len(payload)))
        self.assertNotIn("content-range", headers)
        self.assertEqual(self.world.client.downloads, downloads)

    def test_get_without_range_is_200(self):
        name = harness.hx(10)
        payload = b"whole-object"
        self.world.plant("keys", name, payload)
        status, body, headers = self.exchange("GET", "/keys/" + name)
        self.assertEqual(status, 200)
        self.assertEqual(body, payload)
        self.assertEqual(headers["content-length"], str(len(payload)))
        self.assertNotIn("content-range", headers)

    def test_range_is_a_206_slice(self):
        name = harness.hx(11)
        payload = b"0123456789abcdef"
        self.world.plant("data", name, payload)
        status, body, headers = self.exchange(
            "GET", "/data/" + name, headers={"Range": "bytes=4-7"})
        self.assertEqual(status, 206)
        self.assertEqual(body, b"4567")
        self.assertEqual(headers["content-length"], "4")
        self.assertEqual(headers["content-range"], "bytes 4-7/16")

    def test_open_ended_range(self):
        name = harness.hx(12)
        payload = b"0123456789abcdef"
        self.world.plant("data", name, payload)
        status, body, headers = self.exchange(
            "GET", "/data/" + name, headers={"Range": "bytes=14-"})
        self.assertEqual(status, 206)
        self.assertEqual(body, b"ef")
        self.assertEqual(headers["content-length"], "2")
        self.assertEqual(headers["content-range"], "bytes 14-15/16")

    def test_unsatisfiable_range_is_416(self):
        name = harness.hx(13)
        self.world.plant("data", name, b"0123456789abcdef")
        status, _body, _headers = self.exchange(
            "GET", "/data/" + name, headers={"Range": "bytes=16-20"})
        self.assertEqual(status, 416)

    def test_suffix_and_multi_ranges_are_400(self):
        name = harness.hx(14)
        self.world.plant("data", name, b"0123456789abcdef")
        for header in ("bytes=-4", "bytes=0-1,2-3"):
            status, _body, _headers = self.exchange(
                "GET", "/data/" + name, headers={"Range": header})
            self.assertEqual(status, 400, header)

    def test_long_range_is_clamped(self):
        name = harness.hx(15)
        payload = b"0123456789abcdef"
        self.world.plant("data", name, payload)
        status, body, headers = self.exchange(
            "GET", "/data/" + name, headers={"Range": "bytes=0-999"})
        self.assertEqual(status, 206)
        self.assertEqual(body, payload)
        self.assertEqual(headers["content-length"], "16")
        self.assertEqual(headers["content-range"], "bytes 0-15/16")

    def test_second_get_uses_the_cache(self):
        name = harness.hx(16)
        self.world.plant("snapshots", name, b"snapshot-bytes")
        self.exchange("GET", "/snapshots/" + name)
        downloads = self.world.client.downloads
        status, body, _headers = self.exchange("GET", "/snapshots/" + name)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"snapshot-bytes")
        self.assertEqual(self.world.client.downloads, downloads)

    def test_directory_cache_drops_on_put(self):
        planted = harness.hx(17)
        added = harness.hx(18)
        status, body, _headers = self.exchange("GET", "/keys/")
        self.assertEqual(body, b"[]")
        self.world.plant("keys", planted, b"abc")
        _status, body, _headers = self.exchange("GET", "/keys/")
        self.assertEqual(body, b"[]")
        status, _body, _headers, added_uploads = self.post("/keys/" + added, b"zzzz")
        self.assertEqual(status, 200)
        self.assertEqual(added_uploads, 1)
        _status, body, _headers = self.exchange("GET", "/keys/")
        names = [item["name"] for item in json.loads(body)]
        self.assertEqual(names, sorted([planted, added]))

    def test_eviction_drops_the_oldest_and_keeps_an_oversize_file(self):
        small = harness.World(cache_limit=50)
        self.addCleanup(small.close)
        older = harness.hx(19)
        newer = harness.hx(20)
        status, _body, _headers = self._post(small, "/data/" + older, b"a" * 40)
        self.assertEqual(status, 200)
        status, _body, _headers = self._post(small, "/data/" + newer, b"b" * 40)
        self.assertEqual(status, 200)
        cached = self._cache_files(small)
        self.assertEqual(cached, {newer})
        huge = harness.World(cache_limit=50)
        self.addCleanup(huge.close)
        name = harness.hx(21)
        status, _body, _headers = self._post(huge, "/data/" + name, b"h" * 80)
        self.assertEqual(status, 200)
        self.assertEqual(self._cache_files(huge), {name})
        mode = os.stat(self._cache_path(huge, "data", name)).st_mode
        self.assertEqual(stat.S_IMODE(mode), 0o600)

    def test_delete_lock_is_200_not_204(self):
        name = harness.hx(22)
        self.post("/locks/" + name, b"lock")
        before = len(self.world.client.deletes)
        status, body, headers = self.exchange("DELETE", "/locks/" + name)
        self.assertEqual(status, 200)
        self.assertNotEqual(status, 204)
        self.assertEqual(body, b"")
        self.assertEqual(headers["content-length"], "0")
        self.assertEqual(len(self.world.client.deletes), before + 1)
        status, _body, _headers = self.exchange("DELETE", "/locks/" + name)
        self.assertEqual(status, 404)

    def test_host_refuses_data_index_and_snapshot_deletes(self):
        for typ, number in (("data", 23), ("index", 24), ("snapshots", 25)):
            name = harness.hx(number)
            self.post(f"/{typ}/" + name, b"kept")
            before = list(self.world.client.deletes)
            status, _body, _headers = self.exchange("DELETE", f"/{typ}/" + name)
            self.assertEqual(status, 403, typ)
            self.assertEqual(self.world.client.deletes, before)

    def test_admin_can_delete_data(self):
        name = harness.hx(26)
        self.post("/data/" + name, b"gone")
        self.world.adapter.append_only = False
        status, body, _headers = self.exchange("DELETE", "/data/" + name)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        status, _body, _headers = self.exchange("GET", "/data/" + name)
        self.assertEqual(status, 404)

    def test_half_init_key_can_be_deleted(self):
        name = harness.hx(27)
        self.world.plant("keys", name, b"key-only")
        status, _body, _headers = self.exchange("DELETE", "/keys/" + name)
        self.assertEqual(status, 200)
        with self.assertRaises(SynccomError):
            self.world.client.find("/keys/" + name, self.world.root_id)

    def test_key_delete_is_forbidden_once_a_snapshot_or_config_exists(self):
        key = harness.hx(28)
        snap = harness.hx(29)
        self.world.plant("keys", key, b"key")
        self.world.plant("snapshots", snap, b"snap")
        before = list(self.world.client.deletes)
        status, _body, _headers = self.exchange("DELETE", "/keys/" + key)
        self.assertEqual(status, 403)
        self.assertEqual(self.world.client.deletes, before)
        self.world.adapter.append_only = False
        self.exchange("DELETE", "/snapshots/" + snap)
        self.world.adapter.append_only = True
        self.post("/config", b"config-file")
        before = list(self.world.client.deletes)
        status, _body, _headers = self.exchange("DELETE", "/keys/" + key)
        self.assertEqual(status, 403)
        self.assertEqual(self.world.client.deletes, before)

    def test_config_delete_only_when_keys_and_snapshots_are_empty(self):
        self.post("/config", b"temp-config")
        status, _body, _headers = self.exchange("DELETE", "/config")
        self.assertEqual(status, 200)
        self.post("/config", b"with-key")
        self.world.plant("keys", harness.hx(30), b"key")
        before = list(self.world.client.deletes)
        status, _body, _headers = self.exchange("DELETE", "/config")
        self.assertEqual(status, 403)
        self.assertEqual(self.world.client.deletes, before)
        # A non-hex child still counts as a snapshot, and is hidden from list.
        self.world.adapter.append_only = False
        self.exchange("DELETE", "/keys/" + harness.hx(30))
        self.world.adapter.append_only = True
        self.world.plant("snapshots", "notes", b"x")
        status, body, _headers = self.exchange("GET", "/snapshots/")
        self.assertEqual(json.loads(body), [])
        status, _body, _headers = self.exchange("DELETE", "/config")
        self.assertEqual(status, 403)

    def test_a_subdirectory_does_not_block_the_half_init_delete(self):
        self.world.client.mkdir_p(["snapshots", "nested"], self.world.root_id)
        name = harness.hx(31)
        self.world.plant("keys", name, b"orphan-key")
        status, _body, _headers = self.exchange("DELETE", "/keys/" + name)
        self.assertEqual(status, 200)

    def test_directory_name_is_not_deleted(self):
        name = harness.hx(32)
        directory = self.world.client.mkdir_p(["keys", name], self.world.root_id)
        path = os.path.join(self.world.tmp.name, "child")
        with open(path, "wb") as handle:
            handle.write(b"inside")
        self.world.client.upload_file(path, "child", directory)
        before = list(self.world.client.deletes)
        status, _body, _headers = self.exchange("DELETE", "/keys/" + name)
        self.assertEqual(status, 403)
        self.assertEqual(self.world.client.deletes, before)
        child = self.world.client.find(f"/keys/{name}/child", self.world.root_id)
        self.assertEqual(child["name"], "child")
        status, _body, _headers = self.exchange("HEAD", "/keys/" + name)
        self.assertEqual(status, 403)

    def test_retry_is_accepted_while_an_upload_holds_the_lock(self):
        name = harness.hx(33)
        body = b"parallel"
        started = threading.Event()
        release = threading.Event()
        real = self.world.client.upload_file

        def slow(local_path, filename, parent_sync_id):
            started.set()
            if not release.wait(5):
                raise TimeoutError("upload was not released")
            return real(local_path, filename, parent_sync_id)

        self.world.client.upload_file = slow
        results = {}

        def once(key):
            status, _body, _headers = self.exchange("POST", "/keys/" + name, body)
            results[key] = status

        first = threading.Thread(target=once, args=("first",))
        second = threading.Thread(target=once, args=("second",))
        first.start()
        self.assertTrue(started.wait(5))
        second.start()
        try:
            seen_two = False
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if len(os.listdir(self.world.spool)) >= 2:
                    seen_two = True
                    break
                time.sleep(0.02)
            self.assertTrue(seen_two)
        finally:
            release.set()
            first.join(5)
            second.join(5)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertEqual(results.get("first"), 200)
        self.assertEqual(results.get("second"), 200)
        self.assertEqual(len(self.world.client.uploads), 1)
        self.assertEqual(os.listdir(self.world.spool), [])

    def test_expect_continue_follows_auth(self):
        name = harness.hx(34)
        bad = (
            f"POST /keys/{name} HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 4\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        refused = self._read_headers(bad)
        self.assertTrue(refused.startswith(b"HTTP/1.1 401"), refused)
        self.assertNotIn(b"100 Continue", refused)
        good = (
            f"POST /keys/{name} HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Basic {self._token()}\r\n"
            "Expect: 100-continue\r\n"
            "Content-Length: 4\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        sock = socket.create_connection(("127.0.0.1", self.world.port), timeout=5)
        try:
            sock.sendall(good)
            preamble = self._recv_headers(sock)
            self.assertTrue(preamble.startswith(b"HTTP/1.1 100"), preamble)
            sock.sendall(b"data")
            rest = self._recv_headers(sock)
            self.assertIn(b"HTTP/1.1 200", rest)
        finally:
            sock.close()
        _status, body, _headers = self.exchange("GET", "/keys/" + name)
        self.assertEqual(body, b"data")

    def _post(self, world, path, body):
        return world.exchange("POST", path, body)

    def _cache_files(self, world):
        found = set()
        for dirpath, _dirs, names in os.walk(world.cache):
            for name in names:
                if name.endswith(".partial") or name.endswith(".synctmp"):
                    continue
                found.add(name)
        return found

    def _cache_path(self, world, typ, name):
        return os.path.join(world.cache, typ, name)

    def _token(self):
        import base64
        return base64.b64encode(b"restic:secret").decode()

    def _raw(self, payload, shutdown=False):
        sock = socket.create_connection(("127.0.0.1", self.world.port), timeout=5)
        try:
            sock.sendall(payload)
            if shutdown:
                sock.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                piece = sock.recv(4096)
                if not piece:
                    break
                chunks.append(piece)
            return b"".join(chunks)
        finally:
            sock.close()

    def _read_headers(self, payload):
        sock = socket.create_connection(("127.0.0.1", self.world.port), timeout=5)
        try:
            sock.sendall(payload)
            return self._recv_headers(sock)
        finally:
            sock.close()

    def _recv_headers(self, sock):
        data = b""
        while b"\r\n\r\n" not in data:
            piece = sock.recv(4096)
            if not piece:
                break
            data += piece
        return data


if __name__ == "__main__":
    unittest.main()
