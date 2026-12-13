# SPDX-License-Identifier: GPL-3.0-only
"""Loopback restic REST server.

The process listens on 127.0.0.1 only and exists for one restic command.
Restic 0.20.0 accepts create, save, and remove only when the status is
200, and it compares the list Content-Type with an exact string. Deletes
answer 200 with an empty body, never 204.
"""

import argparse
import base64
import binascii
import hmac
import json
import logging
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

from pelicanus_backup.adapter import (
    GatewayError,
    SynccomError,
    Adapter,
    load_synccom,
    open_jail,
)
from pelicanus_backup.role import (
    TYPES,
    HEX_NAME,
    parse_bind,
    parse_size,
    private_file,
    role_problem,
    valid_host_id,
)

log = logging.getLogger("pelicanus_backup")

CONTENT_TYPE_V2 = "application/vnd.x.restic.rest.v2"
SERVER_NAME = "pelicanus-sync-gateway"
RANGE_RE = re.compile(r"^bytes=(\d+)-(\d*)$")
SOCKET_TIMEOUT = 600


class GatewayServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, address, adapter, username, password):
        self.adapter = adapter
        self.basic = f"{username}:{password}".encode()
        self.lock = threading.Lock()
        self.trace = None
        self.ready = threading.Event()
        self._thread = None
        super().__init__(address, Handler)

    def serve_forever(self, poll_interval=0.5):
        self.ready.set()
        return super().serve_forever(poll_interval)

    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = SERVER_NAME
    sys_version = ""

    def version_string(self):
        return SERVER_NAME

    def log_message(self, fmt, *args):
        return

    def setup(self):
        super().setup()
        self.connection.settimeout(SOCKET_TIMEOUT)
        self._reset_request()

    def handle_one_request(self):
        # One handler serves every request on a keep-alive connection.
        # A flag left set by the previous request would drop this one.
        self._reset_request()
        super().handle_one_request()

    def _reset_request(self):
        self._sent = False
        self._status = 500
        self._nbytes = 0
        self._typ = "-"
        self._name = "-"

    def handle_expect_100(self):
        # Auth before the body, and before the default 100 Continue.
        if not self._authorized():
            self._send(401, b"unauthorized")
            return False
        self.send_response_only(100)
        self.end_headers()
        return True

    def do_GET(self):
        self._guard()

    def do_HEAD(self):
        self._guard()

    def do_POST(self):
        self._guard()

    def do_DELETE(self):
        self._guard()

    def _guard(self):
        try:
            if not self._authorized():
                self._send(401, b"unauthorized")
                return
            self._route()
        except GatewayError as exc:
            self._send(exc.status, str(exc).encode("ascii", "replace"))
        except SynccomError as exc:
            text = str(exc)
            if text.startswith("Session expired"):
                log.error("Session expired")
                self._send(503, b"Session expired")
            else:
                log.error("upstream failed")
                self._send(502, b"upstream failed")
        except SystemExit:
            log.error("upstream failed")
            self._send(502, b"upstream failed")
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except json.JSONDecodeError:
            log.error("upstream failed")
            self._send(502, b"upstream failed")
        except requests.RequestException:
            log.error("upstream failed")
            self._send(502, b"upstream failed")
        except OSError as exc:
            log.error("unexpected %s", type(exc).__name__)
            self.close_connection = True
            self._send(500, b"internal error")
        except Exception as exc:
            log.error("unexpected %s", type(exc).__name__)
            self._send(500, b"internal error")

    def _authorized(self):
        header = self.headers.get("Authorization", "")
        scheme, sep, token = header.partition(" ")
        if sep != " " or scheme.lower() != "basic" or not token.strip():
            return False
        try:
            raw = base64.b64decode(token.strip(), validate=True)
        except (ValueError, binascii.Error):
            return False
        if len(raw) != len(self.server.basic):
            return False
        return hmac.compare_digest(raw, self.server.basic)

    def _route(self):
        split = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(split.query, keep_blank_values=True)
        kind, typ, name = classify(split.path)
        self._typ = typ or "-"
        self._name = name or "-"
        method = self.command

        if kind == "root" and method == "POST" and "true" in query.get("create", []):
            self._name = "create"
            self._create()
            return
        if kind == "root" and method in ("GET", "HEAD"):
            self._json([], method == "HEAD")
            return
        if kind == "root" and method == "DELETE":
            raise GatewayError(403, "refusing to delete the repository")
        if kind == "root":
            raise GatewayError(405, "method not allowed")
        if kind == "dir":
            if method in ("GET", "HEAD"):
                with self.server.lock:
                    items = self.server.adapter.list_type(typ)
                self._json(items, method == "HEAD")
                return
            raise GatewayError(405, "method not allowed")
        if method == "HEAD":
            self._head_object(typ, name)
            return
        if method == "GET":
            self._get_object(typ, name)
            return
        if method == "POST":
            self._post_object(typ, name)
            return
        if method == "DELETE":
            self._delete_object(typ, name)
            return
        raise GatewayError(405, "method not allowed")

    def _create(self):
        # restic posts an empty body with chunked encoding and no length.
        # Leaving those bytes unread makes the next request line "0".
        self._discard_incoming()
        with self.server.lock:
            self.server.adapter.create_layout()
        self._send(200, b"")

    def _head_object(self, typ, name):
        with self.server.lock:
            size = self.server.adapter.size_of(typ, name)
        if size is None:
            raise GatewayError(404, "not found")
        self._send(200, b"", length=size, head=True)

    def _get_object(self, typ, name):
        with self.server.lock:
            path, size = self.server.adapter.local_copy(typ, name)
            header = self.headers.get("Range")
            if header is None:
                if size == 0:
                    self._send(200, b"")
                    return
                self._stream(path, 0, size - 1, size, partial=False)
                return
            start, end = parse_range(header, size)
            self._stream(path, start, end, size, partial=True)

    def _post_object(self, typ, name):
        raw = self.headers.get("Content-Length")
        if raw is None:
            self.close_connection = True
            raise GatewayError(400, "length required")
        length = _content_length(raw)
        if length == 0:
            raise GatewayError(400, "empty object")
        spool = self._spool(length)
        try:
            with self.server.lock:
                self.server.adapter.put(typ, name, spool, length)
        finally:
            # Drop the spool before the status line. A client can observe
            # the response as soon as it is written.
            self.server.adapter.discard_spool(spool)
        self._send(200, b"")

    def _delete_object(self, typ, name):
        with self.server.lock:
            self.server.adapter.remove(typ, name)
        self._send(200, b"")

    def _json(self, items, head):
        payload = json.dumps(items, separators=(",", ":")).encode("ascii")
        self._send(200, payload, {"Content-Type": CONTENT_TYPE_V2}, head=head)

    def _discard_incoming(self):
        encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in encoding:
            self._discard_chunked()
            return
        raw = self.headers.get("Content-Length")
        if raw is not None:
            self._discard(_content_length(raw))

    def _discard(self, length):
        left = length
        while left:
            chunk = self.rfile.read(min(1 << 20, left))
            if not chunk:
                raise GatewayError(400, "body size mismatch")
            left -= len(chunk)

    def _discard_chunked(self):
        """Drop a chunked body. An empty Go body is ``0\\r\\n\\r\\n``."""
        while True:
            line = self.rfile.readline(1024)
            if not line or len(line) >= 1024:
                raise GatewayError(400, "bad length")
            size_text = line.split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError:
                raise GatewayError(400, "bad length") from None
            if size < 0 or size > 8 << 20:
                raise GatewayError(400, "bad length")
            remaining = size
            while remaining:
                chunk = self.rfile.read(min(1 << 20, remaining))
                if not chunk:
                    raise GatewayError(400, "body size mismatch")
                remaining -= len(chunk)
            if size == 0:
                for _ in range(32):
                    trailer = self.rfile.readline(1024)
                    if trailer in (b"\r\n", b"\n", b""):
                        return
                raise GatewayError(400, "bad length")
            ending = self.rfile.read(2)
            if ending not in (b"\r\n", b"\n"):
                raise GatewayError(400, "body size mismatch")

    def _spool(self, length):
        descriptor, path = tempfile.mkstemp(
            prefix="post-", dir=self.server.adapter.spool_dir)
        ok = False
        try:
            with os.fdopen(descriptor, "wb") as handle:
                left = length
                while left:
                    chunk = self.rfile.read(min(1 << 20, left))
                    if not chunk:
                        raise GatewayError(400, "body size mismatch")
                    handle.write(chunk)
                    left -= len(chunk)
            os.chmod(path, 0o600)
            ok = True
            return path
        finally:
            if not ok:
                self.server.adapter.discard_spool(path)

    def _stream(self, path, start, end, total, partial):
        if os.path.getsize(path) != total:
            raise GatewayError(502, "upstream failed")
        length = end - start + 1
        headers = {}
        status = 200
        if partial:
            status = 206
            headers["Content-Range"] = f"bytes {start}-{end}/{total}"
        self._send(status, b"", headers=headers, length=length, head=False, body=False)
        with open(path, "rb") as handle:
            handle.seek(start)
            remaining = length
            while remaining:
                chunk = handle.read(min(1 << 20, remaining))
                if not chunk:
                    self.close_connection = True
                    return
                self.wfile.write(chunk)
                remaining -= len(chunk)

    def _send(self, status, data, headers=None, length=None, head=None, body=True):
        if self._sent:
            return
        if not isinstance(data, bytes):
            data = str(data).encode("ascii", "replace")
        if length is None:
            length = len(data)
        if head is None:
            head = self.command == "HEAD"
        self._sent = True
        self._status = status
        self._nbytes = 0 if head else length
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(length))
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="pelicanus"')
        # A refused POST may still have an unread body. Close so the next
        # request on this connection cannot be parsed from that body.
        if status >= 400:
            self.send_header("Connection", "close")
        self.end_headers()
        if body and not head and data:
            self.wfile.write(data)
        self._record()

    def _record(self):
        log.info(
            "%s %s %s %s %s",
            self.command, self._typ, self._name, self._status, self._nbytes,
        )
        trace = getattr(self.server, "trace", None)
        if trace is None:
            return
        trace.append({
            "method": self.command,
            "path": urllib.parse.urlsplit(self.path).path,
            "query": urllib.parse.urlsplit(self.path).query,
            "status": self._status,
            "sent": self._nbytes,
            "type": self._typ,
            "name": self._name,
        })


def classify(path):
    """Return (kind, type, name) for a request path.

    ``..`` and a non-hex object name are 400. An unknown type is 404.
    ``%2f`` is decoded before the split, so it cannot hide an extra
    directory. ``config`` is the repository file at the jail root.
    """
    raw = urllib.parse.unquote(path)
    if "\x00" in raw or not raw.startswith("/"):
        raise GatewayError(400, "bad path")
    if raw == "/":
        return "root", None, None
    parts = raw.split("/")
    if parts[0] != "":
        raise GatewayError(400, "bad path")
    parts = parts[1:]
    if parts and parts[-1] == "":
        parts = parts[:-1]
    if any(part in ("", ".", "..") for part in parts):
        raise GatewayError(400, "bad path")
    if len(parts) == 1 and parts[0] == "config":
        return "object", "config", "config"
    if len(parts) == 1:
        if parts[0] not in TYPES:
            raise GatewayError(404, "not found")
        return "dir", parts[0], None
    if len(parts) == 2:
        typ, name = parts
        if typ not in TYPES:
            raise GatewayError(404, "not found")
        if HEX_NAME.fullmatch(name) is None:
            raise GatewayError(400, "bad name")
        return "object", typ, name
    raise GatewayError(404, "not found")


def parse_range(header, size):
    """Return (start, end) inclusive. Suffix and multi-ranges are refused."""
    if header is None or "," in header:
        raise GatewayError(400, "bad range")
    match = RANGE_RE.fullmatch(header.strip())
    if match is None:
        raise GatewayError(400, "bad range")
    start = int(match.group(1))
    if start >= size:
        raise GatewayError(416, "range not satisfiable")
    if match.group(2) == "":
        end = size - 1
    else:
        end = int(match.group(2))
        if end < start:
            raise GatewayError(400, "bad range")
        if end >= size:
            end = size - 1
    return start, end


def _content_length(raw):
    if raw is None or not str(raw).isdigit():
        raise GatewayError(400, "bad length")
    return int(raw)


def listen(adapter, username, password, host, port):
    server = GatewayServer((host, port), adapter, username, password)
    thread = threading.Thread(
        target=server.serve_forever, name="pelicanus-sync-gateway", daemon=True)
    server._thread = thread
    thread.start()
    if not server.ready.wait(5):
        raise OSError("gateway did not start")
    return server


def stop(server):
    thread = getattr(server, "_thread", None)
    if thread is not None and thread.is_alive():
        server.shutdown()
    server.server_close()


def serve(server):
    """Block until SIGINT or SIGTERM. shutdown() runs on this thread."""
    stopped = threading.Event()

    def _stop(signum, frame):
        stopped.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    try:
        while not stopped.wait(60):
            thread = server._thread
            if thread is not None and not thread.is_alive():
                break
    finally:
        stop(server)


def build_parser():
    parser = argparse.ArgumentParser(prog="pelicanus-sync-gateway")
    parser.add_argument("--role", required=True, choices=("host", "admin"))
    parser.add_argument("--append-only", action="store_true")
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--password-file", required=True)
    parser.add_argument("--bind", default="127.0.0.1:44124")
    parser.add_argument("--cache", default="/var/cache/pelicanus-backup/objects")
    parser.add_argument("--cache-limit", default="2G")
    parser.add_argument("--spool", default="/var/cache/pelicanus-backup/spool")
    parser.add_argument("--synccom", default="/usr/bin/synccom")
    return parser


def fail(code, message):
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(code)


def _auth_problem(username, password):
    if not username or not password:
        return True
    if ":" in username:
        return True
    for value in (username, password):
        if any(char in value for char in ("\r", "\n", "\x00")):
            return True
    return False


def _startup_text(exc):
    text = str(exc)
    if text.startswith("Session expired") or "chroot directory not found" in text:
        return text
    return "session is not usable"


def _private_dirs(*paths):
    for path in paths:
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)


def prepare(argv=None):
    """Check the session and return a listening server. Never logs in."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = build_parser().parse_args(argv)
    username = os.environ.get("PELICANUS_REST_USERNAME", "")
    password = os.environ.get("PELICANUS_REST_PASSWORD", "")
    if _auth_problem(username, password):
        fail(2, "basic auth is unusable")
    bound = parse_bind(args.bind)
    if bound is None:
        fail(2, "bind address must be 127.0.0.1")
    host, port = bound
    if not valid_host_id(args.host_id):
        fail(2, "host id must be a dotted name")
    if args.role == "host" and not args.append_only:
        fail(2, "host role requires append-only")
    if args.role == "admin" and args.append_only:
        fail(2, "admin role refuses append-only")
    limit = parse_size(args.cache_limit)
    if limit is None:
        fail(2, "cache limit is invalid")
    # The file is the restic repository password. Basic auth is the environment.
    if not private_file(args.password_file):
        fail(2, "password file must be mode 0600")
    if not os.path.isfile(args.synccom):
        fail(2, "synccom client is missing")
    try:
        module = load_synccom(args.synccom)
    except (OSError, SyntaxError, ImportError, SynccomError):
        fail(2, "synccom client could not be loaded")
    session_path = module.CONFIG_PATH
    if not os.path.lexists(session_path):
        fail(2, "session file is missing")
    if not private_file(session_path):
        fail(2, "session file must be mode 0600")
    try:
        cfg = module.load_config()
    except SynccomError as exc:
        fail(2, _startup_text(exc))
    except (OSError, json.JSONDecodeError, ValueError):
        fail(2, "session file is unusable")
    problem = role_problem(
        module, cfg, args.host_id, args.role, args.append_only)
    if problem:
        fail(2, problem)
    try:
        client = module.SyncClient().from_config(cfg)
    except (KeyError, ValueError, binascii.Error):
        fail(2, "session file is incomplete")
    except SynccomError as exc:
        fail(2, _startup_text(exc))
    try:
        root_id = open_jail(module, cfg, client)
    except SynccomError as exc:
        fail(2, _startup_text(exc))
    except (KeyError, ValueError):
        fail(2, "session file is incomplete")
    _private_dirs(args.cache, args.spool)
    adapter = Adapter(
        module, client, cfg, root_id,
        args.cache, args.spool, limit, args.append_only,
    )
    try:
        return listen(adapter, username, password, host, port)
    except OSError:
        fail(1, "could not listen")


def main(argv=None):
    server = prepare(argv)
    serve(server)
    raise SystemExit(0)
