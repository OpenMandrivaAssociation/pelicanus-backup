#!/usr/bin/python
# SPDX-License-Identifier: GPL-3.0-only
"""Stand-ins for the gateway, restic, and synccom.

Tests point PELICANUS_FAKE_DIR at a directory of control files. This
program never prints a password, a basic-auth secret, or standard input.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


def fake_dir():
    path = os.environ.get("PELICANUS_FAKE_DIR")
    if not path:
        print("error: PELICANUS_FAKE_DIR is unset", file=sys.stderr)
        raise SystemExit(2)
    return path


def log(kind, obj):
    path = os.path.join(fake_dir(), kind + ".jsonl")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(obj, sort_keys=True) + "\n")


def read_text(name, default=""):
    try:
        with open(os.path.join(fake_dir(), name), "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return default


def flag(argv, name):
    if name not in argv:
        return ""
    index = argv.index(name)
    if index + 1 >= len(argv):
        return ""
    return argv[index + 1]


def gateway():
    argv = sys.argv[2:]
    user = os.environ.get("PELICANUS_REST_USERNAME", "")
    password = os.environ.get("PELICANUS_REST_PASSWORD", "")
    rest_user = os.environ.get("RESTIC_REST_USERNAME", "")
    rest_password = os.environ.get("RESTIC_REST_PASSWORD", "")
    match = bool(user) and user == rest_user and bool(password) and password == rest_password
    log("gateway", {
        "event": "start",
        "argv": argv,
        "auth_match": match,
        "append_only": "--append-only" in argv,
        "role": flag(argv, "--role"),
        "host_id": flag(argv, "--host-id"),
        "bind": flag(argv, "--bind"),
    })
    early = read_text("gateway-exit").strip()
    if early:
        print("error: gateway refused", file=sys.stderr)
        raise SystemExit(int(early))
    bind = flag(argv, "--bind") or "127.0.0.1:9"
    host, port_s = bind.rsplit(":", 1)
    port = int(port_s)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send(self, status, body=b""):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/vnd.x.restic.rest.v2")
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)

        def _dispatch(self):
            path = self.path.split("?", 1)[0]
            log("gateway", {"event": "request", "method": self.command, "path": path})
            if self.command == "HEAD" and path == "/config":
                status = int(read_text("config.status", "404").strip() or "404")
                self._send(status)
                return
            if self.command == "GET" and path in ("/keys/", "/keys", "/snapshots/", "/snapshots"):
                kind = "keys" if path.startswith("/keys") else "snapshots"
                raw = read_text(kind + ".json", "[]")
                if raw.strip() == "fail":
                    self._send(500)
                    return
                self._send(200, raw.encode("utf-8"))
                return
            if self.command == "DELETE":
                status = int(read_text("delete.status", "200").strip() or "200")
                self._send(status)
                return
            self._send(404)

        def do_HEAD(self):
            self._dispatch()

        def do_GET(self):
            self._dispatch()

        def do_DELETE(self):
            self._dispatch()

    class Server(HTTPServer):
        allow_reuse_address = True

    server = Server((host, port), Handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def restic():
    argv = sys.argv[2:]
    sub = ""
    for arg in argv:
        if not arg.startswith("-"):
            sub = arg
            break
    log("restic", {
        "argv": argv,
        "command": sub,
        "has_password": "RESTIC_PASSWORD" in os.environ,
        "has_password_file": "RESTIC_PASSWORD_FILE" in os.environ,
        "has_repository_file": "RESTIC_REPOSITORY_FILE" in os.environ,
        "repository": os.environ.get("RESTIC_REPOSITORY", ""),
        "pack_size": os.environ.get("RESTIC_PACK_SIZE", ""),
        "compression": os.environ.get("RESTIC_COMPRESSION", ""),
        "host": os.environ.get("RESTIC_HOST", ""),
        "cache": os.environ.get("RESTIC_CACHE_DIR", ""),
    })
    codes = {}
    raw_codes = read_text("restic-exit.json", "")
    if raw_codes.strip():
        codes = json.loads(raw_codes)
    code = int(codes.get(sub, 0))
    if sub == "backup" and code in (0, 3):
        summary_raw = read_text("backup-summary.json", "")
        if summary_raw.strip() != "missing":
            if summary_raw.strip():
                summary = json.loads(summary_raw)
            else:
                summary = {
                    "message_type": "summary",
                    "snapshot_id": "ab" * 32,
                    "data_added": 100,
                    "data_added_packed": 40,
                }
            print(json.dumps(summary), flush=True)
    elif code == 0 and sub == "snapshots":
        body = read_text("snapshots.json", "[]")
        sys.stdout.write(body)
        if not body.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()
    elif code == 0 and sub == "init":
        repo = os.environ.get("RESTIC_REPOSITORY", "")
        if repo.startswith("/"):
            os.makedirs(repo, mode=0o700, exist_ok=True)
            cfg = os.path.join(repo, "config")
            if not os.path.lexists(cfg):
                fd = os.open(cfg, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write("fake\n")
    if code != 0:
        sys.stderr.write(read_text("restic-stderr.txt", "restic failed\n"))
        raise SystemExit(code)
    raise SystemExit(0)


def _rewrite(path, cfg, mode):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(cfg, handle)
        handle.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    os.chmod(path, mode)


def synccom():
    argv = sys.argv[2:]
    cmd = argv[0] if argv else ""
    stdin_len = 0
    if cmd in ("login", "mkdir"):
        stdin_len = len(sys.stdin.buffer.read())
    log("synccom", {
        "argv": argv,
        "home": os.environ.get("HOME", ""),
        "stdin_len": stdin_len,
    })
    if cmd == "ls":
        err = read_text("ls-stderr", "")
        if err:
            sys.stderr.write(err)
            raise SystemExit(1)
        raise SystemExit(0)
    if cmd == "mkdir":
        if read_text("mkdir-fail", "").strip():
            raise SystemExit(1)
        raise SystemExit(0)
    if cmd != "login":
        raise SystemExit(1)
    mode = read_text("login-mode", "ok").strip() or "ok"
    if mode == "fail":
        raise SystemExit(1)
    home = os.environ.get("HOME", "")
    path = os.path.join(home, ".config", "synccom", "config.json")
    with open(path, "r", encoding="utf-8") as handle:
        cfg = json.load(handle)
    if mode == "drop-policy":
        cfg["allow_files"] = True
    if mode == "password":
        cfg["password"] = "stored"
    count_path = os.path.join(fake_dir(), "login-count")
    try:
        with open(count_path, "r", encoding="utf-8") as handle:
            count = int(handle.read().strip() or "0")
    except (OSError, ValueError):
        count = 0
    count += 1
    with open(count_path, "w", encoding="utf-8") as handle:
        handle.write(str(count))
    cfg["access_token"] = f"token-{count}"
    cfg["access_secret"] = f"secret-{count}"
    cfg["meta_key"] = f"meta-{count}"
    cfg["priv_key_pem"] = f"key-{count}"
    _rewrite(path, cfg, 0o644 if mode == "world" else 0o600)
    raise SystemExit(0)


def main():
    role = sys.argv[1] if len(sys.argv) > 1 else ""
    if role == "gateway":
        gateway()
    elif role == "restic":
        restic()
    elif role == "synccom":
        synccom()
    else:
        print("error: fake role", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
