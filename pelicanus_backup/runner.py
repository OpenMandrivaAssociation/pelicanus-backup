# SPDX-License-Identifier: GPL-3.0-only
"""Start one loopback gateway and the restic commands that talk to it."""

import os
import signal
import stat
import subprocess
import tempfile
import time
import urllib.parse

from pelicanus_backup.httpapi import HttpFailure, request
from pelicanus_backup.role import _auth_problem, parse_bind
from pelicanus_backup.statusfile import redact

KEEP = (
    "--keep-within", "14d",
    "--keep-daily", "14",
    "--keep-monthly", "12",
    "--keep-yearly", "3",
    "--prune",
    "--max-unused", "unlimited",
)
REST_FLAGS = ("--stuck-request-timeout", "30m", "-o", "rest.connections=1")


class GatewayError(Exception):
    def __init__(self, message):
        super().__init__(message)
        self.message = message


def _private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def destroy_file(path):
    """Overwrite one regular file. A symlink is unlinked and not followed."""
    try:
        info = os.lstat(path)
    except OSError:
        return
    if stat.S_ISLNK(info.st_mode):
        os.unlink(path)
        return
    if not stat.S_ISREG(info.st_mode):
        return
    if shutil_which("shred"):
        subprocess.run(["shred", "-u", "-n", "1", "--", path], check=False)
    if os.path.lexists(path):
        try:
            size = os.path.getsize(path)
            with open(path, "r+b") as handle:
                handle.write(b"\0" * min(size, 1024 * 1024))
                handle.flush()
        except OSError:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass


def shutil_which(name):
    from shutil import which
    return which(name)


def shred_tree(path):
    if not path or not os.path.isdir(path) or os.path.islink(path):
        return
    for root, _dirs, files in os.walk(path, topdown=False):
        for name in files:
            destroy_file(os.path.join(root, name))
    # Leftover directories are not secret. Leave the tree removable.
    import shutil
    shutil.rmtree(path, ignore_errors=True)


def shred_spool(path):
    if os.path.basename(os.path.normpath(path or "")) != "spool":
        return
    if not path or os.path.islink(path) or not os.path.isdir(path):
        return
    for root, _dirs, files in os.walk(path):
        for name in files:
            destroy_file(os.path.join(root, name))


class GatewaySession:
    """One gateway process. Basic auth stays in this object and the child env."""

    def __init__(self, *, role, host_id, password_file, bind, cache, cache_limit,
                 spool, home, gateway, synccom=None):
        bound = parse_bind(bind)
        if bound is None or bound[1] == 0:
            raise GatewayError("bind address must be 127.0.0.1")
        self.role = role
        self.host_id = host_id
        self.password_file = password_file
        self.bind = bind
        self.host, self.port = bound
        self.cache = cache
        self.cache_limit = cache_limit
        self.spool = spool
        self.home = home
        self.gateway = gateway
        self.synccom = synccom
        self.base = f"http://{self.host}:{self.port}"
        self.repo_url = f"rest:http://{self.host}:{self.port}/"
        self.proc = None
        self._stderr = None
        self.username = ""
        self.password = ""
        self._mint()

    def _mint(self):
        import secrets
        for _ in range(5):
            username = secrets.token_hex(16)
            password = secrets.token_urlsafe(24)
            if not _auth_problem(username, password):
                self.username = username
                self.password = password
                return
        raise GatewayError("basic auth is unusable")

    def child_env(self, extra=None):
        env = os.environ.copy()
        env["HOME"] = self.home
        env["PELICANUS_REST_USERNAME"] = self.username
        env["PELICANUS_REST_PASSWORD"] = self.password
        env["RESTIC_REST_USERNAME"] = self.username
        env["RESTIC_REST_PASSWORD"] = self.password
        env.pop("RESTIC_PASSWORD", None)
        env.pop("RESTIC_REPOSITORY_FILE", None)
        if extra:
            env.update(extra)
        return env

    def start(self):
        _private_dir(self.cache)
        _private_dir(self.spool)
        cmd = [
            self.gateway,
            "--role", self.role,
            "--host-id", self.host_id,
            "--password-file", self.password_file,
            "--bind", self.bind,
            "--cache", self.cache,
            "--cache-limit", self.cache_limit,
            "--spool", self.spool,
        ]
        if self.role == "host":
            cmd.append("--append-only")
        if self.synccom and os.path.isabs(self.synccom):
            cmd.extend(["--synccom", self.synccom])
        self._stderr = tempfile.NamedTemporaryFile(
            prefix="pelicanus-gw-", delete=False)
        self.proc = subprocess.Popen(
            cmd,
            env=self.child_env(),
            stdout=subprocess.DEVNULL,
            stderr=self._stderr,
            close_fds=True,
        )

    def _gateway_text(self):
        if self._stderr is None:
            return "gateway-failed"
        try:
            self._stderr.flush()
            with open(self._stderr.name, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(2000)
        except OSError:
            return "gateway-failed"
        line = redact(text)
        if line.startswith("error: "):
            return line
        return "gateway-failed"

    def probe(self, timeout=None):
        if timeout is None:
            raw = os.environ.get("PELICANUS_PROBE_TIMEOUT", "30")
            try:
                timeout = float(raw)
            except ValueError:
                timeout = 30.0
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                raise GatewayError(self._gateway_text())
            try:
                status, _body = request(
                    "HEAD", self.base + "/config",
                    self.username, self.password, timeout=2)
            except (OSError, HttpFailure):
                time.sleep(0.1)
                continue
            if status in (200, 404):
                return status
            if status == 401:
                raise GatewayError("probe unauthorized")
            time.sleep(0.1)
        raise GatewayError("probe timed out")

    def close(self):
        proc = self.proc
        self.proc = None
        if proc is not None and proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if self._stderr is not None:
            name = self._stderr.name
            try:
                self._stderr.close()
            except OSError:
                pass
            destroy_file(name)
            self._stderr = None
        shred_spool(self.spool)


def run_captured(argv, env, stdin=None):
    return subprocess.run(
        argv,
        env=env,
        stdin=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        close_fds=True,
    )


def restic_cloud_env(session, password_file, cache_dir):
    env = session.child_env({
        "RESTIC_PASSWORD_FILE": password_file,
        "RESTIC_CACHE_DIR": cache_dir,
        "RESTIC_REPOSITORY": session.repo_url,
        "RESTIC_PACK_SIZE": "64",
        "RESTIC_COMPRESSION": "max",
        "RESTIC_HOST": session.host_id,
    })
    _private_dir(cache_dir)
    return env


def quote_path(path):
    return urllib.parse.quote(path, safe="/")
