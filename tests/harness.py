# SPDX-License-Identifier: GPL-3.0-only
"""Shared fixtures. HOME is moved before the synccom script is loaded."""

import base64
import http.client
import os
import tempfile

from pelicanus_backup.adapter import Adapter, load_synccom
from pelicanus_backup.gateway import listen, stop

from fakesync import jailed_client

HOME = None
_MODULE = None


def ensure_home():
    global HOME
    if HOME is None:
        HOME = tempfile.mkdtemp(prefix="pelicanus-home-")
    os.environ["HOME"] = HOME
    return HOME


def synccom_path():
    override = os.environ.get("SYNCCOM")
    if override and os.path.isfile(override):
        return override
    for candidate in ("/usr/bin/synccom", "/usr/local/bin/synccom"):
        if os.path.isfile(candidate):
            return candidate
    raise FileNotFoundError("synccom is not installed")


def synccom_module():
    global _MODULE
    ensure_home()
    if _MODULE is None:
        _MODULE = load_synccom(synccom_path())
    return _MODULE


def hx(number):
    return f"{number:064x}"


def host_cfg(client, host_id="test1.com"):
    return {
        "chroot": f"/Pelicanus/Backups/{host_id}",
        "allow_files": False,
        "allow_vault": True,
        "default_root": "vault",
        "access_token": "token",
        "access_secret": "secret",
        "uid": 1,
        "web_device_id": 2,
        "web_sync_id": client.root_id,
        "syncus_sync_id": 0,
        "pubkey_id": 3,
        "meta_key": base64.b64encode(b"m" * 32).decode(),
        "priv_key_pem": "-----BEGIN PRIVATE KEY-----\nMII=\n-----END PRIVATE KEY-----\n",
        "api_root": "https://cp.sync.com",
        "devicetypeid": 13,
    }


class World:
    def __init__(self, append_only=True, cache_limit=2 * 1024 ** 3,
                 host_id="test1.com", username="restic", password="secret"):
        self.tmp = tempfile.TemporaryDirectory()
        self.client, self.root_id = jailed_client(host_id)
        self.cfg = host_cfg(self.client, host_id)
        self.cache = os.path.join(self.tmp.name, "cache")
        self.spool = os.path.join(self.tmp.name, "spool")
        os.makedirs(self.cache, mode=0o700)
        os.makedirs(self.spool, mode=0o700)
        self.adapter = Adapter(
            synccom_module(), self.client, self.cfg, self.root_id,
            self.cache, self.spool, cache_limit, append_only,
        )
        self.username = username
        self.password = password
        self.server = listen(
            self.adapter, username, password, "127.0.0.1", 0)
        self.server.trace = []
        self.port = self.server.server_address[1]

    def close(self):
        stop(self.server)
        self.tmp.cleanup()

    def exchange(self, method, path, body=None, auth=True, headers=None,
                 username=None, password=None):
        header_map = dict(headers or {})
        if auth:
            user = self.username if username is None else username
            secret = self.password if password is None else password
            token = base64.b64encode(f"{user}:{secret}".encode()).decode()
            header_map["Authorization"] = "Basic " + token
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=header_map)
            response = connection.getresponse()
            payload = response.read()
            info = {key.lower(): value for key, value in response.getheaders()}
            return response.status, payload, info
        finally:
            connection.close()

    def plant(self, typ, name, data):
        path = os.path.join(self.tmp.name, "plant-" + name)
        with open(path, "wb") as handle:
            handle.write(data)
        if typ == "config":
            parent = self.root_id
        elif typ == "data":
            parent = self.client.mkdir_p(["data", name[:2]], self.root_id)
        else:
            parent = self.client.mkdir_p([typ], self.root_id)
        self.client.upload_file(path, name, parent)
        return parent
