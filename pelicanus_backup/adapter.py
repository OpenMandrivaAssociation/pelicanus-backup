# SPDX-License-Identifier: GPL-3.0-only
"""Object store over a jailed synccom client.

Synccom uploads do not replace an existing name, and deleting a directory
id deletes everything under it. This adapter never does either. A second
POST of the same size is treated as a lost response and is not uploaded
again. A different size is refused. Directory ids are never passed to
delete.
"""

import importlib.util
import io
import logging
import os
import shutil
import stat
import sys
import time
import uuid
from importlib.machinery import SourceFileLoader
from types import SimpleNamespace

from pelicanus_backup.role import HEX_NAME, SHARD, TYPES

log = logging.getLogger("pelicanus_backup")

LIST_TTL = 60


class SynccomError(Exception):
    """Raised in place of synccom's process-killing die()."""


class GatewayError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def is_missing(message):
    """True for synccom's two not-found phrases.

    ``Directory not found`` does not contain ``Not found`` (the capital N
    differs), so both phrases have to be recognized. A session failure
    must not match.
    """
    text = str(message)
    return "Not found" in text or "Directory not found" in text


def load_synccom(path="/usr/bin/synccom"):
    """Load the synccom script and make its die() raise SynccomError.

    The script binds its session path with expanduser at import, so HOME
    has to be the right account before this runs. Each call uses a new
    module name so tests can load the script more than once.
    """
    name = "pelicanus_synccom_" + uuid.uuid4().hex
    # The installed client has no .py suffix, so the default suffix
    # matcher leaves the loader empty.
    loader = SourceFileLoader(name, path)
    spec = importlib.util.spec_from_file_location(name, path, loader=loader)
    if spec is None or spec.loader is None:
        raise SynccomError("synccom client could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except SynccomError:
        raise
    except (OSError, SyntaxError, ImportError) as exc:
        raise SynccomError("synccom client could not be loaded") from exc

    def die(msg):
        raise SynccomError(msg)

    module.die = die
    return module


def open_jail(mod, cfg, client):
    """Return the sync id of /Pelicanus/Backups/<host id> inside the vault."""
    root_id, _kind = mod.get_root(
        cfg, SimpleNamespace(files=False, vault=True))
    return mod.jail_root(client, cfg, root_id)


class Adapter:
    def __init__(self, mod, client, cfg, root_id, cache_dir, spool_dir,
                 cache_limit, append_only):
        self.mod = mod
        self.client = client
        self.cfg = cfg
        self.root_id = root_id
        self.cache_dir = cache_dir
        self.spool_dir = spool_dir
        self.cache_limit = cache_limit
        self.append_only = append_only
        self._lists = {}
        self._stamp = 0

    def create_layout(self):
        for part in ("data", "index", "keys", "locks", "snapshots"):
            self._call(lambda part=part: self.client.mkdir_p([part], self.root_id))
        self._lists.clear()

    def list_type(self, typ, fresh=False):
        if typ not in TYPES:
            raise GatewayError(404, "not found")
        now = time.monotonic()
        cached = self._lists.get(typ)
        if not fresh and cached is not None and now - cached[0] < LIST_TTL:
            return [{"name": name, "size": size} for name, size in cached[1]]
        if typ == "data":
            found = self._list_data()
        else:
            found = self._list_flat(typ)
        self._lists[typ] = (now, tuple(found))
        return [{"name": name, "size": size} for name, size in found]

    def size_of(self, typ, name):
        """Size of one file, or None when it is absent. Does not download."""
        self._check_object_name(typ, name)
        item = self._single_file(typ, name)
        if item is None:
            return None
        return int(item["size"])

    def local_copy(self, typ, name):
        """Return (cache path, size) for a GET. Downloads only on a miss."""
        self._check_object_name(typ, name)
        item = self._single_file(typ, name)
        if item is None:
            raise GatewayError(404, "not found")
        size = int(item["size"])
        dest = self._cache_path(typ, name)
        try:
            info = os.lstat(dest)
        except OSError:
            info = None
        if info is not None and stat.S_ISREG(info.st_mode) and info.st_size == size:
            self._touch(dest)
            return dest, size
        self._private_dir(os.path.dirname(dest))
        partial = f"{dest}.{uuid.uuid4().hex}.partial"
        try:
            keys = self._call(lambda: self.client.get_file_keys([item]))
            self._call(lambda: self.client.download_file(
                item, keys, partial, workers=4))
            self._unlink_quiet(partial + ".synctmp")
            if not os.path.isfile(partial) or os.path.getsize(partial) != size:
                raise GatewayError(502, "upstream failed")
            os.chmod(partial, 0o600)
            os.replace(partial, dest)
            os.chmod(dest, 0o600)
            self._touch(dest)
            self._evict(dest)
            return dest, size
        finally:
            self._unlink_quiet(partial)
            self._unlink_quiet(partial + ".synctmp")

    def put(self, typ, name, spool_path, length):
        if length <= 0:
            raise GatewayError(400, "empty object")
        if os.path.getsize(spool_path) != length:
            raise GatewayError(400, "body size mismatch")
        self._check_object_name(typ, name)
        self._check_stored_path(typ, name)
        parent = self._parent(typ, name, create=True)
        matches = self._named(parent, name)
        directories = [item for item in matches if item.get("type") == "dir"]
        files = [item for item in matches if item.get("type") != "dir"]
        if directories or len(files) > 1:
            raise GatewayError(403, "object exists")
        if len(files) == 1:
            if int(files[0]["size"]) == length:
                return
            raise GatewayError(403, "object exists")
        self._call(lambda: self.client.upload_file(spool_path, name, parent))
        self._lists.clear()
        self._remember(typ, name, spool_path)

    def remove(self, typ, name):
        self._check_object_name(typ, name)
        item = self._single_file(typ, name)
        if item is None:
            raise GatewayError(404, "not found")
        if item.get("sync_id") == self.root_id:
            raise GatewayError(403, "refusing to delete")
        if self.append_only:
            self._append_only(typ)
        self._call(lambda: self.client.delete(int(item["sync_id"])))
        self._lists.clear()
        self._unlink_cache(typ, name)

    def discard_spool(self, path):
        if not path:
            return
        root = os.path.realpath(self.spool_dir)
        for candidate in (path, path + ".synctmp"):
            if not os.path.lexists(candidate):
                continue
            parent = os.path.realpath(os.path.dirname(candidate))
            if parent != root:
                continue
            self._unlink_quiet(candidate)

    def confine(self, path):
        self._confine(path)

    def _append_only(self, typ):
        if typ == "locks":
            return
        if typ in ("data", "index", "snapshots"):
            raise GatewayError(403, "append-only")
        if typ == "keys":
            # restic 0.18.1 through 0.20.0 writes the key and then the config.
            # A key with no config and no snapshot is a failed init, not data.
            if self._config_present() or self._has_file_children("snapshots"):
                raise GatewayError(403, "append-only")
            return
        if typ == "config":
            if self._has_file_children("keys") or self._has_file_children("snapshots"):
                raise GatewayError(403, "append-only")
            return
        raise GatewayError(403, "append-only")

    def _config_present(self):
        return self._find("/config") is not None

    def _has_file_children(self, typ):
        """True when a fresh listing has any child that is not a directory.

        A stray name counts. A missing directory does not. The 60 second
        list cache is not consulted: this decides whether a delete is safe.
        """
        item = self._find("/" + typ)
        if item is None:
            return False
        if item.get("type") != "dir":
            return True
        children = self._call(lambda: self.client.ls(item["sync_id"]))
        return any(child.get("type") != "dir" for child in children)

    def _list_flat(self, typ):
        item = self._find("/" + typ)
        if item is None:
            return []
        if item.get("type") != "dir":
            raise GatewayError(403, "not a directory")
        children = self._call(lambda: self.client.ls(item["sync_id"]))
        found = []
        for child in children:
            name = child.get("name") or ""
            if child.get("type") == "dir" or HEX_NAME.fullmatch(name) is None:
                continue
            self._confine(f"/{typ}/{name}")
            found.append((name, int(child["size"])))
        found.sort()
        return found

    def _list_data(self):
        item = self._find("/data")
        if item is None:
            return []
        if item.get("type") != "dir":
            raise GatewayError(403, "not a directory")
        shards = self._call(lambda: self.client.ls(item["sync_id"]))
        found = []
        for shard in shards:
            shard_name = shard.get("name") or ""
            if shard.get("type") != "dir" or SHARD.fullmatch(shard_name) is None:
                continue
            files = self._call(lambda shard=shard: self.client.ls(shard["sync_id"]))
            for child in files:
                name = child.get("name") or ""
                if child.get("type") == "dir" or HEX_NAME.fullmatch(name) is None:
                    continue
                if name[:2] != shard_name:
                    continue
                self._confine(f"/data/{shard_name}/{name}")
                found.append((name, int(child["size"])))
        found.sort()
        return found

    def _single_file(self, typ, name):
        matches = self._matches(typ, name)
        if any(item.get("type") == "dir" for item in matches):
            raise GatewayError(403, "name is a directory")
        files = [item for item in matches if item.get("type") != "dir"]
        if not files:
            return None
        if len(files) != 1:
            raise GatewayError(403, "object exists")
        return files[0]

    def _matches(self, typ, name):
        parent = self._parent(typ, name, create=False)
        if parent is None:
            return []
        return self._named(parent, name)

    def _named(self, parent, name):
        items = self._call(lambda: self.client.ls(parent))
        return [item for item in items if item.get("name") == name]

    def _parent(self, typ, name, create):
        if typ == "config":
            return self.root_id
        if typ == "data":
            parts = ["data", name[:2]]
            path = "/data/" + name[:2]
        else:
            parts = [typ]
            path = "/" + typ
        if create:
            created = self._call(lambda: self.client.mkdir_p(parts, self.root_id))
            self._lists.clear()
            return created
        item = self._find(path)
        if item is None:
            return None
        if item.get("type") != "dir":
            raise GatewayError(403, "not a directory")
        return item["sync_id"]

    def _find(self, path):
        try:
            return self._call(lambda: self.client.find(path, self.root_id))
        except SynccomError as exc:
            if is_missing(exc):
                return None
            raise

    def _check_object_name(self, typ, name):
        if not isinstance(name, str) or "/" in name or "\\" in name:
            raise GatewayError(400, "bad name")
        if typ == "config":
            if name != "config":
                raise GatewayError(400, "bad name")
            return
        if typ not in TYPES or HEX_NAME.fullmatch(name) is None:
            raise GatewayError(400, "bad name")

    def _check_stored_path(self, typ, name):
        if typ == "config":
            path = "/config"
        elif typ == "data":
            path = f"/data/{name[:2]}/{name}"
        else:
            path = f"/{typ}/{name}"
        self._confine(path)

    def _confine(self, path):
        try:
            confined = self.mod.confine_user_path(self.cfg, path)
        except SynccomError as exc:
            raise GatewayError(400, "bad path") from exc
        if confined != path:
            raise GatewayError(400, "bad path")

    def _cache_path(self, typ, name):
        return os.path.join(self.cache_dir, typ, name)

    def _remember(self, typ, name, src):
        dest = self._cache_path(typ, name)
        self._private_dir(os.path.dirname(dest))
        partial = f"{dest}.{uuid.uuid4().hex}.partial"
        try:
            shutil.copyfile(src, partial)
            if os.path.getsize(partial) != os.path.getsize(src):
                raise GatewayError(502, "upstream failed")
            os.chmod(partial, 0o600)
            os.replace(partial, dest)
            os.chmod(dest, 0o600)
            self._touch(dest)
            self._evict(dest)
        finally:
            self._unlink_quiet(partial)

    def _unlink_cache(self, typ, name):
        dest = self._cache_path(typ, name)
        self._unlink_quiet(dest)
        self._unlink_quiet(dest + ".synctmp")

    def _touch(self, path):
        self._stamp = max(time.time_ns(), self._stamp + 1)
        os.utime(path, ns=(self._stamp, self._stamp))

    def _evict(self, protect):
        """Drop the oldest cache files until the cap holds.

        ``protect`` is the file just written or just served. A single object
        larger than the cap stays, because the newest file is never removed.
        """
        root = os.path.realpath(self.cache_dir)
        files = []
        total = 0
        for dirpath, _dirnames, filenames in os.walk(root):
            for filename in filenames:
                if filename.endswith(".partial") or filename.endswith(".synctmp"):
                    continue
                path = os.path.join(dirpath, filename)
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                files.append((info.st_mtime_ns, path, info.st_size))
                total += info.st_size
        if total <= self.cache_limit or not files:
            return
        newest = max(files)[1]
        for _mtime, path, size in sorted(files):
            if total <= self.cache_limit:
                break
            if path == protect or path == newest:
                continue
            self._unlink_quiet(path)
            total -= size

    def _private_dir(self, path):
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        os.chmod(self.cache_dir, 0o700)

    def _call(self, fn):
        # stdout is process-wide. Callers hold the process lock so the
        # progress meter cannot land in another response.
        captured = io.StringIO()
        previous = sys.stdout
        sys.stdout = captured
        try:
            return fn()
        finally:
            sys.stdout = previous
            text = captured.getvalue().strip()
            if text:
                log.debug("%s", text)

    @staticmethod
    def _unlink_quiet(path):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
