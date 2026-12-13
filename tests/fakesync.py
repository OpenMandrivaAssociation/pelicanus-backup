# SPDX-License-Identifier: GPL-3.0-only
"""In-memory synccom client for gateway tests.

upload_file always creates another object when the name already exists.
delete of a directory removes the directory and everything under it.
The gateway tests fail if the server trips either behavior.
"""

from pelicanus_backup.adapter import SynccomError


class _Node:
    def __init__(self, name, typ, sync_id, parent):
        self.name = name
        self.typ = typ
        self.sync_id = sync_id
        self.parent = parent
        self.size = 0
        self.data = b""
        self.share_id = 1
        self.blob_id = 1
        self.cachekey = "cache"
        self.children = {}


class MemSync:
    def __init__(self):
        self.calls = 0
        self.uploads = []
        self.deletes = []
        self.downloads = 0
        self.fault = None
        self._nodes = {}
        self._next = 1
        self.root_id = self._add(None, "vault", "dir")

    def die(self, message):
        raise SynccomError(message)

    def ls(self, sync_id):
        self._bump("ls")
        node = self._nodes[int(sync_id)]
        if node.typ != "dir":
            self.die(f"Not found: {sync_id}")
        items = []
        for children in node.children.values():
            for child in children:
                items.append(self._item(child))
        return items

    def find(self, path, root_id):
        self._bump("find")
        parent_id, name = self._resolve(path, root_id)
        if not name:
            return {"sync_id": root_id, "type": "dir", "name": "/"}
        match = next((item for item in self.ls(parent_id) if item["name"] == name), None)
        if match is None:
            self.die(f"Not found: {path}")
        return match

    def mkdir_p(self, parts, root_id):
        self._bump("mkdir_p")
        current = int(root_id)
        for part in parts:
            node = self._nodes[current]
            existing = node.children.get(part, [])
            directory = next((child for child in existing if child.typ == "dir"), None)
            if directory is not None:
                current = directory.sync_id
                continue
            if existing:
                self.die(f"Already exists as a file: {part}")
            current = self._add(node, part, "dir")
        return current

    def upload_file(self, local_path, filename, parent_sync_id):
        self._bump("upload_file")
        with open(local_path, "rb") as handle:
            data = handle.read()
        parent = self._nodes[int(parent_sync_id)]
        if parent.typ != "dir":
            self.die("mkdir failed")
        # Deliberately unconditional: a second call stores a second object.
        node_id = self._add(parent, filename, "file")
        node = self._nodes[node_id]
        node.data = data
        node.size = len(data)
        self.uploads.append((filename, int(parent_sync_id), data))
        return {"success": 1}

    def download_file(self, item, keys_resp, local_dest, workers=4):
        self._bump("download_file")
        self.downloads += 1
        node = self._nodes[int(item["sync_id"])]
        with open(local_dest, "wb") as handle:
            handle.write(node.data)

    def get_file_keys(self, file_items):
        self._bump("get_file_keys")
        return {"datakeys": {}, "sharekeys": {}}

    def delete(self, sync_id):
        self._bump("delete")
        self.deletes.append(int(sync_id))
        node = self._nodes[int(sync_id)]
        # Deleting a directory id wipes the subtree. Callers must not do that.
        self._wipe(node)

    def _resolve(self, path, root_id):
        parts = [part for part in path.strip("/").split("/") if part]
        if not parts:
            return root_id, ""
        current = root_id
        for index, part in enumerate(parts[:-1]):
            match = next((item for item in self.ls(current)
                          if item["name"] == part and item["type"] == "dir"), None)
            if match is None:
                self.die(f"Directory not found: /{'/'.join(parts[:index + 1])}")
            current = match["sync_id"]
        return current, parts[-1]

    def _add(self, parent, name, typ):
        sync_id = self._next
        self._next += 1
        node = _Node(name, typ, sync_id, parent)
        self._nodes[sync_id] = node
        if parent is not None:
            parent.children.setdefault(name, []).append(node)
        return sync_id

    def _wipe(self, node):
        if node.typ == "dir":
            for children in list(node.children.values()):
                for child in list(children):
                    self._wipe(child)
        if node.parent is not None:
            siblings = node.parent.children.get(node.name, [])
            node.parent.children[node.name] = [
                sibling for sibling in siblings if sibling.sync_id != node.sync_id
            ]
        self._nodes.pop(node.sync_id, None)

    def _item(self, node):
        return {
            "name": node.name,
            "type": node.typ,
            "size": node.size,
            "sync_id": node.sync_id,
            "share_id": node.share_id,
            "blob_id": node.blob_id,
            "cachekey": node.cachekey,
        }

    def _bump(self, method):
        self.calls += 1
        fault = self.fault
        if fault is not None and fault[0] == method:
            raise fault[1]


def jailed_client(host_id="test1.com"):
    """Vault with /Pelicanus/Backups/<host id> already present."""
    client = MemSync()
    client.mkdir_p(["Pelicanus", "Backups", host_id], client.root_id)
    host = client.find(f"/Pelicanus/Backups/{host_id}", client.root_id)
    return client, host["sync_id"]
