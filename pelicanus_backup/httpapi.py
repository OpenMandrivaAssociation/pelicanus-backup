# SPDX-License-Identifier: GPL-3.0-only
"""Loopback HTTP calls the host job makes to its own gateway."""

import base64
import http.client
import json
import urllib.parse

from pelicanus_backup.role import HEX_NAME


class HttpFailure(Exception):
    pass


def request(method, url, username, password, timeout=60):
    parts = urllib.parse.urlsplit(url)
    if parts.hostname != "127.0.0.1" or parts.port is None:
        raise HttpFailure("refused")
    token = base64.b64encode(
        f"{username}:{password}".encode("utf-8")).decode("ascii")
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
    try:
        conn.request(method, path, headers={
            "Authorization": "Basic " + token,
            "Accept": "application/vnd.x.restic.rest.v2",
        })
        response = conn.getresponse()
        body = response.read()
        return response.status, body
    finally:
        conn.close()


def list_names(base, kind, username, password):
    """Names from a v2 JSON list. A non-200 body is not an empty repository."""
    status, body = request("GET", f"{base}/{kind}/", username, password)
    if status != 200:
        raise HttpFailure("list-failed")
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise HttpFailure("list-failed") from exc
    if not isinstance(data, list):
        raise HttpFailure("list-failed")
    names = []
    for item in data:
        if not isinstance(item, dict) or type(item.get("size")) is not int:
            raise HttpFailure("list-failed")
        name = item.get("name")
        if not isinstance(name, str) or HEX_NAME.fullmatch(name) is None:
            raise HttpFailure("list-failed")
        names.append(name)
    return names


def delete(base, path, username, password):
    status, _body = request("DELETE", base + path, username, password)
    return status
