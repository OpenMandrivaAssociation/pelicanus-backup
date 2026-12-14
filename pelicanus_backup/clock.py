# SPDX-License-Identifier: GPL-3.0-only
"""UTC clock used by status files and the freshness check."""

import datetime
import os


def parse_time(value):
    text = str(value).strip().replace("Z", "+00:00")
    parsed = datetime.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def format_z(moment):
    return moment.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_utc():
    override = os.environ.get("PELICANUS_NOW")
    if override:
        return parse_time(override)
    return datetime.datetime.now(datetime.timezone.utc)
