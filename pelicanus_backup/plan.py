# SPDX-License-Identifier: GPL-3.0-only
"""Decide how a host job repairs a half-written repository.

restic 0.20.0 writes the key and then the repository file. A leftover key
with no snapshots is deleted and init runs again. Snapshots are never
deleted here: that would make them permanently unopenable.
"""


def init_action(config_status, keys, snapshots):
    """Return the host job's next step.

    ``ready`` skips init. ``init`` runs it. ``delete-config`` and
    ``delete-keys`` repair an empty repository first. ``blocked-no-config``
    and ``blocked-empty-keys`` stop without deleting. ``bad-state`` is any
    other answer from the gateway.
    """
    keys = list(keys or ())
    snapshots = list(snapshots or ())
    if config_status == 200 and keys:
        return "ready"
    if config_status == 200 and not keys:
        if snapshots:
            return "blocked-empty-keys"
        return "delete-config"
    if config_status == 404 and snapshots:
        return "blocked-no-config"
    if config_status == 404 and keys and not snapshots:
        return "delete-keys"
    if config_status == 404 and not keys and not snapshots:
        return "init"
    return "bad-state"
