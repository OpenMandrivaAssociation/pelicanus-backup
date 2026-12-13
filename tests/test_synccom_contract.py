# SPDX-License-Identifier: GPL-3.0-only
"""The packaged client must keep the calls the gateway depends on.

These checks import the real script and never open a network connection.
HOME is a temporary directory before the script is loaded, so the user's
session file is not read.
"""

import inspect
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))

import harness
from pelicanus_backup.adapter import load_synccom

# Captured at import, before setUpModule moves HOME.
_USER_HOME = os.environ.get("HOME", "")


def setUpModule():
    harness.ensure_home()


class _Client:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    def from_config(self, cfg):
        return self

    def _api(self, command, body):
        if self.error is not None:
            raise self.error
        return self.result


class ContractTests(unittest.TestCase):
    def fresh(self):
        home = tempfile.mkdtemp(prefix="pelicanus-contract-")
        self.addCleanup(shutil.rmtree, home, True)
        previous = os.environ.get("HOME")
        os.environ["HOME"] = home
        try:
            module = load_synccom(harness.synccom_path())
        finally:
            if previous is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = previous
        session = module.CONFIG_PATH
        self.assertTrue(session.startswith(home + os.sep), session)
        if _USER_HOME:
            self.assertFalse(
                os.path.realpath(session).startswith(
                    os.path.realpath(_USER_HOME) + os.sep))
        os.makedirs(os.path.dirname(session), mode=0o700)
        return module, session

    def write_session(self, session):
        with open(session, "w") as handle:
            json.dump({"present": True}, handle)
        os.chmod(session, 0o600)

    def test_required_calls_exist(self):
        module, _session = self.fresh()
        for name in (
            "load_config", "chroot_parts", "cfg_bool", "get_root",
            "jail_root", "confine_user_path", "begin",
        ):
            self.assertTrue(callable(getattr(module, name)), name)
        for name in (
            "ls", "find", "mkdir_p", "get_file_keys", "download_file",
            "upload_file", "delete", "to_config", "from_config",
        ):
            self.assertTrue(callable(getattr(module.SyncClient, name)), name)
        self.assertEqual(
            module.POLICY_KEYS,
            ("default_root", "chroot", "allow_files", "allow_vault"),
        )

    def test_region_retry_passes_the_body(self):
        module, _session = self.fresh()
        source = inspect.getsource(module.SyncClient._finish)
        self.assertIn("Session expired", source)
        self.assertIn("self._api(command, self._last_body", source)
        self.assertNotIn("self._last_body and command", source)

    def test_saved_session_has_no_password_field(self):
        module, _session = self.fresh()
        source = inspect.getsource(module.SyncClient.to_config)
        self.assertNotIn("password", source)

    def test_exists_check_is_not_inside_upload_file(self):
        module, _session = self.fresh()
        self.assertIn("Already exists", inspect.getsource(module.cmd_upload))
        self.assertNotIn(
            "Already exists", inspect.getsource(module.SyncClient.upload_file))

    def _logout(self, module, result=None, error=None):
        module.SyncClient = lambda: _Client(result=result, error=error)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            module.cmd_logout(None)
        return stdout.getvalue(), stderr.getvalue()

    def test_failed_logout_still_removes_the_local_file(self):
        module, session = self.fresh()
        self.write_session(session)
        stdout, _stderr = self._logout(module, result={"success": 0})
        self.assertNotIn("Remote session invalidated.", stdout)
        self.assertFalse(os.path.exists(session))

    def test_logout_network_error_still_removes_the_local_file(self):
        module, session = self.fresh()
        self.write_session(session)
        stdout, stderr = self._logout(module, error=RuntimeError("down"))
        self.assertNotIn("Remote session invalidated.", stdout)
        self.assertIn("could not invalidate", stderr)
        self.assertFalse(os.path.exists(session))

    def test_logout_system_exit_keeps_the_local_file(self):
        module, session = self.fresh()
        self.write_session(session)
        module.SyncClient = lambda: _Client(error=SystemExit("stop"))
        with self.assertRaises(SystemExit):
            module.cmd_logout(None)
        self.assertTrue(os.path.exists(session))

    def test_successful_logout_says_the_session_was_invalidated(self):
        module, session = self.fresh()
        self.write_session(session)
        stdout, _stderr = self._logout(module, result={"success": 1})
        self.assertIn("Remote session invalidated.", stdout)
        self.assertFalse(os.path.exists(session))
