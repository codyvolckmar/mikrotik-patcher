"""Integration tests for the interactive wizard's patching helpers."""
import unittest
from unittest.mock import patch

import cpe_patcher as core
import patch_cycle


class FakeConn:
    host = "192.0.2.1"

    def __init__(self, responses=None, fail_on=None):
        self.responses = responses or {}
        self.fail_on = fail_on
        self.commands = []
        self.closed = False

    def run(self, cmd, timeout=180):
        self.commands.append(cmd)
        if self.fail_on and self.fail_on in cmd:
            raise RuntimeError("simulated failure")
        for needle, value in self.responses.items():
            if needle in cmd:
                return value
        return ""

    def close(self):
        self.closed = True


def device(**kw):
    d = {"ip": "192.0.2.1", "ports": [22], "identity": "cpe-1",
         "version_num": "7.24.1", "major": 7, "channel": "stable",
         "baseline": core.DEFAULT_V7, "status": "pending", "notes": ""}
    d.update(kw)
    return d


class TestPatchOne(unittest.TestCase):
    def test_install_is_sent_and_marked_rebooting(self):
        conn = FakeConn({"/system package update check-for-updates":
                         f"latest version: {core.DEFAULT_V7}"})
        dev = device()
        with patch.object(core, "open_transport", return_value=(conn, "ssh")), \
             patch.object(core, "run_install") as install:
            patch_cycle.patch_one(dev, core.DEFAULT_CONFIG,
                                  {"user": "u", "password": "p"}, dry_run=False)
        self.assertEqual(dev["status"], "rebooting")
        self.assertEqual(dev["target_version"], core.DEFAULT_V7)
        install.assert_called_once_with(conn)
        self.assertTrue(conn.closed)

    def test_already_current_marked_completed(self):
        conn = FakeConn({"/system package update check-for-updates":
                         f"latest version: {core.DEFAULT_V7}"})
        dev = device(version_num=core.DEFAULT_V7)
        with patch.object(core, "open_transport", return_value=(conn, "ssh")), \
             patch.object(core, "run_install") as install:
            patch_cycle.patch_one(dev, core.DEFAULT_CONFIG,
                                  {"user": "u", "password": "p"}, dry_run=False)
        self.assertEqual(dev["status"], "completed")
        install.assert_not_called()

    def test_connection_failure_is_recorded(self):
        dev = device()
        with patch.object(core, "open_transport", return_value=(None, None)):
            patch_cycle.patch_one(dev, core.DEFAULT_CONFIG,
                                  {"user": "u", "password": "p"}, dry_run=False)
        self.assertEqual(dev["status"], "failed")
        self.assertIn("cannot connect", dev["notes"])

    def test_update_error_is_recorded(self):
        conn = FakeConn(fail_on="check-for-updates")
        dev = device()
        with patch.object(core, "open_transport", return_value=(conn, "ssh")):
            patch_cycle.patch_one(dev, core.DEFAULT_CONFIG,
                                  {"user": "u", "password": "p"}, dry_run=False)
        self.assertEqual(dev["status"], "failed")
        self.assertIn("update check failed", dev["notes"])

    def test_no_version_marks_failed(self):
        conn = FakeConn({})  # empty check-for-updates output
        dev = device()
        with patch.object(core, "open_transport", return_value=(conn, "ssh")):
            patch_cycle.patch_one(dev, core.DEFAULT_CONFIG,
                                  {"user": "u", "password": "p"}, dry_run=False)
        self.assertEqual(dev["status"], "failed")
        self.assertIn("check-for-updates returned no version", dev["notes"])

    def test_read_only_write_check_marks_failed(self):
        conn = FakeConn({}, fail_on="set channel")
        dev = device()
        with patch.object(core, "open_transport", return_value=(conn, "ssh")):
            patch_cycle.patch_one(dev, core.DEFAULT_CONFIG,
                                  {"user": "cg-readonly", "password": "p"},
                                  dry_run=False)
        self.assertEqual(dev["status"], "failed")
        self.assertIn("cannot write", dev["notes"])

    def test_dry_run_does_not_connect(self):
        dev = device()
        with patch.object(core, "open_transport") as op:
            patch_cycle.patch_one(dev, core.DEFAULT_CONFIG,
                                  {"user": "u", "password": "p"}, dry_run=True)
        op.assert_not_called()
        self.assertEqual(dev["status"], "pending")


class TestRebootConfirmation(unittest.TestCase):
    def test_offline_device_marked_rebooted(self):
        dev = device(status="rebooting")
        with patch.object(core, "port_open", return_value=False):
            patch_cycle.confirm_reboots([dev], core.DEFAULT_CONFIG)
        self.assertEqual(dev["status"], "rebooted")

    def test_device_that_stays_up_is_failed(self):
        dev = device(status="rebooting")
        cfg = core.merge_dict(core.DEFAULT_CONFIG, {"reboot": {"offline_timeout": 0}})
        with patch.object(core, "port_open", return_value=True):
            patch_cycle.confirm_reboots([dev], cfg)
        self.assertEqual(dev["status"], "failed")


if __name__ == "__main__":
    unittest.main()
