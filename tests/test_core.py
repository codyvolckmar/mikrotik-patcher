"""Offline regression tests for the core library (no RouterOS needed)."""
import unittest
from unittest.mock import patch

import cpe_patcher as core


class FakeConn:
    host = "192.0.2.1"

    def __init__(self, responses=None):
        self.responses = responses or {}
        self.commands = []
        self.closed = False

    def run(self, cmd, timeout=180):
        self.commands.append(cmd)
        for needle, value in self.responses.items():
            if needle in cmd:
                return value
        return ""

    def close(self):
        self.closed = True


class TestVersions(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(core.parse_version("7.16.2 (stable)"), (7, 16, 2))
        self.assertEqual(core.parse_version(""), ())
        self.assertEqual(core.parse_version("6.49"), (6, 49, 0))

    def test_compare_is_numeric_not_lexicographic(self):
        self.assertEqual(core.version_compare("7.9.1", "7.24.2"), -1)
        self.assertEqual(core.version_compare("7.24.2", "7.24.2"), 0)
        self.assertEqual(core.version_compare("7.24.10", "7.24.2"), 1)
        self.assertEqual(core.version_compare("6.49.18", "6.49.21"), -1)

    def test_security_status(self):
        cfg = core.DEFAULT_CONFIG
        self.assertEqual(core.security_status("7.24.1", "stable", cfg)[0], "vulnerable")
        self.assertEqual(core.security_status("7.24.2", "stable", cfg)[0], "patched")
        self.assertEqual(core.security_status("7.23.3", "long-term", cfg)[0], "vulnerable")
        self.assertEqual(core.security_status("7.23.4", "long-term", cfg)[0], "patched")
        self.assertEqual(core.security_status("6.49.18", "stable", cfg)[0], "eol")

    def test_baseline_for(self):
        cfg = core.DEFAULT_CONFIG
        self.assertEqual(core.baseline_for(6, "stable", cfg), core.DEFAULT_V6)
        self.assertEqual(core.baseline_for(7, "stable", cfg), core.DEFAULT_V7)
        self.assertEqual(core.baseline_for(7, "long-term", cfg), core.DEFAULT_V7_LT)
        self.assertIsNone(core.baseline_for(5, "stable", cfg))


class TestConcurrency(unittest.TestCase):
    def test_parallel_workers_is_bounded(self):
        self.assertEqual(core.parallel_workers(
            {"update": {"max_parallel": 5}}), 5)
        self.assertEqual(core.parallel_workers(
            {"update": {"max_parallel": 0}}), 1)
        self.assertEqual(core.parallel_workers(
            {"update": {"max_parallel": 99}}), 16)
        self.assertEqual(core.parallel_workers({}), 5)


class TestBaselineRefresh(unittest.TestCase):
    def test_parse_upgrade_feed(self):
        self.assertEqual(core.parse_upgrade_feed("7.25.3 1796645366\n"), "7.25.3")
        self.assertEqual(core.parse_upgrade_feed(" 6.49.24"), "6.49.24")
        self.assertIsNone(core.parse_upgrade_feed(""))
        self.assertIsNone(core.parse_upgrade_feed("garbage"))

    def test_refresh_baselines_uses_feeds(self):
        cfg = core.merge_dict({}, core.DEFAULT_CONFIG)
        feeds = {"v6": "6.49.99", "v7": "7.99.1", "v7_longterm": "7.98.2"}
        with patch.object(core, "latest_versions", return_value=feeds):
            changed = core.refresh_baselines(cfg)
        self.assertEqual(cfg["baselines"]["v6"], "6.49.99")
        self.assertEqual(cfg["baselines"]["v7"], "7.99.1")
        self.assertEqual(cfg["baselines"]["v7_longterm"], "7.98.2")
        self.assertEqual(len(changed), 3)

    def test_merge_dict_does_not_share_defaults(self):
        cfg = core.merge_dict({}, core.DEFAULT_CONFIG)
        cfg["baselines"]["v7"] = "0.0.1"
        self.assertNotEqual(core.DEFAULT_CONFIG["baselines"]["v7"], "0.0.1")

    def test_refresh_baselines_can_be_disabled(self):
        cfg = core.merge_dict({}, core.DEFAULT_CONFIG)
        cfg["baselines"]["auto_refresh"] = False
        before = dict(cfg["baselines"])
        with patch.object(core, "latest_versions",
                          side_effect=AssertionError("must not fetch")):
            changed = core.refresh_baselines(cfg)
        self.assertEqual(changed, [])
        self.assertEqual(cfg["baselines"]["v6"], before["v6"])


class TestParsing(unittest.TestCase):
    def test_api_split_slash_form(self):
        self.assertEqual(
            core.APITransport._split("/system/package/update set channel=stable"),
            ("/system/package/update", "set", {"channel": "stable"}))

    def test_api_split_space_form(self):
        self.assertEqual(
            core.APITransport._split("/system identity print"),
            ("/system/identity", "print", {}))
        self.assertEqual(
            core.APITransport._split("/system package update install"),
            ("/system/package/update", "install", {}))

    def test_api_split_detail_is_argument(self):
        self.assertEqual(
            core.APITransport._split("/interface ethernet print detail"),
            ("/interface/ethernet", "print", {"detail": ""}))

    def test_parse_update_latest(self):
        self.assertEqual(core.parse_update_latest("latest version: 7.24.2"), "7.24.2")
        self.assertEqual(core.parse_update_latest("7.24.2 is available"), "7.24.2")
        self.assertIsNone(core.parse_update_latest("nothing new"))

    def test_parse_update_latest_routeros_hyphen_format(self):
        text = ("            channel: stable\n"
                "    installed-version: 7.16.2\n"
                "       latest-version: 7.24.2\n"
                "               status: New version is available")
        self.assertEqual(core.parse_update_latest(text), "7.24.2")

    def test_installed_version_is_not_mistaken_for_latest(self):
        text = ("    installed-version: 7.24.2\n"
                "               status: System is already up to date")
        self.assertIsNone(core.parse_update_latest(text))

    def test_parse_kv(self):
        text = "name: cpe-1\nversion: 7.24.1 (stable)"
        self.assertEqual(core.parse_kv(text, "name"), "cpe-1")
        self.assertEqual(core.parse_kv(text, "version"), "7.24.1 (stable)")

    def test_api_formatter_is_parseable(self):
        rows = [{"channel": "stable", "installed-version": "7.16.2",
                 "latest-version": "7.24.2", "status": "New version is available"}]
        text = core.APITransport._fmt(rows)
        self.assertEqual(core.parse_kv(text, "channel"), "stable")
        self.assertEqual(core.parse_update_latest(text), "7.24.2")

    def test_api_formatter_resource_fields(self):
        rows = [{"version": "7.24.1 (stable)", "architecture-name": "arm64",
                 "board-name": "hAP ac2"}]
        text = core.APITransport._fmt(rows)
        self.assertEqual(core.parse_kv(text, "version"), "7.24.1 (stable)")
        self.assertEqual(core.parse_kv(text, "architecture-name"), "arm64")

    def test_expand_targets(self):
        self.assertEqual(core.expand_targets("192.0.2.0/30"), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(core.expand_targets("192.0.2.1-192.0.2.3"),
                         ["192.0.2.1", "192.0.2.2", "192.0.2.3"])


class TestUpdateLogic(unittest.TestCase):
    def cpe(self, version="7.24.1", major=7, channel="stable"):
        return {"ip": "192.0.2.1", "ports": [22], "version_num": version,
                "major": major, "channel": channel, "baseline": core.DEFAULT_V7}

    def test_v7_uses_channel_latest_without_pin(self):
        conn = FakeConn({"/system package update check-for-updates":
                         f"latest version: {core.DEFAULT_V7}"})
        res = core.do_auto_update(conn, self.cpe(), core.DEFAULT_CONFIG)
        self.assertTrue(res["install_needed"])
        self.assertFalse(res["pinned"])
        self.assertFalse(any("set version=" in c for c in conn.commands))
        self.assertFalse(any("set channel=" in c for c in conn.commands))
        self.assertIn("preserved", res["notes"][0])

    def test_pin_baseline_opt_in(self):
        cfg = core.merge_dict(core.DEFAULT_CONFIG,
                              {"update": {"pin_baseline": True}})
        conn = FakeConn({"/system package update check-for-updates":
                         f"latest version: {core.DEFAULT_V7}"})
        res = core.do_auto_update(conn, self.cpe(), cfg)
        self.assertTrue(res["pinned"])
        self.assertTrue(any(f"set version={core.DEFAULT_V7}" in c
                            for c in conn.commands))

    def test_v7_already_current(self):
        conn = FakeConn({"/system package update check-for-updates":
                         f"latest version: {core.DEFAULT_V7}"})
        res = core.do_auto_update(conn, self.cpe(core.DEFAULT_V7), core.DEFAULT_CONFIG)
        self.assertFalse(res["install_needed"])

    def test_v6_does_not_pin_version(self):
        cpe = self.cpe("6.49.16", major=6)
        cpe["baseline"] = core.DEFAULT_V6
        conn = FakeConn({"/system package update check-for-updates":
                         f"latest version: {core.DEFAULT_V6}"})
        res = core.do_auto_update(conn, cpe, core.DEFAULT_CONFIG)
        self.assertTrue(res["install_needed"])
        self.assertFalse(res["pinned"])
        self.assertFalse(any("set version=" in c for c in conn.commands))

    def test_long_term_channel_preserved(self):
        cpe = self.cpe("7.23.3", channel="long-term")
        cpe["baseline"] = core.DEFAULT_V7_LT
        conn = FakeConn({"/system package update check-for-updates":
                         f"latest version: {core.DEFAULT_V7_LT}"})
        res = core.do_auto_update(conn, cpe, core.DEFAULT_CONFIG)
        self.assertTrue(res["install_needed"])
        self.assertFalse(any("set channel=" in c for c in conn.commands))
        self.assertFalse(any("set version=" in c for c in conn.commands))
        self.assertIn("channel=long-term (preserved)", res["notes"][0])

    def test_no_version_reported_is_an_error_not_up_to_date(self):
        conn = FakeConn({})  # check-for-updates returns empty output
        res = core.do_auto_update(conn, self.cpe(), core.DEFAULT_CONFIG)
        self.assertFalse(res["install_needed"])
        self.assertIsNone(res["latest"])
        self.assertTrue(res.get("error"))
        self.assertIn("output: empty", res["notes"][-1])

    def test_mark_install_sent_is_not_reboot_confirmation(self):
        entries = [{"status": "rebooting", "notes": "install issued; rebooting"}]
        core.mark_install_sent(entries)
        self.assertEqual(entries[0]["status"], "sent")
        self.assertIn("re-run", entries[0]["notes"])

    def test_testing_channel_is_not_forced_to_stable(self):
        cpe = self.cpe("7.26.1", channel="testing")
        conn = FakeConn({"/system package update check-for-updates":
                         "latest version: 7.26.2"})
        res = core.do_auto_update(conn, cpe, core.DEFAULT_CONFIG)
        self.assertTrue(res["install_needed"])
        self.assertFalse(any("set channel=" in c for c in conn.commands))


class TestRouterboard(unittest.TestCase):
    def test_parse_upgrade_available(self):
        out = ("       routerboard: yes\n"
               "  current-firmware: 7.24.7\n"
               "  upgrade-firmware: 7.25.3\n")
        fw = core.parse_routerboard(out)
        self.assertTrue(fw["fw_present"])
        self.assertEqual(fw["fw_current"], "7.24.7")
        self.assertEqual(fw["fw_upgrade"], "7.25.3")
        self.assertEqual(fw["fw_status"], "upgrade")

    def test_parse_current_and_chr(self):
        current = core.parse_routerboard(
            "routerboard: yes\ncurrent-firmware: 7.25.3\n"
            "upgrade-firmware: 7.25.3\n")
        self.assertEqual(current["fw_status"], "current")
        self.assertEqual(core.parse_routerboard("routerboard: no\n")["fw_status"],
                         "none")
        self.assertEqual(core.parse_routerboard("")["fw_status"], "none")

    def test_api_split_routerboard_upgrade(self):
        self.assertEqual(
            core.APITransport._split("/system routerboard upgrade"),
            ("/system/routerboard", "upgrade", {}))

    def test_upgrade_sends_firmware_then_reboot(self):
        conn = FakeConn({"/system routerboard print":
                         "routerboard: yes\ncurrent-firmware: 6.49.23\n"
                         "upgrade-firmware: 6.49.24\n"})
        cpe = {"ip": "192.0.2.9", "notes": "os current"}
        cfg = core.merge_dict({}, core.DEFAULT_CONFIG)
        with patch.object(core, "run_routerboard_upgrade") as fw, \
             patch.object(core, "run_reboot") as reboot:
            sent = core.upgrade_firmware_if_needed(conn, cpe, cfg)
        self.assertTrue(sent)
        fw.assert_called_once_with(conn)
        reboot.assert_called_once_with(conn)
        self.assertEqual(cpe["fw_status"], "sent")
        self.assertIn("6.49.23 -> 6.49.24", cpe["notes"])

    def test_firmware_dry_run_changes_nothing(self):
        conn = FakeConn({"/system routerboard print":
                         "routerboard: yes\ncurrent-firmware: 7.24.7\n"
                         "upgrade-firmware: 7.25.3\n"})
        cpe = {"ip": "192.0.2.9", "notes": ""}
        cfg = core.merge_dict({}, core.DEFAULT_CONFIG)
        with patch.object(core, "run_routerboard_upgrade") as fw, \
             patch.object(core, "run_reboot"):
            sent = core.upgrade_firmware_if_needed(conn, cpe, cfg, dry_run=True)
        self.assertFalse(sent)
        fw.assert_not_called()
        self.assertEqual(cpe["fw_status"], "upgrade")


class TestIdentityMerge(unittest.TestCase):
    def test_device_key_prefers_serial_then_macs(self):
        self.assertEqual(core.device_key({"serial": "SN1", "macs": ["aa"]}),
                         "sn:sn1")
        self.assertEqual(core.device_key({"macs": ["BB", "aa"]}),
                         "mac:aa,bb")
        self.assertIsNone(core.device_key({"identity": "only-a-name"}))

    def test_ip_change_is_matched_and_verified(self):
        previous = [{"ip": "10.0.0.1", "identity": "cpe-1", "serial": "SN1",
                     "macs": ["aa:bb"], "status": "sent",
                     "notes": "install sent"}]
        current = [{"ip": "10.0.0.9", "identity": "cpe-1", "serial": "SN1",
                    "macs": ["aa:bb"], "status": "completed",
                    "notes": "already at/above baseline"}]
        merged = core.merge_plan_entries(previous, current)
        self.assertEqual(len(merged), 1)
        row = merged[0]
        self.assertEqual(row["ip"], "10.0.0.9")
        self.assertEqual(row["previous_ip"], "10.0.0.1")
        self.assertTrue(row["ip_changed"])
        self.assertEqual(row["previous_status"], "sent")
        self.assertIn("verified after reboot", row["notes"])
        self.assertIn("IP changed", row["notes"])

    def test_missing_inflight_device_is_kept(self):
        previous = [{"ip": "10.0.0.1", "identity": "cpe-1", "serial": "SN1",
                     "status": "sent", "fw_status": "upgrade", "notes": ""}]
        merged = core.merge_plan_entries(previous, [])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["status"], "missing")
        self.assertEqual(merged[0]["fw_status"], "unknown")
        self.assertEqual(merged[0]["previous_ip"], "10.0.0.1")

    def test_finished_device_that_vanished_is_dropped(self):
        previous = [{"ip": "10.0.0.1", "identity": "old", "serial": "SN9",
                     "status": "completed"}]
        self.assertEqual(core.merge_plan_entries(previous, []), [])

    def test_unique_identity_fallback(self):
        previous = [{"ip": "10.0.0.1", "identity": "unique-cpe",
                     "status": "sent", "notes": ""}]
        current = [{"ip": "10.0.0.2", "identity": "unique-cpe",
                    "status": "completed", "notes": ""}]
        merged = core.merge_plan_entries(previous, current)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["previous_ip"], "10.0.0.1")


class TestPlan(unittest.TestCase):
    def outputs(self, version):
        return {
            "identity print": "name: cpe-1",
            "resource print": (f"version: {version} (stable)\n"
                               "architecture-name: arm64\nboard-name: hAP ac2"),
            "package update print": "channel: stable",
            "ethernet print detail": "",
            "routerboard print": ("routerboard: yes\n"
                                  "serial-number: SN12345\n"
                                  "current-firmware: 7.24.7\n"
                                  "upgrade-firmware: 7.25.3\n"),
        }

    def test_plan_pending_when_below_baseline(self):
        host = {"ip": "192.0.2.10", "ports": [22], "mikrotik": True}
        fake = FakeConn(self.outputs("7.24.1"))
        with patch.object(core, "open_transport", return_value=(fake, "ssh")):
            entry = core.plan_one(host, {"user": "u", "password": "p"},
                                  core.DEFAULT_CONFIG, "now")
        self.assertEqual(entry["identity"], "cpe-1")
        self.assertEqual(entry["status"], "pending")
        self.assertEqual(entry["baseline"], core.DEFAULT_V7)
        self.assertEqual(entry["security_status"], "vulnerable")
        self.assertEqual(entry["major"], 7)
        self.assertEqual(entry["fw_status"], "upgrade")
        self.assertEqual(entry["fw_current"], "7.24.7")
        self.assertEqual(entry["serial"], "SN12345")

    def test_plan_completed_at_baseline(self):
        host = {"ip": "192.0.2.10", "ports": [22], "mikrotik": True}
        fake = FakeConn(self.outputs(core.DEFAULT_V7))
        with patch.object(core, "open_transport", return_value=(fake, "ssh")):
            entry = core.plan_one(host, {"user": "u", "password": "p"},
                                  core.DEFAULT_CONFIG, "now")
        self.assertEqual(entry["status"], "completed")

    def test_plan_distinguishes_auth_failure_from_no_transport(self):
        cfg = core.DEFAULT_CONFIG
        creds = {"user": "u", "password": "p"}
        with patch.object(core, "open_transport", return_value=(None, None)):
            auth = core.plan_one({"ip": "192.0.2.12", "ports": [22]}, creds, cfg, "now")
            none = core.plan_one({"ip": "192.0.2.13", "ports": [8291]}, creds, cfg, "now")
        self.assertIn("login rejected", auth["notes"])
        self.assertIn("no reachable transport", none["notes"])

    def test_audit_skips_winbox_only(self):
        host = {"ip": "192.0.2.11", "ports": [8291], "mikrotik": True}
        row = core.audit_one(host, {"user": "u", "password": "p"}, core.DEFAULT_CONFIG)
        self.assertEqual(row["status"], "no transport")
        self.assertIn("winbox", row["notes"])


if __name__ == "__main__":
    unittest.main()
