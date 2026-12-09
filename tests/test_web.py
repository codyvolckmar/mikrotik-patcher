"""End-to-end tests for the local web UI (loopback only)."""
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

import cpe_patcher as core
import web_ui


class FakeConn:
    host = "192.0.2.50"

    def __init__(self):
        self.commands = []
        self.closed = False

    def run(self, cmd, timeout=180):
        self.commands.append(cmd)
        if "check-for-updates" in cmd:
            return f"latest-version: {core.DEFAULT_V7}"
        return ""

    def close(self):
        self.closed = True


class TestWebUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state_dir = tempfile.mkdtemp(prefix="cpe-web-test-")
        cls.cfg = core.merge_dict(core.DEFAULT_CONFIG, {
            "scan": {"timeout": 0.05, "threads": 8},
            "state_dir": cls.state_dir,
        })
        web_ui.CFG = cls.cfg
        web_ui.CPES.clear()
        web_ui.LOGS.clear()
        web_ui.CREDS = None
        web_ui.JOB.update(running=False, kind=None, done=0, total=0,
                          message="", error=None)
        cls.httpd, cls.token = web_ui.make_server("127.0.0.1", 0, cls.cfg)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)

    def request(self, path, method="GET", data=None, token=True):
        body = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=body, method=method)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("X-CPE-Token", self.token)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode()

    def state(self):
        _, raw = self.request("/api/state")
        return json.loads(raw)

    def wait_idle(self, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = self.state()
            if not st["job"]["running"]:
                return st
            time.sleep(0.05)
        self.fail("job did not finish")

    def test_1_index_served(self):
        status, body = self.request("/", token=False)
        self.assertEqual(status, 200)
        self.assertIn("MikroTik CPE Patcher", body)
        self.assertIn("const TOKEN", body)
        self.assertIn("data-filter", body)
        self.assertIn("filteredCpes", body)
        self.assertIn("Unlock patching", body)
        self.assertIn("awaiting verify", body)
        self.assertIn("Upgrade firmware", body)
        self.assertIn("RouterBOARD", body)
        self.assertIn("Search device", body)
        self.assertIn('id="select-visible"', body)
        self.assertIn('id="retry-btn"', body)
        self.assertIn('id="csv-btn"', body)
        self.assertNotIn('data-filter="eol"', body)

    def test_2_api_requires_token(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/api/state", token=False)
        self.assertEqual(ctx.exception.code, 403)

    def test_3_audit_completes(self):
        status, body = self.request("/api/audit", "POST", {
            "subnet": "127.0.0.1/32", "user": "tester", "password": "dummy",
        })
        self.assertEqual(status, 200, body)
        st = self.wait_idle()
        self.assertIsNone(st["job"]["error"])
        self.assertEqual(st["cpes"], [])
        self.assertNotIn("password", json.dumps(st).lower())

    def test_4_patch_requires_pending_devices(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/api/patch", "POST", {"ips": ["192.0.2.1"]})
        self.assertEqual(ctx.exception.code, 400)

    def test_5_reset_clears_session(self):
        status, _ = self.request("/api/reset", "POST", {})
        self.assertEqual(status, 200)
        st = self.state()
        self.assertEqual(st["cpes"], [])
        self.assertIsNone(web_ui.CREDS)

    def test_6_patch_flow_updates_device(self):
        web_ui.CPES.append({
            "ip": "192.0.2.50", "ports": [22], "identity": "cpe-web",
            "version_num": "7.24.1", "major": 7, "channel": "stable",
            "baseline": core.DEFAULT_V7, "status": "pending", "notes": "",
            "security_status": "vulnerable",
            "security_note": "v7 stable < 7.24.2 - VULNERABLE",
        })
        web_ui.CREDS = {"user": "u", "password": "p"}
        conn = FakeConn()
        with patch.object(core, "open_transport", return_value=(conn, "ssh")), \
             patch.object(core, "run_install") as install:
            status, body = self.request("/api/patch", "POST", {
                "ips": ["192.0.2.50"], "wait": False,
            })
            self.assertEqual(status, 200, body)
            st = self.wait_idle()
        self.assertEqual(st["cpes"][0]["status"], "sent")
        self.assertEqual(st["cpes"][0]["target_version"], core.DEFAULT_V7)
        install.assert_called_once_with(conn)
        self.assertTrue(conn.closed)
        web_ui.CPES.clear()
        web_ui.CREDS = None

    def test_13_retry_refuses_wrong_device(self):
        entry = {"ip": "192.0.2.90", "identity": "old-name",
                 "serial": "OLDSERIAL", "macs": ["aa:bb:cc:dd:ee:ff"],
                 "status": "pending", "retry_verify": True,
                 "version_num": "7.24.1", "channel": "stable"}
        web_ui.CPES.append(entry)
        web_ui.CREDS = {"user": "u", "password": "p"}
        conn = FakeConn()
        info = {"identity": "different", "serial": "NEWSERIAL",
                "macs": ["11:22:33:44:55:66"], "version_num": "7.25.3"}
        with patch.object(core, "open_transport", return_value=(conn, "ssh")), \
             patch.object(core, "fetch_device_info", return_value=info), \
             patch.object(core, "apply_update") as apply:
            web_ui.patch_device(entry)
        self.assertEqual(entry["status"], "failed")
        self.assertIn("identity mismatch", entry["notes"])
        apply.assert_not_called()
        self.assertTrue(conn.closed)
        web_ui.CPES[:] = [c for c in web_ui.CPES if c["ip"] != "192.0.2.90"]
        web_ui.CREDS = None

    def test_11_retry_failed_and_missing(self):
        web_ui.CPES.extend([
            {"ip": "192.0.2.71", "identity": "bad", "status": "failed",
             "serial": "SN71", "notes": "failed"},
            {"ip": "192.0.2.72", "identity": "gone", "status": "missing",
             "serial": "SN72", "notes": "missing"},
        ])
        status, body = self.request("/api/retry", "POST", {
            "ips": ["192.0.2.71", "192.0.2.72"]})
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["count"], 2)
        rows = {c["ip"]: c for c in self.state()["cpes"]
                if c["ip"] in ("192.0.2.71", "192.0.2.72")}
        self.assertEqual(rows["192.0.2.71"]["status"], "pending")
        self.assertEqual(rows["192.0.2.72"]["status"], "pending")
        self.assertTrue(rows["192.0.2.71"]["retry_verify"])
        self.assertTrue(rows["192.0.2.72"]["retry_verify"])
        web_ui.CPES[:] = [c for c in web_ui.CPES
                          if c["ip"] not in ("192.0.2.71", "192.0.2.72")]

    def test_12_export_csv_and_log(self):
        web_ui.CPES.append({
            "ip": "192.0.2.80", "identity": "export-me", "serial": "SN80",
            "status": "completed", "notes": "hello", "checked_at": "now",
        })
        status, body = self.request("/api/export.csv")
        self.assertEqual(status, 200)
        self.assertIn("identity", body)
        self.assertIn("export-me", body)
        status, body = self.request("/api/log.txt")
        self.assertEqual(status, 200)
        self.assertIsInstance(body, str)
        web_ui.CPES[:] = [c for c in web_ui.CPES
                          if c["ip"] != "192.0.2.80"]

    def test_9_emergency_stop_endpoint(self):
        web_ui.STOP.clear()
        web_ui.JOB.update(running=True, kind="patch")
        status, body = self.request("/api/stop", "POST", {})
        self.assertEqual(status, 200, body)
        self.assertTrue(web_ui.STOP.is_set())
        web_ui.STOP.clear()
        web_ui.JOB.update(running=False, kind=None)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/api/stop", "POST", {})
        self.assertEqual(ctx.exception.code, 400)

    def test_10_parallel_limit_is_configurable(self):
        self.cfg["update"]["max_parallel"] = 3
        self.assertEqual(web_ui.max_parallel(), 3)
        self.cfg["update"]["max_parallel"] = 5

    def test_8_firmware_upgrade_flow(self):
        web_ui.CPES.append({
            "ip": "192.0.2.60", "ports": [22], "identity": "cpe-fw",
            "version_num": "7.25.3", "major": 7, "channel": "stable",
            "baseline": core.DEFAULT_V7, "status": "completed", "notes": "",
            "fw_present": True, "fw_current": "7.24.7",
            "fw_upgrade": "7.25.3", "fw_status": "upgrade",
        })
        web_ui.CREDS = {"user": "u", "password": "p"}
        conn = FakeConn()
        fw = {"fw_present": True, "fw_current": "7.24.7",
              "fw_upgrade": "7.25.3", "fw_status": "upgrade"}
        with patch.object(core, "open_transport", return_value=(conn, "ssh")), \
             patch.object(core, "fetch_routerboard", return_value=fw), \
             patch.object(core, "run_routerboard_upgrade") as upgrade, \
             patch.object(core, "run_reboot") as reboot:
            status, body = self.request("/api/firmware", "POST", {
                "ips": ["192.0.2.60"], "wait": False,
            })
            self.assertEqual(status, 200, body)
            st = self.wait_idle()
        self.assertEqual(st["cpes"][0]["fw_status"], "sent")
        upgrade.assert_called_once_with(conn)
        reboot.assert_called_once_with(conn)
        self.assertTrue(conn.closed)
        web_ui.CPES.clear()
        web_ui.CREDS = None

    def test_7_credentials_endpoint_unlocks_patching(self):
        status, body = self.request("/api/credentials", "POST", {
            "user": "operator", "password": "secret",
        })
        self.assertEqual(status, 200, body)
        st = self.state()
        self.assertTrue(st["has_creds"])
        self.assertNotIn("secret", json.dumps(st))
        self.request("/api/reset", "POST", {})


if __name__ == "__main__":
    unittest.main()
