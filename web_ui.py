#!/usr/bin/env python3
"""
Local web UI for the MikroTik CPE patcher.

    .venv/bin/python web_ui.py
    .venv/bin/python web_ui.py --open

Binds to 127.0.0.1 by default. Credentials are held in memory only; they are
never written to state/config or exposed by the API.
"""
from __future__ import annotations

import argparse
import csv
import datetime
import fcntl
import hmac
import io
import json
import os
import secrets
import socket
import struct
import sys
import threading
import time
import traceback
import webbrowser
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

import cpe_patcher as core

LOCK = threading.Lock()
CFG: Optional[Dict[str, Any]] = None
CREDS: Optional[Dict[str, str]] = None
CPES: List[Dict[str, Any]] = []
LOGS: deque = deque(maxlen=500)
JOB: Dict[str, Any] = {
    "running": False, "kind": None, "done": 0, "total": 0,
    "message": "", "error": None,
}
STOP = threading.Event()
ACTIVE_CONNS: set = set()

CPE_FIELDS = (
    "ip", "ports", "identity", "version", "version_num", "channel", "arch",
    "board", "baseline", "major", "status", "security_status",
    "security_note", "notes", "target_version",
    "fw_present", "fw_current", "fw_upgrade", "fw_status",
    "serial", "previous_ip", "ip_changed", "previous_status",
    "retry_verify", "checked_at",
)


# ---------------------------------------------------------------------------
# job state
# ---------------------------------------------------------------------------

def log(message: str) -> None:
    stamp = datetime.datetime.now().strftime("%H:%M:%S")
    with LOCK:
        LOGS.append(f"[{stamp}] {message}")
    print(f"[{stamp}] {message}", flush=True)


def set_job(**kwargs: Any) -> None:
    with LOCK:
        JOB.update(kwargs)


def finish_job(error: Optional[str] = None) -> None:
    with LOCK:
        JOB["running"] = False
        JOB["error"] = error
        if STOP.is_set():
            JOB["message"] = "Stopped by operator"
        elif error:
            JOB["message"] = "Error"
        else:
            if JOB["total"]:
                JOB["done"] = JOB["total"]
            JOB["message"] = "Complete"


def start_job(kind: str, fn) -> bool:
    with LOCK:
        if JOB["running"]:
            return False
        STOP.clear()
        JOB.update(running=True, kind=kind, done=0, total=0,
                   message="Starting...", error=None)
    threading.Thread(target=fn, daemon=True).start()
    return True


def max_parallel() -> int:
    try:
        value = int((CFG or core.DEFAULT_CONFIG)["update"].get("max_parallel", 5))
    except (TypeError, ValueError):
        value = 5
    return max(1, min(16, value))


def track_conn(conn, add: bool) -> None:
    with LOCK:
        if add:
            ACTIVE_CONNS.add(conn)
        else:
            ACTIVE_CONNS.discard(conn)


def plan_path() -> Path:
    return Path((CFG or core.DEFAULT_CONFIG)["state_dir"]) / "plan.json"


def save_plan() -> None:
    with LOCK:
        entries = [dict(row) for row in CPES]
    names = {row["ip"]: row for row in entries}
    plan = {
        "baselines": (CFG or core.DEFAULT_CONFIG)["baselines"],
        "created_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "cpes": list(names.values()),
    }
    core.save_state(plan, str(plan_path()))


def public_state() -> Dict[str, Any]:
    with LOCK:
        cpes = [{k: e[k] for k in CPE_FIELDS if k in e} for e in CPES]
        job = dict(JOB)
        logs = list(LOGS)
    return {
        "cpes": cpes,
        "job": job,
        "logs": logs,
        "has_creds": CREDS is not None,
        "baselines": (CFG or core.DEFAULT_CONFIG)["baselines"],
    }


# ---------------------------------------------------------------------------
# audit / patch workers
# ---------------------------------------------------------------------------

def backup_plan() -> None:
    with LOCK:
        entries = [dict(e) for e in CPES]
    if not entries:
        return
    path = plan_path().with_name("plan.previous.json")
    core.save_state({
        "baselines": (CFG or core.DEFAULT_CONFIG)["baselines"],
        "created_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "cpes": entries,
    }, str(path))
    log(f"Backed up {len(entries)} previous device(s) to {path.name}")


def run_audit(subnet: str, user: str, password: str) -> None:
    global CREDS
    CREDS = {"user": user, "password": password}
    error = None
    try:
        changed = core.refresh_baselines(CFG)
        if changed:
            log("Baselines refreshed: " + ", ".join(changed))
        with LOCK:
            previous = [dict(e) for e in CPES]
        backup_plan()
        log(f"Scanning {subnet} ...")
        set_job(message="Scanning network...", done=0, total=0)

        def progress(done: int, total: int) -> None:
            set_job(done=done, total=total,
                    message=f"Scanning {done}/{total} addresses...")

        hosts = core.scan_subnet(subnet, CFG, on_progress=progress)
        if STOP.is_set():
            log("Audit stopped by operator after scan")
            return
        log(f"Found {len(hosts)} MikroTik-like host(s)")
        core.save_state(
            {"scan": {"spec": subnet,
                      "at": datetime.datetime.now().isoformat(timespec="seconds")},
             "hosts": hosts},
            str(Path(CFG["state_dir"]) / "scan.json"))

        entries: List[Dict[str, Any]] = []
        ts = datetime.datetime.now().isoformat(timespec="seconds")
        workers = min(max_parallel(), max(1, len(hosts)))
        set_job(done=0, total=len(hosts),
                message=f"Reading versions with {workers} workers...")

        def read_one(host: Dict[str, Any]):
            if STOP.is_set():
                return None
            return core.plan_one(host, CREDS, CFG, ts)

        done = 0
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = {ex.submit(read_one, host): host for host in hosts}
            for future in as_completed(futures):
                host = futures[future]
                try:
                    entry = future.result()
                except Exception as exc:
                    entry = {"ip": host["ip"],
                             "ports": host.get("ports") or [],
                             "status": "skipped",
                             "notes": f"query failed: {exc}"}
                if entry is None:
                    continue
                entries.append(entry)
                done += 1
                label = entry.get("identity") or host["ip"]
                moved = (f" (was {entry['previous_ip']})"
                         if entry.get("ip_changed") else "")
                log(f"{label} ({host['ip']}{moved}): "
                    f"{entry.get('version_num') or '?'} [{entry.get('status')}]")
                set_job(done=done, total=len(hosts),
                        message=f"Reading versions {done}/{len(hosts)}...")
        if STOP.is_set():
            log("Audit stopped by operator - previous plan kept")
            return
        entries.sort(key=lambda e: core._ip_key(e.get("ip", "")))
        entries = core.merge_plan_entries(previous, entries)
        with LOCK:
            CPES.clear()
            CPES.extend(entries)
        save_plan()
        log("Audit complete - no changes made")
    except BaseException as exc:  # job thread must always finish
        error = f"{type(exc).__name__}: {exc}"
        log(f"ERROR: {error}")
        log(traceback.format_exc().strip())
    finally:
        finish_job(error)


def patch_device(entry: Dict[str, Any]) -> None:
    if STOP.is_set():
        return
    ip = entry["ip"]
    label = entry.get("identity") or ip
    conn = None
    try:
        conn, _ = core.open_transport(ip, entry.get("ports") or [],
                                      CREDS["user"], CREDS["password"])
        if conn is None:
            entry["status"] = "failed"
            entry["notes"] = "cannot connect at patch time (SSH/API)"
            log(f"{label}: cannot connect")
            return
        track_conn(conn, True)
        if STOP.is_set():
            entry["status"] = "pending"
            entry["notes"] = "stopped by operator before update check"
            log(f"{label}: stopped")
            return
        if entry.get("retry_verify"):
            try:
                info = core.fetch_device_info(conn)
            except Exception as exc:
                if STOP.is_set():
                    entry["status"] = "pending"
                    entry["notes"] = f"stopped by operator: {exc}"
                    log(f"{label}: stopped")
                else:
                    entry["status"] = "failed"
                    entry["notes"] = f"identity check failed: {exc}"
                    log(f"{label}: identity check failed: {exc}")
                return
            old_serial = (entry.get("serial") or "").strip().lower()
            new_serial = (info.get("serial") or "").strip().lower()
            old_macs = {str(m).lower() for m in (entry.get("macs") or []) if m}
            new_macs = {str(m).lower() for m in (info.get("macs") or []) if m}
            old_name = (entry.get("identity") or "").strip().lower()
            new_name = (info.get("identity") or "").strip().lower()
            if old_serial and new_serial:
                match = old_serial == new_serial
            elif old_macs and new_macs:
                match = bool(old_macs & new_macs)
            else:
                match = bool(old_name and old_name == new_name)
            if not match:
                entry["status"] = "failed"
                entry["notes"] = ("identity mismatch at this IP - likely a "
                                  "different device; rescan instead")
                log(f"{label}: identity mismatch at {ip}; refusing to patch")
                return
            for key in ("identity", "version", "version_num", "channel",
                        "arch", "board", "serial", "macs", "fw_present",
                        "fw_current", "fw_upgrade", "fw_status"):
                if key in info:
                    entry[key] = info[key]
            m = core.re.search(r"([0-9]+)", entry.get("version_num") or "")
            entry["major"] = int(m.group(1)) if m else entry.get("major", 0)
            entry["baseline"] = core.baseline_for(
                entry["major"], entry.get("channel", ""), CFG)
            entry["retry_verify"] = False
            entry["notes"] = "identity verified at this IP"
            log(f"{label}: identity verified; re-checking update state")
        try:
            res = core.apply_update(conn, entry, CFG)
        except Exception as exc:
            if STOP.is_set():
                entry["status"] = "pending"
                entry["notes"] = f"stopped by operator during update check: {exc}"
                log(f"{label}: stopped")
            else:
                entry["status"] = "failed"
                entry["notes"] = f"update check failed: {exc}"
                log(f"{label}: update check failed: {exc}")
            return

        entry["notes"] = "; ".join(res.get("notes", []))
        if res.get("error"):
            if STOP.is_set():
                entry["status"] = "pending"
                entry["notes"] = "stopped by operator during update check"
                log(f"{label}: stopped")
            else:
                entry["status"] = "failed"
                entry["notes"] = "; ".join(
                    x for x in (entry["notes"], res["error"]) if x)
                log(f"{label}: could not determine update state ({res['error']})")
            return
        if not res.get("install_needed"):
            entry["status"] = "completed"
            entry["notes"] = "; ".join(
                x for x in (entry["notes"], "nothing to install") if x)
            log(f"{label}: already up to date")
            return

        if STOP.is_set():
            entry["status"] = "pending"
            entry["notes"] = "stopped by operator before install"
            log(f"{label}: stopped before install")
            return
        entry["target_version"] = res.get("latest") or entry.get("baseline")
        if CFG["update"].get("method") == "npk":
            core.run_reboot(conn)
        else:
            core.run_install(conn)
        entry["status"] = "rebooting"
        entry["notes"] = (f"install issued for {entry['target_version']}; "
                          "rebooting")
        log(f"{label}: install sent -> {entry['target_version']}")
    except Exception as exc:
        if STOP.is_set():
            entry["status"] = "pending"
            entry["notes"] = f"stopped by operator: {exc}"
            log(f"{label}: stopped")
        else:
            entry["status"] = "failed"
            entry["notes"] = f"patch error: {exc}"
            log(f"{label}: patch error: {exc}")
    finally:
        if conn is not None:
            track_conn(conn, False)
            conn.close()


def confirm_reboots(entries: List[Dict[str, Any]]) -> None:
    rebooting = [e for e in entries if e.get("status") == "rebooting"]
    if not rebooting:
        return
    timeout = int(CFG["reboot"].get("offline_timeout", 240))
    log(f"Waiting for {len(rebooting)} device(s) to reboot "
        f"(up to {timeout}s)...")

    def check(entry: Dict[str, Any]) -> bool:
        deadline = time.time() + timeout
        ports = entry.get("ports") or [22, 8728]
        while time.time() < deadline:
            if STOP.is_set():
                return None
            if not any(core.port_open(entry["ip"], p, 2.0) for p in ports):
                return True
            time.sleep(2)
        return False

    with ThreadPoolExecutor(max_workers=min(32, len(rebooting))) as ex:
        results = list(ex.map(check, rebooting))
    for entry, went_down in zip(rebooting, results):
        if went_down is None:
            continue
        label = entry.get("identity") or entry["ip"]
        if went_down:
            entry["status"] = "rebooted"
            entry["notes"] = ("reboot confirmed; re-run the audit in ~10 "
                              "minutes to verify the version")
            log(f"{label}: rebooted")
        else:
            entry["status"] = "failed"
            entry["notes"] = "device never went offline after install"
            log(f"{label}: did not go offline")


def run_patch(ips: List[str], wait: bool) -> None:
    error = None
    wanted = set(ips)
    targets = [e for e in CPES if e["ip"] in wanted and e["status"] == "pending"]
    try:
        if not targets:
            raise RuntimeError("no pending devices in selection")
        set_job(done=0, total=len(targets), message="Patching devices...")
        log(f"Patching {len(targets)} device(s) as {CREDS['user']} "
            f"(max {max_parallel()} at a time)")
        done = 0
        with ThreadPoolExecutor(
                max_workers=min(max_parallel(), len(targets))) as ex:
            futures = {ex.submit(patch_device, entry): entry
                       for entry in targets}
            for future in as_completed(futures):
                entry = futures[future]
                try:
                    future.result()
                except BaseException as exc:
                    if not STOP.is_set():
                        entry["status"] = "failed"
                        entry["notes"] = f"patch worker error: {exc}"
                        log(f"{entry.get('identity') or entry['ip']}: {exc}")
                done += 1
                save_plan()
                set_job(done=done, total=len(targets),
                        message=f"Patched {done}/{len(targets)}...")
        if STOP.is_set():
            core.mark_install_sent(targets)
            log("Patch run stopped by operator")
        elif wait:
            set_job(message="Waiting for devices to go offline...")
            confirm_reboots(targets)
            if STOP.is_set():
                core.mark_install_sent(targets)
        else:
            core.mark_install_sent(targets)
            log("Install commands sent; re-run the audit in ~10 minutes to verify")
        save_plan()
        if not STOP.is_set():
            log("Patch run complete")
    except BaseException as exc:
        error = f"{type(exc).__name__}: {exc}"
        log(f"ERROR: {error}")
        log(traceback.format_exc().strip())
    finally:
        finish_job(error)


def run_firmware(ips: List[str], wait: bool) -> None:
    error = None
    wanted = set(ips)
    targets = [e for e in CPES
               if e["ip"] in wanted and e.get("fw_status") == "upgrade"
               and e.get("status") != "missing"]
    try:
        if not targets:
            raise RuntimeError("no devices with a RouterBOARD upgrade available")
        set_job(done=0, total=len(targets),
                message="Upgrading RouterBOARD firmware...")
        log(f"Upgrading RouterBOARD firmware on {len(targets)} device(s) "
            f"(max {max_parallel()} at a time)")
        opts = argparse.Namespace(wait=wait, dry_run=False)
        done = 0
        def firmware_one(entry: Dict[str, Any]) -> None:
            if STOP.is_set():
                return
            core.do_firmware_device(entry, CFG, CREDS, opts, track_conn)

        with ThreadPoolExecutor(
                max_workers=min(max_parallel(), len(targets))) as ex:
            futures = {}
            for entry in targets:
                futures[ex.submit(firmware_one, entry)] = entry
            for future in as_completed(futures):
                entry = futures[future]
                try:
                    future.result()
                except BaseException as exc:
                    if not STOP.is_set():
                        entry["fw_status"] = "failed"
                        entry["notes"] = f"firmware worker error: {exc}"
                done += 1
                save_plan()
                log(f"{entry.get('identity') or entry['ip']}: "
                    f"{entry.get('fw_status','?')} {entry.get('notes','')}")
                set_job(done=done, total=len(targets),
                        message=f"Firmware {done}/{len(targets)}...")
        if STOP.is_set():
            log("Firmware run stopped by operator")
        else:
            log("Firmware run complete")
    except BaseException as exc:
        error = f"{type(exc).__name__}: {exc}"
        log(f"ERROR: {error}")
        log(traceback.format_exc().strip())
    finally:
        finish_job(error)


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "CPEWeb/1.0"

    def log_message(self, *args) -> None:  # keep the console clean
        pass

    def authorized(self) -> bool:
        supplied = self.headers.get("X-CPE-Token", "")
        return hmac.compare_digest(supplied, getattr(self.server, "token", ""))

    def send_body(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, obj: Any, code: int = 200) -> None:
        self.send_body(code, json.dumps(obj).encode("utf-8"),
                       "application/json; charset=utf-8")

    def read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            raise ValueError("request body too large")
        raw = self.rfile.read(length) if length else b"{}"
        data = json.loads(raw.decode("utf-8") or "{}")
        if not isinstance(data, dict):
            raise ValueError("JSON object expected")
        return data

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            page = INDEX_HTML.replace("__TOKEN__", self.server.token)
            self.send_body(200, page.encode("utf-8"),
                           "text/html; charset=utf-8")
            return
        if path in ("/api/export.csv", "/api/log.txt"):
            if not self.authorized():
                self.send_json({"error": "forbidden"}, 403)
                return
            if path == "/api/export.csv":
                with LOCK:
                    entries = [dict(e) for e in CPES]
                fields = ("ip", "identity", "serial", "macs", "board",
                          "version_num", "channel", "baseline", "status",
                          "security_status", "fw_current", "fw_upgrade",
                          "fw_status", "previous_ip", "checked_at", "notes")
                buf = io.StringIO()
                writer = csv.writer(buf)
                writer.writerow(fields)
                for entry in entries:
                    writer.writerow([
                        ",".join(entry.get("macs") or []) if f == "macs"
                        else entry.get(f, "") for f in fields])
                body = buf.getvalue().encode("utf-8")
                ctype, filename = "text/csv; charset=utf-8", "cpe-plan.csv"
            else:
                with LOCK:
                    lines = list(LOGS)
                body = ("\n".join(lines) + "\n").encode("utf-8")
                ctype, filename = "text/plain; charset=utf-8", "cpe-log.txt"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition",
                             f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/state":
            if not self.authorized():
                self.send_json({"error": "forbidden"}, 403)
                return
            self.send_json(public_state())
            return
        if path == "/favicon.ico":
            self.send_body(204, b"", "image/x-icon")
            return
        self.send_json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        global CREDS
        if not self.authorized():
            self.send_json({"error": "forbidden"}, 403)
            return
        path = urlparse(self.path).path
        if path == "/api/stop":
            if not JOB["running"]:
                self.send_json({"error": "no job is running"}, 400)
                return
            STOP.set()
            set_job(message="Stopping - closing active connections...")
            log("Emergency stop requested - no new devices will be started")
            with LOCK:
                conns = list(ACTIVE_CONNS)
            for conn in conns:
                try:
                    conn.close()
                except Exception:
                    pass
            self.send_json({"ok": True})
            return
        if path == "/api/retry":
            try:
                data = self.read_json()
            except Exception as exc:
                self.send_json({"error": f"bad request: {exc}"}, 400)
                return
            ips = data.get("ips") or []
            if not isinstance(ips, list):
                self.send_json({"error": "ips must be a list"}, 400)
                return
            wanted = {str(ip) for ip in ips}
            count = 0
            with LOCK:
                for entry in CPES:
                    if entry.get("status") not in ("failed", "missing"):
                        continue
                    if wanted and entry["ip"] not in wanted:
                        continue
                    entry["status"] = "pending"
                    entry["retry_verify"] = True
                    entry["notes"] = ("retry requested; serial/MAC will be "
                                      "checked before patching")
                    count += 1
            if not count:
                self.send_json({"error": "no failed or missing devices to retry"},
                               400)
                return
            save_plan()
            log(f"Queued {count} failed/missing device(s) for a verified retry")
            self.send_json({"ok": True, "count": count})
            return
        try:
            data = self.read_json()
        except Exception as exc:
            self.send_json({"error": f"bad request: {exc}"}, 400)
            return

        if path == "/api/audit":
            subnet = str(data.get("subnet") or "").strip()
            user = str(data.get("user") or "").strip()
            password = str(data.get("password") or
                           os.environ.get("MIKROTIK_PASSWORD", ""))
            if not subnet or not user:
                self.send_json({"error": "subnet and username are required"}, 400)
                return
            if not password:
                self.send_json({"error": "password is required (or set "
                                         "MIKROTIK_PASSWORD)"}, 400)
                return
            try:
                targets = core.expand_targets(subnet)
            except BaseException as exc:
                self.send_json({"error": f"invalid network: {exc}"}, 400)
                return
            if len(targets) > 131072:
                self.send_json({"error": f"network too large ({len(targets)} "
                                         "addresses)"}, 400)
                return
            if not start_job("audit", lambda: run_audit(subnet, user, password)):
                self.send_json({"error": "another job is already running"}, 409)
                return
            self.send_json({"ok": True})
            return

        if path == "/api/credentials":
            user = str(data.get("user") or "").strip()
            password = str(data.get("password") or
                           os.environ.get("MIKROTIK_PASSWORD", ""))
            if not user or not password:
                self.send_json({"error": "username and password are required"}, 400)
                return
            CREDS = {"user": user, "password": password}
            log(f"Credentials loaded for {user} (memory only)")
            self.send_json({"ok": True})
            return

        if path == "/api/patch":
            if CREDS is None:
                self.send_json({"error": "run an audit first (credentials are "
                                         "held in memory)"}, 400)
                return
            ips = data.get("ips") or []
            if not isinstance(ips, list):
                self.send_json({"error": "ips must be a list"}, 400)
                return
            pending = {e["ip"] for e in CPES if e["status"] == "pending"}
            selected = [str(ip) for ip in ips if str(ip) in pending]
            if not selected:
                self.send_json({"error": "no pending devices in selection"}, 400)
                return
            wait = bool(data.get("wait", False))
            if not start_job("patch", lambda: run_patch(selected, wait)):
                self.send_json({"error": "another job is already running"}, 409)
                return
            self.send_json({"ok": True})
            return

        if path == "/api/firmware":
            if CREDS is None:
                self.send_json({"error": "run an audit first (credentials are "
                                         "held in memory)"}, 400)
                return
            ips = data.get("ips") or []
            if not isinstance(ips, list):
                self.send_json({"error": "ips must be a list"}, 400)
                return
            eligible = {e["ip"] for e in CPES
                        if e.get("fw_status") == "upgrade"
                        and e.get("status") != "missing"}
            selected = [str(ip) for ip in ips if str(ip) in eligible]
            if not selected:
                self.send_json({"error": "no RouterBOARD firmware upgrades "
                                         "in selection"}, 400)
                return
            wait = bool(data.get("wait", False))
            if not start_job("firmware", lambda: run_firmware(selected, wait)):
                self.send_json({"error": "another job is already running"}, 409)
                return
            self.send_json({"ok": True})
            return

        if path == "/api/skip":
            with LOCK:
                if JOB["running"]:
                    self.send_json({"error": "another job is already running"}, 409)
                    return
            ips = {str(ip) for ip in (data.get("ips") or [])}
            changed = 0
            for entry in CPES:
                if entry["ip"] in ips and entry["status"] == "pending":
                    entry["status"] = "skipped"
                    entry["notes"] = "skipped by operator"
                    changed += 1
            if changed:
                save_plan()
                log(f"Skipped {changed} device(s)")
            self.send_json({"ok": True, "changed": changed})
            return

        if path == "/api/reset":
            with LOCK:
                if JOB["running"]:
                    self.send_json({"error": "another job is already running"}, 409)
                    return
                CPES.clear()
                LOGS.clear()
                CREDS = None
                JOB.update(running=False, kind=None, done=0, total=0,
                           message="", error=None)
            self.send_json({"ok": True})
            return

        self.send_json({"error": "not found"}, 404)


def interface_ip(name: str) -> str:
    """Return the IPv4 address configured on a Linux interface."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = struct.pack("256s", name[:15].encode("utf-8"))
        raw = fcntl.ioctl(sock.fileno(), 0x8915, packed)  # SIOCGIFADDR
        return socket.inet_ntoa(raw[20:24])
    finally:
        sock.close()


def config_path(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    for name in ("config.yaml", "config.example.yaml"):
        p = PROJECT_ROOT / name
        if p.exists():
            return str(p)
    raise SystemExit("no config found: expected config.yaml or config.example.yaml")


def load_saved_plan() -> None:
    path = plan_path()
    if not path.exists():
        return
    try:
        saved = core.load_state(str(path))
        entries = saved.get("cpes") or []
        with LOCK:
            CPES.clear()
            CPES.extend(entries)
        log(f"Loaded {len(entries)} device(s) from {path}")
    except Exception as exc:
        log(f"Could not load {path}: {exc}")


def make_server(host: str, port: int,
                cfg: Optional[Dict[str, Any]] = None):
    global CFG
    if cfg is not None:
        CFG = cfg
    if CFG is None:
        CFG = core.load_config(config_path(None))
    changed = core.refresh_baselines(CFG)
    if changed:
        log("Baselines refreshed: " + ", ".join(changed))
    load_saved_plan()
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    httpd.token = secrets.token_urlsafe(24)  # type: ignore[attr-defined]
    return httpd, httpd.token  # type: ignore[attr-defined]


def main() -> int:
    ap = argparse.ArgumentParser(description="Local web UI for the CPE patcher")
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1; non-loopback needs --allow-remote)")
    ap.add_argument("--iface", default=None,
                    help="bind to this interface's IPv4 address (e.g. eth0); implies --allow-remote")
    ap.add_argument("--allow-remote", action="store_true",
                    help="permit binding to a non-loopback address (not recommended)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--config", default=None)
    ap.add_argument("--open", action="store_true", help="open a browser")
    args = ap.parse_args()

    if args.iface:
        try:
            args.host = interface_ip(args.iface)
        except OSError as exc:
            print(f"Could not resolve IPv4 address for interface {args.iface}: {exc}")
            return 1
        args.allow_remote = True
        print(f"Interface {args.iface} -> {args.host}")

    loopback = args.host in ("127.0.0.1", "localhost", "::1")
    if not loopback and not args.allow_remote:
        print("Refusing to bind beyond localhost without --allow-remote.")
        print("Prefer an SSH tunnel: ssh -L 8765:127.0.0.1:8765 user@host")
        return 2

    cfg = core.load_config(config_path(args.config))
    try:
        httpd, _token = make_server(args.host, args.port, cfg)
    except OSError as exc:
        print(f"Could not bind {args.host}:{args.port}: {exc}")
        print("Is another copy running? Try --port 8766.")
        return 1
    port = httpd.server_address[1]
    url = f"http://{args.host}:{port}/"

    print("╔════════════════════════════════════════════════════════════╗")
    print("║   MikroTik CPE Patcher - web UI                            ║")
    print("╚════════════════════════════════════════════════════════════╝")
    print(f"  {url}")
    print("  Credentials stay in memory; state goes to "
          f"{cfg['state_dir']}/plan.json")
    if not loopback:
        print("  ⚠️  WARNING: listening beyond localhost. Anyone who can reach "
              "this port can patch devices.")
    print("  Press Ctrl+C to stop.\n")

    if args.open:
        opener = threading.Timer(0.4, webbrowser.open, args=(url,))
        opener.daemon = True
        opener.start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        httpd.server_close()
    return 0


# ---------------------------------------------------------------------------
# single-page UI
# ---------------------------------------------------------------------------

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MikroTik CPE Patcher</title>
<style>
  :root {
    --bg:#f3f5f9; --card:#ffffff; --ink:#172033; --muted:#667085;
    --line:#e3e8ef; --accent:#2457e6; --accent-dark:#1b46c2;
    --danger:#d92d20; --danger-dark:#b42318; --ok:#067647;
    --warn:#b54708; --shadow:0 1px 2px rgba(16,24,40,.05),
      0 10px 30px rgba(16,24,40,.05); --radius:14px;
  }
  * { box-sizing:border-box; }
  body {
    margin:0; color:var(--ink); background:
      radial-gradient(1100px 520px at 8% -10%, #e7efff 0, transparent 60%),
      radial-gradient(900px 480px at 100% 0, #eef7f2 0, transparent 55%),
      var(--bg);
    font:14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
      Helvetica, Arial, sans-serif;
  }
  .wrap { max-width:1240px; margin:0 auto; padding:28px 20px 48px; }
  .top { display:flex; align-items:center; justify-content:space-between;
    gap:16px; margin-bottom:22px; flex-wrap:wrap; }
  .brand { display:flex; align-items:center; gap:14px; }
  .logo { width:46px; height:46px; border-radius:13px; display:grid;
    place-items:center; color:#fff; font-weight:800; letter-spacing:.02em;
    background:linear-gradient(135deg,#2457e6,#5b8cff);
    box-shadow:0 8px 20px rgba(36,87,230,.28); }
  h1 { font-size:21px; margin:0; letter-spacing:-.01em; }
  .top p { margin:2px 0 0; color:var(--muted); font-size:13px; }
  .local { font-size:12px; color:#1d4ed8; background:#e8f0ff;
    border:1px solid #cddcff; padding:5px 10px; border-radius:999px;
    font-weight:600; }
  .card { background:var(--card); border:1px solid var(--line);
    border-radius:var(--radius); box-shadow:var(--shadow);
    padding:20px; margin-bottom:18px; }
  .audit-form { display:grid; align-items:end; gap:14px;
    grid-template-columns: 1.5fr 1fr 1fr auto; }
  .field { display:flex; flex-direction:column; gap:6px; min-width:0; }
  label { font-size:12px; font-weight:700; color:#344054;
    text-transform:uppercase; letter-spacing:.04em; }
  input { width:100%; padding:10px 12px; border:1px solid #cfd6e4;
    border-radius:10px; font:inherit; color:var(--ink); background:#fff;
    outline:none; transition:border-color .15s, box-shadow .15s; }
  input:focus { border-color:var(--accent);
    box-shadow:0 0 0 3px rgba(36,87,230,.14); }
  .hint { color:var(--muted); font-size:12px; margin:12px 0 0; }
  .creds-card { display:flex; align-items:center; justify-content:space-between;
    gap:14px; flex-wrap:wrap; background:#fffaf0; border-color:#f1d8a6; }
  .creds-form { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .creds-form input { width:180px; }
  .btn { border:1px solid transparent; border-radius:10px; padding:10px 14px;
    font:inherit; font-weight:650; cursor:pointer; background:#fff;
    color:#344054; transition:transform .05s, background .15s, opacity .15s;
    white-space:nowrap; }
  .btn:active { transform:translateY(1px); }
  .btn:disabled { opacity:.45; cursor:not-allowed; }
  .btn.primary { background:var(--accent); color:#fff;
    box-shadow:0 4px 12px rgba(36,87,230,.22); }
  .btn.primary:hover:not(:disabled) { background:var(--accent-dark); }
  .btn.ghost { border-color:#cfd6e4; background:#fff; }
  .btn.ghost:hover:not(:disabled) { background:#f7f9fc; }
  .btn.danger { background:var(--danger); color:#fff; }
  .btn.danger:hover:not(:disabled) { background:var(--danger-dark); }
  .progress-card { padding:16px 20px; }
  .progress-head { display:flex; justify-content:space-between; gap:12px;
    font-size:13px; color:#344054; margin-bottom:9px; }
  .track { height:9px; background:#e9edf5; border-radius:999px;
    overflow:hidden; }
  #bar { height:100%; width:0; border-radius:999px;
    background:linear-gradient(90deg,#2457e6,#5b8cff);
    transition:width .25s ease; }
  #bar.indeterminate { width:38% !important; animation:slide 1.15s ease-in-out
    infinite; }
  @keyframes slide { 0% { margin-left:-38%; } 100% { margin-left:100%; } }
  .results-head { display:flex; justify-content:space-between; align-items:flex-start;
    gap:16px; flex-wrap:wrap; }
  h2 { margin:0; font-size:17px; }
  .sub { margin:3px 0 0; color:var(--muted); font-size:12px; }
  .chips { display:flex; flex-wrap:wrap; gap:7px; }
  .chip { display:inline-flex; align-items:baseline; gap:6px;
    background:#f5f7fb; border:1px solid var(--line); border-radius:999px;
    padding:4px 10px; font-size:11px; color:var(--muted); }
  .chip b { font-size:13px; color:var(--ink); }
  button.chip { font:inherit; cursor:pointer; }
  .chip:hover { border-color:#b9c6e6; background:#eef3fb; }
  .chip.active { border-color:var(--accent); background:#eaf0ff;
    box-shadow:0 0 0 2px rgba(36,87,230,.12); }
  .chip.active b { color:var(--accent-dark); }
  .chip:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
  .chip.hot { background:#fff4f3; border-color:#ffd4d0; }
  .chip.hot b { color:var(--danger); }
  .chip.warm { background:#fff8eb; border-color:#ffe3b8; }
  .chip.warm b { color:var(--warn); }
  .chip.good { background:#ecf8f1; border-color:#c9ecda; }
  .chip.good b { color:var(--ok); }
  .toolbar { display:flex; gap:9px; flex-wrap:wrap; margin:16px 0 12px;
    align-items:center; }
  .search-input { width:240px; padding:9px 12px; }
  .table-wrap { overflow:auto; border:1px solid var(--line);
    border-radius:11px; max-height:58vh; }
  table { width:100%; border-collapse:separate; border-spacing:0;
    min-width:900px; }
  th { position:sticky; top:0; z-index:1; background:#f8fafc;
    text-align:left; font-size:11px; letter-spacing:.05em;
    text-transform:uppercase; color:#667085; padding:10px 12px;
    border-bottom:1px solid var(--line); white-space:nowrap; }
  td { padding:11px 12px; border-bottom:1px solid #eef1f6;
    vertical-align:top; }
  tbody tr:hover { background:#fbfcff; }
  tbody tr:last-child td { border-bottom:0; }
  .check { width:34px; text-align:center; }
  input[type=checkbox] { width:16px; height:16px; accent-color:var(--accent);
    cursor:pointer; }
  .mono { font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size:12.5px; white-space:nowrap; }
  .host { font-weight:650; }
  .host .sub { font-weight:400; font-size:11px; margin-top:1px; }
  .notes { color:#475467; font-size:12px; min-width:210px; }
  .empty { text-align:center; color:var(--muted); padding:38px 12px; }
  .pill { display:inline-flex; align-items:center; padding:2px 8px;
    border-radius:999px; font-size:10.5px; font-weight:750;
    text-transform:uppercase; letter-spacing:.04em; white-space:nowrap; }
  .pill.pending { background:#fff6e5; color:#b54708; }
  .pill.completed { background:#e7f6ec; color:#067647; }
  .pill.skipped { background:#f2f4f7; color:#475467; }
  .pill.failed { background:#fee4e2; color:#b42318; }
  .pill.missing { background:#f2f4f7; color:#667085; border:1px dashed #cfd6e4; }
  .pill.rebooting, .pill.rebooted, .pill.patching, .pill.sent {
    background:#e8f0ff; color:#1d4ed8; }
  .sec { display:inline-flex; align-items:center; gap:5px; font-size:12px;
    font-weight:650; white-space:nowrap; }
  .sec::before { content:""; width:7px; height:7px; border-radius:50%;
    background:currentColor; }
  .sec.vulnerable { color:var(--danger); }
  .sec.eol { color:var(--warn); }
  .sec.patched { color:var(--ok); }
  .sec.unknown { color:#98a2b3; }
  details summary { cursor:pointer; font-weight:650; color:#344054; }
  pre { margin:12px 0 0; background:#0f172a; color:#d7e5ff;
    border-radius:10px; padding:14px; max-height:260px; overflow:auto;
    font:12px/1.55 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    white-space:pre-wrap; }
  footer { color:#98a2b3; font-size:11.5px; text-align:center;
    margin-top:24px; }
  .hidden { display:none !important; }
  .toast { position:fixed; left:50%; bottom:22px; transform:translateX(-50%);
    background:#172033; color:#fff; padding:11px 16px; border-radius:10px;
    font-size:13px; box-shadow:0 10px 30px rgba(16,24,40,.25);
    max-width:min(680px, calc(100vw - 32px)); z-index:10; }
  .toast.err { background:#b42318; }
  @media (max-width: 820px) {
    .audit-form { grid-template-columns:1fr; }
    .card { padding:16px; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="logo">MT</div>
      <div>
        <h1>MikroTik CPE Patcher</h1>
        <p>Scan, audit and patch RouterOS CPEs from your browser.</p>
      </div>
    </div>
    <span class="local">localhost only</span>
  </header>

  <section class="card">
    <form id="audit-form" class="audit-form">
      <div class="field">
        <label for="subnet">Network</label>
        <input id="subnet" name="subnet" placeholder="192.168.1.0/24"
               autocomplete="off" spellcheck="false" required>
      </div>
      <div class="field">
        <label for="user">Username</label>
        <input id="user" name="user" placeholder="admin"
               autocomplete="username" required>
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" name="password" type="password"
               autocomplete="current-password" required>
      </div>
      <button id="audit-btn" class="btn primary" type="submit">Scan &amp; audit</button>
    </form>
    <p class="hint">Read-only until you explicitly patch. Credentials stay in
      memory and are never written to disk. Use a read-only account for audits;
      patching needs a <strong>write/full</strong> account (the credentials
      below can be switched with <strong>Unlock patching</strong>).</p>
  </section>

  <section id="creds-card" class="card creds-card hidden">
    <div>
      <strong>Results loaded from disk.</strong>
      <div class="hint" style="margin:2px 0 0">Enter an admin
        (<strong>write/full</strong>) account to enable patching without
        rescanning. Read-only accounts can audit but cannot install updates.</div>
    </div>
    <div class="creds-form">
      <input id="cred-user" placeholder="Username" autocomplete="username">
      <input id="cred-pass" type="password" placeholder="Password"
             autocomplete="current-password">
      <button id="cred-btn" class="btn primary" type="button">Unlock patching</button>
    </div>
  </section>

  <section id="progress-card" class="card progress-card hidden">
    <div class="progress-head">
      <span id="progress-text">Working...</span>
      <span id="progress-count" class="mono"></span>
    </div>
    <div class="track"><div id="bar"></div></div>
  </section>

  <section class="card">
    <div class="results-head">
      <div>
        <h2>Devices</h2>
        <p class="sub" id="targets">Targets load from config.yaml.</p>
        <p class="sub" id="filter-note"></p>
      </div>
      <div class="chips" id="chips"></div>
    </div>
    <div class="toolbar">
      <input id="search" class="search-input" type="search"
             placeholder="Search device, IP or board…" aria-label="Search devices">
      <button id="select-pending" class="btn ghost" type="button">Select pending</button>
      <button id="select-visible" class="btn ghost" type="button">Select visible</button>
      <button id="select-fw" class="btn ghost" type="button">Select firmware</button>
      <button id="retry-btn" class="btn ghost" type="button">Retry failed</button>
      <button id="csv-btn" class="btn ghost" type="button">Export CSV</button>
      <button id="log-btn" class="btn ghost" type="button">Download log</button>
      <button id="refresh-btn" class="btn ghost" type="button">Refresh</button>
      <button id="skip-btn" class="btn ghost" type="button">Skip selected</button>
      <button id="patch-btn" class="btn danger" type="button">Patch selected</button>
      <button id="fw-btn" class="btn ghost" type="button">Upgrade firmware</button>
      <button id="stop-btn" class="btn danger" type="button" disabled>Emergency stop</button>
      <button id="reset-btn" class="btn ghost" type="button">Clear results</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th class="check"></th><th>Status</th><th>Device</th><th>IP</th>
            <th>Current</th><th>Baseline</th><th>RouterBOARD</th>
          </tr>
        </thead>
        <tbody id="rows">
          <tr><td colspan="7" class="empty">No devices yet. Enter a network
            and run an audit.</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <details id="log-box">
      <summary>Activity log <span id="log-count" class="sub"></span></summary>
      <pre id="log"></pre>
    </details>
  </section>

  <footer>Runs locally. Baselines come from config.yaml. No credentials are
    stored on disk.</footer>
</div>
<div id="toast" class="toast hidden"></div>

<script>
const TOKEN = "__TOKEN__";
const $ = (id) => document.getElementById(id);
let state = { cpes: [], job: {}, logs: [], baselines: {}, has_creds: false };
let selected = new Set();
let activeFilter = "all";
let searchText = "";
const FILTER_LABELS = {
  all: "all devices", pending: "need update", vulnerable: "vulnerable",
  completed: "at baseline", skipped: "skipped",
  failed: "failed", missing: "missing", verify: "awaiting verify",
  firmware: "RouterBOARD firmware"
};
let pollTimer = null;
let toastTimer = null;

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[ch]));
}

function toast(message, isError = false) {
  const el = $("toast");
  el.textContent = message;
  el.className = "toast" + (isError ? " err" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 6000);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      "X-CPE-Token": TOKEN,
      ...(options.headers || {})
    }
  });
  let data = {};
  try { data = await res.json(); } catch (_) {}
  if (res.status === 403) {
    const err = new Error("Session expired after a service restart \u2014 reload this page.");
    err.status = 403;
    throw err;
  }
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function timeAgo(iso) {
  if (!iso) return "unknown";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const secs = Math.max(0, (Date.now() - t) / 1000);
  if (secs < 60) return "just now";
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

function statusPill(status) {
  const allowed = ["pending","completed","skipped","failed","rebooting",
                   "rebooted","patching","sent","missing"];
  const cls = allowed.includes(status) ? status : "skipped";
  return `<span class="pill ${cls}">${esc(status || "?")}</span>`;
}

function chip(label, value, cls = "", filter = "all") {
  const active = activeFilter === filter ? " active" : "";
  return `<button type="button" class="chip ${cls}${active}"
    data-filter="${filter}"><b>${value}</b>${label}</button>`;
}

function matchesSearch(cpe) {
  if (!searchText) return true;
  const hay = [cpe.identity, cpe.ip, cpe.previous_ip, cpe.serial,
               (cpe.macs || []).join(" "), cpe.board, cpe.version_num,
               cpe.version, cpe.channel, cpe.fw_current, cpe.fw_upgrade]
    .join(" ").toLowerCase();
  return hay.includes(searchText);
}

function filteredCpes(cpes) {
  cpes = cpes.filter(matchesSearch);
  switch (activeFilter) {
    case "pending": return cpes.filter((c) => c.status === "pending");
    case "vulnerable": return cpes.filter((c) => c.security_status === "vulnerable");
    case "completed": return cpes.filter((c) => c.status === "completed");
    case "skipped": return cpes.filter((c) => c.status === "skipped");
    case "failed": return cpes.filter((c) => c.status === "failed");
    case "verify": return cpes.filter((c) =>
      ["sent", "rebooting", "rebooted"].includes(c.status));
    case "firmware": return cpes.filter((c) =>
      c.fw_status === "upgrade" && c.status !== "missing");
    case "missing": return cpes.filter((c) => c.status === "missing");
    default: return cpes;
  }
}

function setFilter(filter) {
  activeFilter = FILTER_LABELS[filter] ? filter : "all";
  selected.clear();
  try {
    history.replaceState(null, "",
      activeFilter === "all" ? location.pathname : "#" + activeFilter);
  } catch (_) {}
  render();
}

function row(cpe) {
  const canSelect = cpe.status === "pending" ||
    (cpe.fw_status === "upgrade" && cpe.status !== "missing");
  let fw = "—";
  if (cpe.fw_current) {
    fw = cpe.fw_current;
    if (cpe.fw_status === "upgrade" && cpe.fw_upgrade)
      fw += ` → ${cpe.fw_upgrade}`;
    if (cpe.fw_status === "sent") fw += " (rebooting)";
  } else if (cpe.fw_present === false) {
    fw = "none";
  }
  const fwBit = cpe.fw_status === "upgrade"
    ? `<div class="sub" style="color:#b54708;font-weight:600">update ready</div>` : "";
  return `<tr>
    <td class="check"><input type="checkbox" data-ip="${esc(cpe.ip)}"
        ${selected.has(cpe.ip) ? "checked" : ""}
        ${canSelect ? "" : "disabled"}></td>
    <td title="${esc(cpe.notes || "")}">${statusPill(cpe.status)}</td>
    <td><div class="host">${esc(cpe.identity || "-")}</div>
        <div class="sub">${esc(cpe.board || "")}</div></td>
    <td class="mono" title="last checked ${esc(cpe.checked_at || "unknown")} (${esc(timeAgo(cpe.checked_at))})">${esc(cpe.ip)}${cpe.ip_changed && cpe.previous_ip
        ? `<div class="sub">was ${esc(cpe.previous_ip)}</div>` : ""}</td>
    <td class="mono">${esc(cpe.version_num || cpe.version || "?")}</td>
    <td class="mono">${esc(cpe.baseline || "-")}</td>
    <td class="mono">${esc(fw)}${fwBit}</td>
  </tr>`;
}

function render() {
  const cpes = state.cpes || [];
  const job = state.job || {};
  const pending = cpes.filter((c) => c.status === "pending");
  const visible = filteredCpes(cpes);
  const visiblePending = visible.filter((c) => c.status === "pending");

  for (const ip of Array.from(selected)) {
    if (!cpes.some((c) => c.ip === ip && (c.status === "pending" ||
        (c.fw_status === "upgrade" && c.status !== "missing")))) selected.delete(ip);
  }

  const count = (fn) => cpes.filter(fn).length;
  const awaiting = count((c) =>
    ["sent", "rebooting", "rebooted"].includes(c.status));
  $("chips").innerHTML = [
    chip("total", cpes.length, "", "all"),
    chip("need update", pending.length, pending.length ? "warm" : "", "pending"),
    chip("vulnerable", count((c) => c.security_status === "vulnerable"),
         count((c) => c.security_status === "vulnerable") ? "hot" : "",
         "vulnerable"),
    chip("awaiting verify", awaiting, awaiting ? "warm" : "", "verify"),
    chip("firmware", count((c) =>
         c.fw_status === "upgrade" && c.status !== "missing"),
         count((c) => c.fw_status === "upgrade" && c.status !== "missing")
           ? "warm" : "", "firmware"),
    chip("at baseline", count((c) => c.status === "completed"), "good", "completed"),
    chip("skipped", count((c) => c.status === "skipped"), "", "skipped"),
    chip("failed", count((c) => c.status === "failed"),
         count((c) => c.status === "failed") ? "hot" : "", "failed"),
    chip("missing", count((c) => c.status === "missing"),
         count((c) => c.status === "missing") ? "warm" : "", "missing")
  ].join("");

  const b = state.baselines || {};
  $("targets").textContent = b.v7
    ? `Baselines: v7 stable ${b.v7} · v7 long-term ${b.v7_longterm} · v6 ${b.v6}`
    : "Baselines load from config.yaml.";

  let note = "";
  if (cpes.length) {
    note = activeFilter === "all"
      ? `Showing all ${cpes.length} device(s)`
      : `Showing ${visible.length} of ${cpes.length} · ${FILTER_LABELS[activeFilter]}`;
    if (searchText) note += ` · matching “${searchText}”`;
  }
  $("filter-note").textContent = note;
  $("rows").innerHTML = visible.length
    ? visible.map(row).join("")
    : `<tr><td colspan="7" class="empty">${cpes.length
        ? "No devices match this filter."
        : "No devices yet. Enter a network and run an audit."}</td></tr>`;

  const running = !!job.running;
  const total = Number(job.total || 0);
  const done = Number(job.done || 0);
  $("progress-card").classList.toggle(
    "hidden", !running && !job.error && !job.kind);
  $("progress-text").textContent = job.message || (running ? "Working..." : "");
  $("progress-count").textContent = total ? `${done}/${total}` : "";
  const bar = $("bar");
  if (running && !total) {
    bar.classList.add("indeterminate");
    bar.style.width = "";
  } else {
    bar.classList.remove("indeterminate");
    bar.style.width = total
      ? `${Math.min(100, Math.round(done * 100 / total))}%`
      : (job.error ? "0%" : "100%");
  }

  $("creds-card").classList.toggle(
    "hidden", running || cpes.length === 0 || !!state.has_creds);
  if (!$("cred-user").value && $("user").value) {
    $("cred-user").value = $("user").value.trim();
  }

  $("audit-btn").disabled = running;
  $("audit-btn").textContent = running && job.kind === "audit"
    ? "Working..." : "Scan & audit";
  const selectedPending = Array.from(selected).filter((ip) =>
    cpes.some((c) => c.ip === ip && c.status === "pending"));
  const selectedFw = Array.from(selected).filter((ip) =>
    cpes.some((c) => c.ip === ip && c.fw_status === "upgrade" &&
                       c.status !== "missing"));
  $("patch-btn").disabled = running || selectedPending.length === 0 || !state.has_creds;
  $("patch-btn").title = state.has_creds ? "" : "Unlock patching with credentials first";
  $("patch-btn").textContent = `Patch selected (${selectedPending.length})`;
  $("fw-btn").disabled = running || selectedFw.length === 0 || !state.has_creds;
  $("fw-btn").title = state.has_creds
    ? "Flash the RouterBOARD firmware bundled with the running RouterOS"
    : "Unlock patching with credentials first";
  $("fw-btn").textContent = `Upgrade firmware (${selectedFw.length})`;
  $("skip-btn").disabled = running || selected.size === 0;
  $("reset-btn").disabled = running || cpes.length === 0;
  $("stop-btn").disabled = !running;
  $("stop-btn").textContent = running ? "Emergency stop" : "Stopped";
  $("select-pending").disabled = running || visiblePending.length === 0;
  $("select-visible").disabled = running || visible.length === 0;
  const fwEligible = cpes.filter((c) =>
    c.fw_status === "upgrade" && c.status !== "missing");
  $("select-fw").disabled = running || fwEligible.length === 0;
  const retryable = cpes.filter((c) =>
    ["failed", "missing"].includes(c.status));
  $("retry-btn").disabled = running || retryable.length === 0;
  $("retry-btn").textContent = `Retry failed/missing (${retryable.length})`;
  $("refresh-btn").disabled = running;

  $("log").textContent = (state.logs || []).join("\n");
  $("log-count").textContent = (state.logs || []).length
    ? `(${(state.logs || []).length} lines)` : "";
  if (job.error) $("log-box").open = true;
}

async function refresh() {
  try {
    state = await api("/api/state");
    sessionStorage.removeItem("cpe_token_expired");
    render();
  } catch (err) {
    if (err.status === 403) {
      // The per-run token changes when the service restarts. Reload once to
      // pick up the new one; if it still fails, stop instead of looping.
      if (!sessionStorage.getItem("cpe_token_expired")) {
        sessionStorage.setItem("cpe_token_expired", "1");
        location.reload();
        return;
      }
      toast("Session token is invalid. Hard-reload this page (Ctrl+Shift+R).", true);
      return;
    }
    toast(err.message, true);
  }
}

async function poll() {
  clearTimeout(pollTimer);
  await refresh();
  if (state.job && state.job.running) {
    pollTimer = setTimeout(poll, 1000);
  }
}

document.addEventListener("keydown", (ev) => {
  const tag = (document.activeElement || {}).tagName;
  if (ev.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
    ev.preventDefault();
    $("search").focus();
    $("search").select();
  } else if (ev.key === "Escape" && document.activeElement === $("search")) {
    $("search").value = "";
    searchText = "";
    render();
    $("search").blur();
  }
});

$("search").addEventListener("input", (ev) => {
  searchText = ev.target.value.trim().toLowerCase();
  render();
});

$("rows").addEventListener("change", (ev) => {
  const box = ev.target;
  if (!(box instanceof HTMLInputElement) || box.type !== "checkbox") return;
  if (box.checked) selected.add(box.dataset.ip);
  else selected.delete(box.dataset.ip);
  render();
});

$("chips").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button[data-filter]");
  if (!btn) return;
  const filter = btn.dataset.filter;
  setFilter(activeFilter === filter ? "all" : filter);
});

$("select-pending").addEventListener("click", () => {
  filteredCpes(state.cpes || []).filter((c) => c.status === "pending")
    .forEach((c) => selected.add(c.ip));
  render();
});

$("select-visible").addEventListener("click", () => {
  filteredCpes(state.cpes).forEach((c) => {
    if (c.status === "pending" ||
        (c.fw_status === "upgrade" && c.status !== "missing"))
      selected.add(c.ip);
  });
  render();
});

$("select-fw").addEventListener("click", () => {
  state.cpes.forEach((c) => {
    if (c.fw_status === "upgrade" && c.status !== "missing")
      selected.add(c.ip);
  });
  render();
});

$("retry-btn").addEventListener("click", async () => {
  const ips = state.cpes
    .filter((c) => ["failed", "missing"].includes(c.status))
    .map((c) => c.ip);
  if (ips.length === 0) return;
  if (!confirm(`Re-check ${ips.length} failed/missing device(s)?\n\n` +
      "Missing devices are only patched if their serial/MAC still matches " +
      "the old record at that IP.")) return;
  try {
    const res = await api("/api/retry", {
      method: "POST", body: JSON.stringify({ ips })
    });
    selected.clear();
    await refresh();
    setFilter("pending");
    toast(`${res.count} device(s) moved to pending - select and patch.`);
  } catch (err) {
    toast(err.message, true);
  }
});

async function downloadFile(path, filename) {
  const res = await fetch(path, { headers: { "X-CPE-Token": TOKEN } });
  if (!res.ok) throw new Error("download failed (HTTP " + res.status + ")");
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

$("csv-btn").addEventListener("click", async () => {
  try {
    const stamp = new Date().toISOString().slice(0, 10);
    await downloadFile("/api/export.csv", `cpe-plan-${stamp}.csv`);
  } catch (err) { toast(err.message, true); }
});

$("log-btn").addEventListener("click", async () => {
  try {
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    await downloadFile("/api/log.txt", `cpe-log-${stamp}.txt`);
  } catch (err) { toast(err.message, true); }
});

$("refresh-btn").addEventListener("click", () => refresh());

$("audit-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const subnet = $("subnet").value.trim();
  const user = $("user").value.trim();
  const password = $("password").value;
  if (!subnet || !user || !password) {
    toast("Network, username and password are required.", true);
    return;
  }
  if ((state.cpes || []).length > 0 &&
      !confirm(`This audit replaces the current ${state.cpes.length} device(s) ` +
               `with a new scan of ${subnet}. Continue?`)) {
    return;
  }
  localStorage.setItem("cpe_form", JSON.stringify({ subnet, user }));
  $("audit-btn").disabled = true;
  $("audit-btn").textContent = "Starting...";
  try {
    await api("/api/audit", {
      method: "POST",
      body: JSON.stringify({ subnet, user, password })
    });
    $("password").value = "";
    selected.clear();
    activeFilter = "all";
    try { history.replaceState(null, "", location.pathname); } catch (_) {}
    poll();
  } catch (err) {
    toast(err.message, true);
    $("audit-btn").disabled = false;
    $("audit-btn").textContent = "Scan & audit";
  }
});

$("patch-btn").addEventListener("click", async () => {
  const ips = Array.from(selected).filter((ip) =>
    state.cpes.some((c) => c.ip === ip && c.status === "pending"));
  if (ips.length === 0) return;
  const ok = confirm(
    `Patch ${ips.length} device(s)?\n\n` +
    "Each device will install an update and reboot. This cannot be undone " +
    "from here.");
  if (!ok) return;
  try {
    await api("/api/patch", {
      method: "POST",
      body: JSON.stringify({ ips })
    });
    selected.clear();
    poll();
  } catch (err) {
    toast(err.message, true);
  }
});

$("stop-btn").addEventListener("click", async () => {
  if (!confirm("Stop the current run?\n\nNo new devices will be started. " +
               "Devices that already received an install will still reboot."))
    return;
  try {
    await api("/api/stop", { method: "POST", body: "{}" });
    toast("Stopping after the in-flight devices finish...");
    poll();
  } catch (err) {
    toast(err.message, true);
  }
});

$("fw-btn").addEventListener("click", async () => {
  const ips = Array.from(selected).filter((ip) =>
    state.cpes.some((c) => c.ip === ip && c.fw_status === "upgrade" &&
                            c.status !== "missing"));
  if (ips.length === 0) return;
  const ok = confirm(
    `Upgrade RouterBOARD firmware on ${ips.length} device(s)?\n\n` +
    "The board flashes the firmware bundled with the running RouterOS, then " +
    "reboots. Do this only after the RouterOS upgrade has rebooted.");
  if (!ok) return;
  try {
    await api("/api/firmware", {
      method: "POST",
      body: JSON.stringify({ ips })
    });
    selected.clear();
    poll();
  } catch (err) {
    toast(err.message, true);
  }
});

$("cred-btn").addEventListener("click", async () => {
  const user = $("cred-user").value.trim();
  const password = $("cred-pass").value;
  if (!user || !password) {
    toast("Username and password are required.", true);
    return;
  }
  try {
    await api("/api/credentials", {
      method: "POST",
      body: JSON.stringify({ user, password })
    });
    $("cred-pass").value = "";
    toast("Patching unlocked.");
    await refresh();
  } catch (err) {
    toast(err.message, true);
  }
});

$("skip-btn").addEventListener("click", async () => {
  if (selected.size === 0) return;
  if (!confirm(`Mark ${selected.size} device(s) as skipped?`)) return;
  try {
    await api("/api/skip", {
      method: "POST",
      body: JSON.stringify({ ips: Array.from(selected) })
    });
    selected.clear();
    await refresh();
  } catch (err) {
    toast(err.message, true);
  }
});

$("reset-btn").addEventListener("click", async () => {
  if (!confirm("Clear results and forget the in-memory credentials?")) return;
  try {
    await api("/api/reset", { method: "POST", body: "{}" });
    selected.clear();
    activeFilter = "all";
    try { history.replaceState(null, "", location.pathname); } catch (_) {}
    await refresh();
  } catch (err) {
    toast(err.message, true);
  }
});

(function boot() {
  const hash = (location.hash || "").replace(/^#/, "");
  if (FILTER_LABELS[hash]) activeFilter = hash;
  try {
    const saved = JSON.parse(localStorage.getItem("cpe_form") || "{}");
    if (saved.subnet) $("subnet").value = saved.subnet;
    if (saved.user) {
      $("user").value = saved.user;
      $("cred-user").value = saved.user;
    }
  } catch (_) {}
  refresh().then(() => {
    if (state.job && state.job.running) poll();
  });
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    sys.exit(main())
