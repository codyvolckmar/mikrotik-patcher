#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mikro-cpe-patch — monthly scanner + patcher for a fleet of MikroTik CPEs.

Pipeline:  scan  ->  plan  ->  patch (interactive per-device approval)  ->  reboot
           ->  next scan/plan cycle verifies (public IPs change on reboot)

  scan      : probe a subnet / IP range for RouterOS devices (SSH / Winbox / API ports)
  plan      : log in, read identity + OS version, compute the gap to the chosen baseline
              (one baseline per major: v6 and v7), and stage the exact update commands
  patch     : show candidates one at a time — hostname and current version — approve each,
              run the upgrade and reboot the device. Verification happens on the
              next scan/plan cycle: because public IPs often change on reboot, a
              fresh scan is the source of truth and devices gradually show up at
              baseline.
  report    : status table / JSON of the last plan
  inventory : export candidates as an Ansible inventory for community.routeros

Dependencies: python3, paramiko, routeros_api, PyYAML

Monthly automation: the scan step is safe to run headless from a systemd timer /
cron. plan and patch stay interactive so a human approves every single device.

Version pinning strategy:
  * RouterOS 7 (>= ~7.15): the updater supports ``set version=X`` -> exact baseline.
  * RouterOS 6: no version pin in the updater, it goes to the latest v6 stable
    (6.49.24 is the current v6 legacy release -> the usual baseline). For exact pinning use
    --update-method npk which downloads the official .npk and uploads it via SFTP.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import datetime
import getpass
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None

try:
    import paramiko  # type: ignore
except Exception:  # pragma: no cover
    paramiko = None

import logging as _logging

if paramiko is not None:
    # quiet: failed SSH banners / auth are recorded per-device, not logged as tracebacks
    _logging.getLogger("paramiko").setLevel(_logging.CRITICAL)
    _logging.getLogger("routeros_api").setLevel(_logging.CRITICAL)

try:
    import routeros_api  # type: ignore
except Exception:  # pragma: no cover
    routeros_api = None

VERSION = "1.0.0"
DEFAULT_V6 = "6.49.24"   # latest v6 legacy release
DEFAULT_V7 = "7.25.3"    # current v7 STABLE baseline (contains the 7.24.2 security fix)
DEFAULT_V7_LT = "7.24.8" # current v7 LONG-TERM baseline (contains the 7.23.4 security fix)
DEFAULT_V7_FIX = "7.24.2"    # first stable release containing the known CVE fixes
DEFAULT_V7_LT_FIX = "7.23.4" # first long-term release containing the known CVE fixes
DEFAULT_PORTS = [22, 8291, 8728, 8729]
STATUS_ACTIVE = ("pending", "patching", "rebooting")

# ----------------------------------------------------------------------------
# small helpers
# ----------------------------------------------------------------------------

def parse_version(s: str) -> Tuple[int, ...]:
    """'7.16.2 (stable)' -> (7, 16, 2)"""
    m = re.search(r"([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?", str(s or ""))
    if not m:
        return ()
    return tuple(int(x or 0) for x in m.groups())


def version_compare(a: str, b: str) -> int:
    A, B = parse_version(a), parse_version(b)
    a_p = A + (0,) * (3 - len(A))
    b_p = B + (0,) * (3 - len(B))
    return (a_p > b_p) - (a_p < b_p)


def parse_kv(text: str, key: str) -> Optional[str]:
    """grab 'key: value' from RouterOS print output (handles quotes)."""
    m = re.search(r"(?im)^\s*" + re.escape(key) + r":\s*\"?(.*?)\"?\s*$", text or "")
    return m.group(1).strip() if m else None


_MAC_RE = re.compile(
    r"mac-address[=:]\s*\"?([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\"?", re.I
)

_UPDATE_RE = [
    # RouterOS prints "latest-version: 7.25.3" (hyphen), older builds may use a space.
    re.compile(r"latest[- ]version:\s*([0-9]+(?:\.[0-9]+)+)", re.I),
    re.compile(r"version\s+([0-9]+(?:\.[0-9]+)+)\s+is\s+available", re.I),
    re.compile(r"([0-9]+(?:\.[0-9]+)+)\s+is\s+available", re.I),
]


def parse_update_latest(text: str) -> Optional[str]:
    for rx in _UPDATE_RE:
        m = rx.search(text or "")
        if m:
            return m.group(1)
    return None


def port_open(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_ports(ip: str, ports: List[int], timeout: float) -> List[int]:
    return [p for p in ports if port_open(ip, p, timeout)]


def ssh_banner(ip: str, timeout: float) -> Optional[str]:
    try:
        s = socket.create_connection((ip, 22), timeout=timeout)
        s.settimeout(timeout)
        data = b""
        deadline = time.time() + timeout
        while time.time() < deadline and len(data) < 256:
            try:
                chunk = s.recv(256)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if b"\n" in data:
                break
        s.close()
        return data.decode("utf-8", "replace").strip().split("\n")[0]
    except OSError:
        return None


# ----------------------------------------------------------------------------
# config / state
# ----------------------------------------------------------------------------

DEFAULT_CONFIG: Dict[str, Any] = {
    "credentials": {"username": None, "password_env": "MIKROTIK_PASSWORD"},
    "baselines": {"v6": DEFAULT_V6, "v7": DEFAULT_V7, "v7_longterm": DEFAULT_V7_LT,
                  "auto_refresh": True, "cache_ttl": 6 * 60 * 60},
    "security": {"v7_stable_fixed": DEFAULT_V7_FIX,
                 "v7_longterm_fixed": DEFAULT_V7_LT_FIX},
    "scan": {"subnet": None, "ports": DEFAULT_PORTS, "threads": 128, "timeout": 0.7},
    "update": {"method": "auto", "channel": "stable",
               "preserve_channel": True, "pin_baseline": False,
               "routerboard": True, "max_parallel": 5,
               "check_timeout": 240, "npk_cache": "./npk-cache"},
    "reboot": {"offline_timeout": 240},
    "state_dir": "./state",
}


def merge_dict(base: Dict, override: Dict) -> Dict:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge_dict(out[k], v)
        else:
            # Copy nested containers so callers cannot mutate DEFAULT_CONFIG.
            out[k] = copy.deepcopy(v)
    return out


def load_config(path: Optional[str]) -> Dict:
    cfg = merge_dict({}, DEFAULT_CONFIG)
    if path:
        p = Path(path)
        if not p.exists():
            raise SystemExit(f"config not found: {path}")
        if yaml is None:
            raise SystemExit("PyYAML missing: pip install -r requirements.txt")
        cfg = merge_dict(cfg, yaml.safe_load(p.read_text()) or {})
    return cfg


def load_state(path: str) -> Dict:
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"state file not found: {path}")
    return json.loads(p.read_text())


def save_state(state: Dict, path: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    os.replace(tmp, p)


def acquire_lock(path: str):
    import fcntl

    f = open(path, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit(f"another patch run holds the lock: {path}")
    return f


# ----------------------------------------------------------------------------
# transports
# ----------------------------------------------------------------------------

class SSHTransport:
    def __init__(self, host: str, port: int, user: str, password: str, timeout: int = 15):
        self.host, self.port, self.user, self.password, self.timeout = (
            host, port, user, password, timeout,
        )
        self._client = None

    def connect(self) -> None:
        if paramiko is None:
            raise RuntimeError("paramiko not installed (pip install -r requirements.txt)")
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        cli.connect(
            self.host, port=self.port, username=self.user, password=self.password,
            timeout=self.timeout, banner_timeout=self.timeout, auth_timeout=self.timeout,
            look_for_keys=False, allow_agent=False,
        )
        self._client = cli

    def run(self, cmd: str, timeout: int = 180,
            confirm: Optional[str] = None) -> str:
        if self._client is None:
            self.connect()
        stdin, stdout, stderr = self._client.exec_command(cmd, timeout=timeout)
        if confirm:
            # RouterOS asks "Really upgrade? [y/n]" for routerboard/reboot.
            try:
                stdin.write(confirm + "\n")
                stdin.flush()
            except Exception:
                pass
        data = bytearray()
        chan = stdout.channel
        chan.settimeout(1.0)
        deadline = time.time() + timeout
        try:
            while time.time() < deadline:
                try:
                    chunk = chan.recv(65536)
                except socket.timeout:
                    chunk = None
                except EOFError:
                    break
                if chunk:
                    data.extend(chunk)
                    continue
                if chan.exit_status_ready():
                    while True:  # drain remainder
                        try:
                            c = chan.recv(65536)
                        except (socket.timeout, EOFError):
                            break
                        if not c:
                            break
                        data.extend(c)
                    break
                time.sleep(0.1)
        finally:
            try:
                chan.close()
            except Exception:
                pass
        return bytes(data).decode("utf-8", "replace")

    def upload(self, local: str, remote: str) -> None:
        if self._client is None:
            self.connect()
        sftp = self._client.open_sftp()
        try:
            sftp.put(local, remote)
        finally:
            sftp.close()

    def close(self) -> None:
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass


KNOWN_VERBS = {"print", "get", "set", "call", "install", "reboot",
               "upgrade", "check-for-updates", "uninstall", "add", "remove"}


class APITransport:
    def __init__(self, host: str, port: int, user: str, password: str, use_ssl: bool = False):
        self.host, self.port, self.user, self.password, self.use_ssl = (
            host, port, user, password, use_ssl,
        )
        self._api = None
        self._pool = None

    def connect(self) -> None:
        if routeros_api is None:
            raise RuntimeError("routeros_api not installed (pip install -r requirements.txt)")
        import inspect

        # RouterOS ships a self-signed certificate, so verification is disabled
        # by default; this tool is meant for a trusted management network.
        kw = {"port": self.port, "username": self.user, "password": self.password,
              "plaintext_login": True, "use_ssl": self.use_ssl,
              "ssl_verify": False, "ssl_verify_hostname": False}
        sig = inspect.signature(routeros_api.RouterOsApiPool.__init__)
        kw = {k: v for k, v in kw.items() if k in sig.parameters}
        pool = routeros_api.RouterOsApiPool(self.host, **kw)
        self._pool = pool
        self._api = pool.get_api()

    MODIFIERS = {"detail"}

    @staticmethod
    def _split(cmd: str) -> Tuple[str, Optional[str], Dict[str, str]]:
        """'/system/package/update set channel=stable' -> ('/system/package/update','set',{...})

        RouterOS CLI accepts both '/system/package/update' and '/system package update';
        the API needs the slash-separated form.  A bare word after the verb (e.g.
        'print detail') is an argument, not part of the path.
        """
        path_parts: List[str] = []
        verb: Optional[str] = None
        params: Dict[str, str] = {}
        for t in cmd.split():
            if t.startswith("/"):
                path_parts.append(t)
            elif "=" in t:
                k, v = t.split("=", 1)
                params[k.strip()] = v
            elif verb is None and t in KNOWN_VERBS:
                verb = t
            elif verb is not None and t in APITransport.MODIFIERS:
                params[t] = ""
            elif verb is None:
                path_parts.append(t)  # space-style path continuation
            # anything else after the verb is an unsupported positional arg: ignore
        clean = [x.strip("/") for x in path_parts if x.strip("/")]
        path = "/" + "/".join(clean) if clean else "/"
        if verb is None and path.count("/") > 1 and path.rsplit("/", 1)[-1] in KNOWN_VERBS:
            path, verb = path.rsplit("/", 1)
        return path, verb, params

    @staticmethod
    def _fmt(rows) -> str:
        if not rows:
            return ""
        lines = []
        for row in rows:
            if isinstance(row, dict):
                # One key per line: parse_kv()/parse_update_latest() expect that.
                lines.append("\n".join(f"{k}: {v}" for k, v in row.items()))
            else:
                lines.append(str(row))
        return "\n".join(lines)

    def run(self, cmd: str, timeout: int = 180,
            confirm: Optional[str] = None) -> str:
        if self._api is None:
            self.connect()
        path, verb, params = self._split(cmd)
        res = self._api.get_resource(path)
        if verb is None or verb in ("print", "get"):
            return self._fmt(res.get())
        if verb == "set":
            res.set(**params)
            return ""
        # call-style commands: check-for-updates, install, reboot, ...
        try:
            out = res.call(verb, params)
        except Exception:
            if verb in ("install", "reboot"):
                return ""  # connection died mid-reboot: expected
            raise
        return self._fmt(out)

    def close(self) -> None:
        if self._pool is not None:
            try:
                self._pool.disconnect()
            except Exception:
                pass
        self._api = None
        self._pool = None


def open_transport(host: str, open_ports: List[int], user: str, password: str,
                   timeout: int = 15):
    """Try SSH first (best for slow commands + SFTP uploads), then API ports."""
    open_ports = open_ports or []
    if 22 in open_ports and paramiko is not None:
        t = SSHTransport(host, 22, user, password, timeout=timeout)
        try:
            t.connect()
            return t, "ssh"
        except Exception:
            pass
    if 8728 in open_ports and routeros_api is not None:
        t = APITransport(host, 8728, user, password, use_ssl=False)
        try:
            t.connect()
            return t, "api"
        except Exception:
            pass
    if 8729 in open_ports and routeros_api is not None:
        t = APITransport(host, 8729, user, password, use_ssl=True)
        try:
            t.connect()
            return t, "api-ssl"
        except Exception:
            pass
    return None, None


def parallel_workers(cfg: Dict, cap: int = 5) -> int:
    """Bounded device concurrency (config update.max_parallel, default 5)."""
    try:
        value = int((cfg.get("update") or {}).get("max_parallel", cap))
    except (TypeError, ValueError):
        value = cap
    return max(1, min(16, value))


def run(conn, cmd: str, timeout: int = 180,
        confirm: Optional[str] = None) -> str:
    try:
        if confirm is None:
            return conn.run(cmd, timeout=timeout)
        return conn.run(cmd, timeout=timeout, confirm=confirm)
    except Exception as e:
        raise RuntimeError(f"command failed on {conn.host} ({cmd}): {e}") from e


def parse_routerboard(out: str) -> Dict[str, Any]:
    """Parse ``/system routerboard print`` into current/upgrade firmware.

    RouterOS bundles the matching RouterBOARD firmware inside each RouterOS
    release.  After a RouterOS upgrade and reboot, ``upgrade-firmware`` is
    newer than ``current-firmware`` until the board itself is flashed.
    """
    present_raw = (parse_kv(out, "routerboard") or "").strip().lower()
    current = (parse_kv(out, "current-firmware") or "").strip()
    upgrade = (parse_kv(out, "upgrade-firmware") or "").strip()
    serial = (parse_kv(out, "serial-number") or "").strip()
    present = present_raw == "yes" or bool(current or upgrade)
    if present_raw == "no" or not present:
        status = "none"
    elif not current or not upgrade:
        status = "unknown"
    elif version_compare(upgrade, current) > 0:
        status = "upgrade"
    else:
        status = "current"
    return {"fw_present": present, "fw_current": current,
            "fw_upgrade": upgrade, "fw_status": status, "serial": serial}


def fetch_routerboard(conn) -> Dict[str, Any]:
    return parse_routerboard(run(conn, "/system routerboard print"))


def fetch_device_info(conn) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    try:
        info["identity"] = (parse_kv(run(conn, "/system identity print"), "name") or "").strip('"')
    except Exception:
        info["identity"] = ""
    res = run(conn, "/system resource print")
    raw_ver = parse_kv(res, "version") or ""
    info["version"] = raw_ver
    m = re.search(r"[0-9]+(?:\.[0-9]+)*", raw_ver)
    info["version_num"] = m.group(0) if m else raw_ver
    info["arch"] = parse_kv(res, "architecture-name") or ""
    info["board"] = parse_kv(res, "board-name") or ""
    try:
        info["channel"] = (parse_kv(run(conn, "/system package update print"), "channel") or "").strip()
    except Exception:
        info["channel"] = ""
    try:
        info["macs"] = sorted(set(_MAC_RE.findall(run(conn, "/interface ethernet print detail"))))[:8]
    except Exception:
        info["macs"] = []
    try:
        info.update(fetch_routerboard(conn))
    except Exception:
        info.update({"fw_present": None, "fw_current": "",
                     "fw_upgrade": "", "fw_status": "unknown"})
    return info


# ----------------------------------------------------------------------------
# scanning
# ----------------------------------------------------------------------------

def expand_targets(spec: str) -> List[str]:
    spec = spec.strip()
    if "-" in spec and "/" not in spec:
        base, hi = spec.rsplit("-", 1)
        start = int(ipaddress.ip_address(base))
        end = int(ipaddress.ip_address(hi))
        if end < start:
            raise SystemExit(f"bad range: {spec}")
        n = end - start + 1
        if n > 131072:
            raise SystemExit(f"range too large ({n} addresses): {spec}")
        return [str(ipaddress.ip_address(i)) for i in range(start, end + 1)]
    net = ipaddress.ip_network(spec, strict=False)
    hosts = [str(h) for h in net.hosts()]
    if not hosts:  # /31 or /32
        hosts = [str(net.network_address)]
    return hosts


def _probe_one(ip: str, ports: List[int], timeout: float) -> Dict[str, Any]:
    open_ports: List[int] = []
    banner: Optional[str] = None
    for p in ports:
        if port_open(ip, p, timeout):
            open_ports.append(p)
            if p == 22 and banner is None:
                banner = ssh_banner(ip, timeout)
    mikrotik = bool(set(open_ports) & {8291, 8728, 8729}) or (
        banner is not None and "routeros" in banner.lower()
    )
    return {
        "ip": ip, "ports": sorted(open_ports), "ssh_banner": banner,
        "mikrotik": mikrotik,
    }


def scan_subnet(spec: str, cfg: Dict, on_progress=None) -> List[Dict[str, Any]]:
    ips = expand_targets(spec)
    ports = cfg["scan"]["ports"]
    timeout = cfg["scan"]["timeout"]
    threads = min(cfg["scan"]["threads"], max(1, len(ips)))
    found: List[Dict[str, Any]] = []
    done = 0
    lock = threading.Lock()

    def progress():
        nonlocal done
        with lock:
            done += 1
            if on_progress and done % 25 == 0:
                on_progress(done, len(ips))

    print(f"scanning {len(ips)} addresses (ports {','.join(map(str, ports))})...")
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = [ex.submit(_probe_one, ip, ports, timeout) for ip in ips]
        for fut in as_completed(futs):
            try:
                r = fut.result()
            except Exception:
                continue
            if r["mikrotik"]:
                found.append(r)
            progress()
    found.sort(key=lambda r: socket.inet_aton(r["ip"]))
    print(f"done: {len(found)} MikroTik-like host(s) found")
    return found


# ----------------------------------------------------------------------------
# plan
# ----------------------------------------------------------------------------

def resolve_credentials(cfg: Dict, args, interactive: bool = True) -> Dict[str, str]:
    user = getattr(args, "user", None) or cfg["credentials"].get("username")
    if not user:
        raise SystemExit("username required: pass --user <username> or set credentials.username in config")
    pw_env = cfg["credentials"].get("password_env") or "MIKROTIK_PASSWORD"
    password = os.environ.get(pw_env)
    if not password:
        if interactive and sys.stdin.isatty():
            password = getpass.getpass(f"RouterOS password for '{user}': ")
        else:
            raise SystemExit(
                f"no password available: export {pw_env} (or run interactively)"
            )
    return {"user": user, "password": password}


# ----------------------------------------------------------------------------
# OS security posture + per-channel baselines (v7 stable vs long-term)
# ----------------------------------------------------------------------------

def security_status(version: str, channel: str, cfg: Dict) -> Tuple[str, str]:
    """(status, note) - vulnerable|patched|eol|unknown.
    v7 stable <= 7.24.1 and v7 long-term <= 7.23.3 are vulnerable
    (fixed in 7.24.2 stable / 7.23.4 long-term)."""
    m = re.search(r"([0-9]+)", version or "")
    major = int(m.group(1)) if m else 0
    if major == 6:
        latest_v6 = cfg["baselines"].get("v6") or DEFAULT_V6
        return "eol", f"v6 is legacy - {latest_v6} is the latest release; plan a v7 migration"
    if major == 7:
        ch = (channel or "").lower()
        is_lt = "long" in ch
        fix = (cfg["security"].get("v7_longterm_fixed", DEFAULT_V7_LT_FIX) if is_lt
               else cfg["security"].get("v7_stable_fixed", DEFAULT_V7_FIX))
        train = "long-term" if is_lt else "stable"
        if version_compare(version, fix) < 0:
            return "vulnerable", f"v7 {train} < {fix} - VULNERABLE (fixed in {fix})"
        return "patched", f"v7 {train} >= {fix}"
    return "unknown", ""


def baseline_for(major: int, channel: str, cfg: Dict) -> Optional[str]:
    """Pick the baseline for the device's release channel (v7 stable or long-term)."""
    if major == 6:
        return cfg["baselines"].get("v6")
    if major == 7:
        ch = (channel or "").lower()
        if "long" in ch:
            return cfg["baselines"].get("v7_longterm") or cfg["baselines"].get("v7")
        return cfg["baselines"].get("v7")
    return None


UPGRADE_FEEDS = {
    "v6": "https://upgrade.mikrotik.com/routeros/NEWESTa6.stable",
    "v7": "https://upgrade.mikrotik.com/routeros/NEWESTa7.stable",
    "v7_longterm": "https://upgrade.mikrotik.com/routeros/NEWESTa7.long-term",
}


def parse_upgrade_feed(text: str) -> Optional[str]:
    """Parse ``7.25.3 1796645366`` from MikroTik's upgrade feed."""
    m = re.match(r"\s*([0-9]+(?:\.[0-9]+)+)", text or "")
    return m.group(1) if m else None


def fetch_latest_versions(timeout: float = 4.0) -> Dict[str, str]:
    """Fetch the current stable/long-term/v6 versions in parallel.

    Returns only the feeds that answered; callers keep their existing values
    for anything missing, so an offline run degrades to the cached or
    configured baseline instead of failing.
    """
    def one(item: Tuple[str, str]) -> Tuple[str, Optional[str]]:
        key, url = item
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:  # nosec - official MikroTik CDN
                return key, parse_upgrade_feed(
                    resp.read(64).decode("ascii", "ignore"))
        except Exception:
            return key, None

    found: Dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=len(UPGRADE_FEEDS)) as ex:
        for key, version in ex.map(one, UPGRADE_FEEDS.items()):
            if version:
                found[key] = version
    return found


def latest_versions(state_dir: str, ttl: int = 6 * 60 * 60,
                    force: bool = False) -> Dict[str, str]:
    """Cached wrapper around :func:`fetch_latest_versions`."""
    path = Path(state_dir) / "versions.json"
    cached: Dict[str, str] = {}
    fetched_at = 0.0
    try:
        data = json.loads(path.read_text())
        cached = data.get("versions") or {}
        fetched_at = float(data.get("fetched_at") or 0)
    except Exception:
        pass
    if not force and cached and time.time() - fetched_at < ttl:
        return cached

    found = fetch_latest_versions()
    if found:
        merged = {**cached, **found}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"fetched_at": time.time(),
                                       "versions": merged}, indent=2))
            os.replace(tmp, path)
        except Exception:
            pass
        return merged
    return cached


def refresh_baselines(cfg: Dict, force: bool = False) -> List[str]:
    """Replace configured baselines with the current MikroTik releases.

    Controlled by ``baselines.auto_refresh`` (default true). The configured
    versions remain as the fallback when the feeds are unreachable.
    """
    baselines = cfg.setdefault("baselines", {})
    if not baselines.get("auto_refresh", True):
        return []
    try:
        ttl = int(baselines.get("cache_ttl", 6 * 60 * 60))
    except (TypeError, ValueError):
        ttl = 6 * 60 * 60
    versions = latest_versions(cfg.get("state_dir") or "./state", ttl, force)
    changed = []
    for key in ("v6", "v7", "v7_longterm"):
        version = versions.get(key)
        if version and baselines.get(key) != version:
            baselines[key] = version
            changed.append(f"{key}={version}")
    return changed


def resolve_baselines(cfg: Dict, args, interactive: bool = False) -> None:
    changed = refresh_baselines(cfg)
    if changed:
        print("baselines refreshed from MikroTik: " + ", ".join(changed))
    v6 = getattr(args, "baseline_v6", None) or cfg["baselines"].get("v6")
    v7 = getattr(args, "baseline_v7", None) or cfg["baselines"].get("v7")
    v7lt = getattr(args, "baseline_v7_longterm", None) or cfg["baselines"].get("v7_longterm")
    if interactive and sys.stdin.isatty():
        if not v6:
            v6 = input(f"v6 baseline version [{DEFAULT_V6}]: ").strip() or DEFAULT_V6
        if not v7:
            v7 = input(f"v7 stable baseline version [{DEFAULT_V7}]: ").strip() or DEFAULT_V7
        if not v7lt:
            v7lt = input(f"v7 long-term baseline version [{DEFAULT_V7_LT}]: ").strip() or DEFAULT_V7_LT
    cfg["baselines"]["v6"] = v6 or DEFAULT_V6
    cfg["baselines"]["v7"] = v7 or DEFAULT_V7
    cfg["baselines"]["v7_longterm"] = v7lt or DEFAULT_V7_LT
    print(f"baselines -> v6: {cfg['baselines']['v6']}   "
          f"v7 stable: {cfg['baselines']['v7']}   "
          f"v7 long-term: {cfg['baselines']['v7_longterm']}")


def device_key(entry: Dict[str, Any]) -> Optional[str]:
    """Stable identity for a CPE across DHCP/IP changes."""
    serial = (entry.get("serial") or "").strip().lower()
    if serial:
        return "sn:" + serial
    macs = sorted({str(m).lower() for m in (entry.get("macs") or []) if m})
    if macs:
        return "mac:" + ",".join(macs)
    return None


def _join_note(existing: str, extra: str) -> str:
    return "; ".join(x for x in (existing, extra) if x)


def merge_plan_entries(previous: List[Dict[str, Any]],
                       current: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Carry identity across scans so IP churn does not lose a reboot.

    Matches on serial number first, then the full MAC set, then a unique
    identity name.  Old entries that were mid-flight but did not appear in the
    new scan are kept as ``missing`` instead of silently disappearing.
    """
    old_by_key: Dict[str, Dict[str, Any]] = {}
    for old in previous:
        key = device_key(old)
        if key and key not in old_by_key:
            old_by_key[key] = old
    name_counts: Dict[str, int] = {}
    for old in previous:
        name = (old.get("identity") or "").strip().lower()
        if name:
            name_counts[name] = name_counts.get(name, 0) + 1
    used: set = set()
    merged: List[Dict[str, Any]] = []

    for new in current:
        old = old_by_key.get(device_key(new) or "")
        if old is None:
            name = (new.get("identity") or "").strip().lower()
            if name and name_counts.get(name) == 1:
                candidates = [p for p in previous
                              if (p.get("identity") or "").strip().lower() == name
                              and id(p) not in used]
                if len(candidates) == 1:
                    old = candidates[0]
        if old is not None:
            used.add(id(old))
            if old.get("ip") and old["ip"] != new.get("ip"):
                new["previous_ip"] = old["ip"]
                new["ip_changed"] = True
                new["notes"] = _join_note(
                    new.get("notes", ""),
                    f"IP changed from {old['ip']}; matched by "
                    f"{'serial' if (new.get('serial') or old.get('serial')) else 'MAC/name'}")
            new["previous_status"] = old.get("status")
            if old.get("status") == "sent" and new.get("status") == "completed":
                new["notes"] = _join_note(new.get("notes", ""),
                                          "verified after reboot")
            elif old.get("status") == "sent" and new.get("status") == "pending":
                new["notes"] = _join_note(new.get("notes", ""),
                                          "still below baseline after reboot")
            elif old.get("status") == "failed" and new.get("status") == "completed":
                new["notes"] = _join_note(new.get("notes", ""),
                                          "previously failed; now at baseline")
        merged.append(new)

    # Keep only in-flight devices that vanished; ordinary completed entries
    # are replaced by the fresh scan and would otherwise accumulate forever.
    for old in previous:
        if id(old) in used:
            continue
        if old.get("status") not in ("sent", "rebooting", "rebooted", "patching"):
            continue
        gone = dict(old)
        gone["status"] = "missing"
        gone["previous_ip"] = old.get("ip")
        gone["fw_status"] = "unknown"
        gone["notes"] = _join_note(
            old.get("notes", ""),
            "not seen in this scan - IP may have changed or the device is offline")
        merged.append(gone)

    return merged


def plan_one(host: Dict[str, Any], creds: Dict[str, str], cfg: Dict, ts: str) -> Dict[str, Any]:
    entry = dict(host)
    entry.setdefault("status", "pending")
    entry["checked_at"] = ts
    ports = host.get("ports") or probe_ports(host["ip"], cfg["scan"]["ports"], cfg["scan"]["timeout"])
    entry["ports"] = ports
    conn, transport = open_transport(host["ip"], ports, creds["user"], creds["password"])
    if conn is None:
        entry["status"] = "skipped"
        if any(p in ports for p in (22, 8728, 8729)):
            entry["notes"] = "login rejected (wrong user/password or API/SSH disabled?)"
        else:
            entry["notes"] = "no reachable transport (winbox only?)"
        return entry
    try:
        info = fetch_device_info(conn)
    except Exception as e:
        entry["status"] = "skipped"
        entry["notes"] = f"query failed: {e}"
        return entry
    finally:
        conn.close()
    entry.update(info)
    entry["transport"] = transport
    if not entry.get("identity"):
        entry["identity"] = host["ip"]
    entry["channel"] = info.get("channel", "")
    entry["security_status"], entry["security_note"] = security_status(
        entry.get("version_num", ""), entry.get("channel", ""), cfg)
    m = re.search(r"([0-9]+)", entry.get("version_num", ""))
    major = int(m.group(1)) if m else 0
    entry["major"] = major
    if major in (6, 7):
        baseline = baseline_for(major, entry.get("channel", ""), cfg)
        entry["baseline"] = baseline
        cmp = version_compare(entry["version_num"], baseline or "")
        if cmp >= 0:
            entry["status"] = "completed"
            entry["notes"] = "already at/above baseline, nothing to do"
        else:
            entry["status"] = "pending"
            entry["action"] = "update"
        if entry["security_status"] == "vulnerable":
            entry["notes"] = "; ".join(x for x in
                [entry.get("notes", ""), entry.get("security_note", "VULNERABLE")] if x)
        elif entry["security_status"] == "eol":
            entry["notes"] = "; ".join(x for x in
                [entry.get("notes", ""), entry.get("security_note", "v6 legacy")] if x)
    else:
        entry["baseline"] = None
        entry["status"] = "skipped"
        entry["notes"] = f"unmanaged RouterOS major: {entry.get('version_num','?')}"
    return entry


# ----------------------------------------------------------------------------
# patching
# ----------------------------------------------------------------------------

def do_auto_update(conn, cpe: Dict, cfg: Dict) -> Dict[str, Any]:
    """Update to whatever the device's own release channel offers.

    By default the device's existing channel (stable, long-term, testing, ...)
    is preserved and no version is pinned.  Set update.pin_baseline=true to
    force baselines.v7 / baselines.v7_longterm instead.
    """
    base, major = cpe["baseline"], cpe.get("major", 0)
    current = cpe["version_num"]
    device_channel = (cpe.get("channel") or "").strip()
    preserve = bool(cfg["update"].get("preserve_channel", True))
    pin_baseline = bool(cfg["update"].get("pin_baseline", False))
    notes: List[str] = []

    if preserve and device_channel:
        channel = device_channel
        notes.append(f"channel={channel} (preserved)")
    else:
        channel = cfg["update"].get("channel", "stable")
        run(conn, f"/system package update set channel={channel}")
        notes.append(f"channel={channel}")

    pinned = False
    if pin_baseline and major >= 7 and base:
        try:
            run(conn, f"/system package update set version={base}")
            pinned = True
            notes.append(f"pinned updater to {base}")
        except Exception:
            notes.append("version pin not supported; using channel latest")
    else:
        notes.append("using channel latest")

    out = run(conn, "/system package update check-for-updates",
              timeout=int(cfg["update"].get("check_timeout", 240)))
    latest = parse_update_latest(out)
    if not latest:
        snippet = " ".join((out or "").split())[:180]
        notes.append(f"check-for-updates gave no version (output: {snippet or 'empty'})")
        # A no-op write to the existing channel distinguishes a read-only account
        # from a genuinely quiet updater.
        if device_channel:
            try:
                run(conn, f"/system package update set channel={device_channel}")
            except Exception as exc:
                notes.append(f"write test failed (read-only account?): {exc}")
                return {"install_needed": False, "latest": None, "pinned": pinned,
                        "error": f"cannot write to device: {exc}", "notes": notes}
        return {"install_needed": False, "latest": None, "pinned": pinned,
                "error": "check-for-updates returned no version", "notes": notes}
    if version_compare(latest, current) <= 0:
        notes.append(f"updater reports {latest}; device already at {current}")
        return {"install_needed": False, "latest": latest, "pinned": pinned, "notes": notes}
    if pinned and version_compare(latest, base) != 0:
        notes.append(f"WARNING: updater reports {latest}, expected pinned {base}")
    print(f"  update ready: {current} -> {latest} ({channel})")
    return {"install_needed": True, "latest": latest, "pinned": pinned, "notes": notes}


NPK_ARCH = {
    "x86_64": "x86_64", "x86": "x86", "arm64": "arm64", "aarch64": "arm64",
    "arm": "arm", "mipsbe": "mipsbe", "mipsle": "mipsle",
    "powerpc": "powerpc", "ppc": "powerpc", "tile": "tile",
}


def _download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"  downloading {url}")
    try:
        urllib.request.urlretrieve(url, str(dest))  # nosec - official mikrotik CDN
    except Exception as e:
        raise RuntimeError(f"download failed: {url}: {e}")


def ensure_npk(version: str, arch: str, cache: str) -> Path:
    tag = NPK_ARCH.get((arch or "").lower().replace(" ", ""))
    if not tag:
        raise RuntimeError(f"unknown architecture '{arch}'; use --update-method auto instead")
    cache_dir = Path(cache)
    major = version.split(".")[0]
    if major == "7":
        name = f"routeros-{version}-{tag}.npk"
        local = cache_dir / name
        if not local.exists():
            _download(f"https://download.mikrotik.com/routeros/{version}/{name}", local)
        return local
    # v6: all_packages zip (historically includes every package for that arch)
    zname = f"all_packages-{tag}-{version}.zip"
    zlocal = cache_dir / zname
    if not zlocal.exists():
        _download(f"https://download.mikrotik.com/routeros/{version}/{zname}", zlocal)
    npk_name = f"routeros-{tag}-{version}.npk"
    local = cache_dir / npk_name
    if not local.exists():
        with zipfile.ZipFile(zlocal) as z:
            member = None
            for n in z.namelist():
                if re.match(rf"routeros-.*-{re.escape(version)}\.npk$", n, re.I):
                    member = n
                    break
            if not member:
                raise RuntimeError(f"routeros package not found inside {zname}")
            local.write_bytes(z.read(member))
    return local


def do_npk_update(conn, cpe: Dict, cfg: Dict) -> Dict[str, Any]:
    base = cpe["baseline"]
    if not isinstance(conn, SSHTransport):
        raise RuntimeError("--update-method npk requires SSH (SFTP) transport")
    npk = ensure_npk(base, cpe.get("arch", ""), cfg["update"].get("npk_cache", "./npk-cache"))
    remote = "/" + npk.name
    print(f"  uploading {npk.name} to {remote}")
    conn.upload(str(npk), remote)
    return {"install_needed": True, "latest": base, "pinned": True,
            "notes": [f"uploaded {npk.name} (installs on reboot)"]}


def run_install(conn) -> None:
    print("  running install ... (device will reboot; connection drop is expected)")
    try:
        conn.run("/system package update install", timeout=300)
    except Exception:
        pass  # connection died = normal
    time.sleep(5)


def run_routerboard_upgrade(conn) -> None:
    """Flash the RouterBOARD firmware bundled with the running RouterOS."""
    print("  upgrading RouterBOARD firmware ...")
    try:
        conn.run("/system routerboard upgrade", timeout=120, confirm="y")
    except Exception:
        pass  # connection may drop while the board flashes
    time.sleep(2)


def run_reboot(conn) -> None:
    """Reboot; RouterOS may ask for confirmation on some release branches."""
    print("  rebooting ... (connection drop is expected)")
    try:
        conn.run("/system reboot", timeout=60, confirm="y")
    except Exception:
        pass  # connection died = normal
    time.sleep(5)


def wait_offline(cpe: Dict, cfg: Dict) -> bool:
    deadline = time.time() + int(cfg["reboot"].get("offline_timeout", 240))
    ports = cpe.get("ports") or [22, 8728]
    print("  waiting for device to go offline ...")
    while time.time() < deadline:
        if not any(port_open(cpe["ip"], p, 2.0) for p in ports):
            print("  device is offline (rebooting)")
            return True
        time.sleep(3)
    return False


def verify_write_access(conn, cpe: Dict) -> Optional[str]:
    """Idempotent write probe: catches read-only accounts before patching."""
    channel = (cpe.get("channel") or "").strip()
    if not channel:
        return None
    try:
        # Setting the existing channel to itself changes nothing but proves write.
        run(conn, f"/system package update set channel={channel}")
        return None
    except Exception as exc:
        return (f"account cannot write to the updater (read-only group?): {exc}")


def apply_update(conn, cpe: Dict, cfg: Dict) -> Dict[str, Any]:
    """Run the configured update check/pin for an already-connected device."""
    denied = verify_write_access(conn, cpe)
    if denied:
        return {"install_needed": False, "latest": None, "pinned": False,
                "error": denied, "notes": [denied]}
    method = cfg["update"].get("method", "auto")
    if method == "auto":
        return do_auto_update(conn, cpe, cfg)
    if method == "npk":
        return do_npk_update(conn, cpe, cfg)
    raise RuntimeError(f"unknown update method: {method}")


def upgrade_firmware_if_needed(conn, cpe: Dict, cfg: Dict,
                               dry_run: bool = False) -> bool:
    """Flash RouterBOARD firmware when the running RouterOS bundles a newer one.

    Returns True when an upgrade was sent (the caller must expect a reboot).
    """
    if not cfg["update"].get("routerboard", True):
        return False
    fw = fetch_routerboard(conn)
    cpe.update(fw)
    if fw["fw_status"] != "upgrade":
        return False
    current, upgrade = fw["fw_current"], fw["fw_upgrade"]
    if dry_run:
        print(f"  [dry-run] would upgrade RouterBOARD firmware "
              f"{current} -> {upgrade}")
        return False
    run_routerboard_upgrade(conn)
    run_reboot(conn)
    cpe["fw_status"] = "sent"
    note = f"RouterBOARD firmware {current} -> {upgrade}; reboot sent"
    cpe["notes"] = "; ".join(x for x in [cpe.get("notes", ""), note] if x)
    return True


def do_firmware_device(cpe: Dict, cfg: Dict, creds: Dict[str, str], opts,
                       on_conn=None) -> None:
    """Check one already-rebooted device and flash its RouterBOARD firmware."""
    conn, _ = open_transport(cpe["ip"], cpe.get("ports") or [],
                             creds["user"], creds["password"])
    if conn is None:
        cpe["fw_status"] = "failed"
        cpe["notes"] = "cannot connect for RouterBOARD firmware check"
        return
    if on_conn is not None:
        on_conn(conn, True)
    try:
        sent = upgrade_firmware_if_needed(conn, cpe, cfg,
                                          bool(getattr(opts, "dry_run", False)))
        if not sent:
            return
        if getattr(opts, "wait", False):
            if wait_offline(cpe, cfg):
                cpe["fw_status"] = "rebooted"
                cpe["notes"] = "; ".join(x for x in [
                    cpe.get("notes", ""), "firmware reboot confirmed"] if x)
            else:
                cpe["fw_status"] = "failed"
                cpe["notes"] = ("firmware upgrade sent but the device never "
                                "went offline")
    finally:
        if on_conn is not None:
            on_conn(conn, False)
        conn.close()


def do_patch_device(cpe: Dict, cfg: Dict, creds: Dict[str, str], opts) -> None:
    conn, transport = open_transport(cpe["ip"], cpe.get("ports") or [],
                                     creds["user"], creds["password"])
    if conn is None:
        cpe["status"] = "failed"
        cpe["notes"] = "cannot connect at patch time"
        return
    try:
        res = apply_update(conn, cpe, cfg)
        cpe["notes"] = "; ".join(res["notes"]) or cpe.get("notes", "")
        if res.get("error"):
            cpe["status"] = "failed"
            cpe["notes"] = "; ".join(x for x in (cpe["notes"], res["error"]) if x)
            return
        if not res["install_needed"]:
            # RouterOS is current. The matching RouterBOARD firmware was
            # bundled by the reboot that got us here, so this is the pass that
            # can flash it.
            if cfg["update"].get("routerboard", True):
                try:
                    if upgrade_firmware_if_needed(conn, cpe, cfg, opts.dry_run):
                        cpe["status"] = "rebooting"
                        return
                except Exception as exc:
                    cpe["notes"] = "; ".join(x for x in [
                        cpe.get("notes", ""),
                        f"RouterBOARD check failed: {exc}"] if x)
            cpe["status"] = "completed"
            cpe["notes"] = "; ".join(x for x in (cpe["notes"], "nothing to install") if x)
            return
        if opts.dry_run:
            print("  [dry-run] would run: /system package update install")
            cpe["status"] = "pending"
            return
        if res.get("pinned") and res.get("latest"):
            cpe["target_version"] = res["latest"]
        if cfg["update"].get("method") == "npk":
            run_reboot(conn)
        else:
            run_install(conn)
        cpe["status"] = "rebooting"
    finally:
        conn.close()


def mark_install_sent(entries: List[Dict[str, Any]]) -> None:
    """Mark installs as sent without claiming the reboot was observed."""
    for entry in entries:
        if entry.get("status") == "rebooting":
            entry["status"] = "sent"
            extra = ("install sent; re-run scan/plan in ~10 minutes "
                     "to verify the version")
            entry["notes"] = "; ".join(x for x in [
                entry.get("notes", ""), extra] if x)


def run_device(cpe: Dict, cfg: Dict, creds: Dict[str, str], opts, state_path: str, state: Dict) -> None:
    print(f"=> {cpe['identity']:<22} {cpe['ip']:<16} {cpe.get('version_num','?'):<10} "
          f"-> baseline {cpe.get('baseline','?')}")
    if cpe["status"] in ("pending", "patching"):
        cpe["status"] = "patching"
        save_state(state, state_path)
        do_patch_device(cpe, cfg, creds, opts)
        save_state(state, state_path)
    if cpe["status"] == "rebooting":
        if getattr(opts, "wait", False):
            if not wait_offline(cpe, cfg):
                cpe["status"] = "failed"
                cpe["notes"] = "device never went offline after install"
                save_state(state, state_path)
                return
            cpe["status"] = "rebooted"
            cpe["notes"] = "install issued; reboot confirmed — verify on next scan/plan cycle"
        else:
            mark_install_sent([cpe])
        save_state(state, state_path)
    stat = {"completed": "OK", "failed": "FAILED", "rebooted": "REBOOTED",
            "sent": "SENT", "pending": "PENDING", "patching": "PATCHING",
            "skipped": "SKIPPED"}.get(cpe["status"], cpe["status"])
    print(f"  -> {stat:<10} {cpe.get('notes','')}")


# ----------------------------------------------------------------------------
# CLI commands
# ----------------------------------------------------------------------------

def cmd_scan(args, cfg) -> None:
    subnet = args.subnet or cfg["scan"].get("subnet")
    if not subnet:
        raise SystemExit("no subnet: pass --subnet or set scan.subnet in config.yaml")
    held = cfg["scan"]["ports"]
    if args.ports:
        held = [int(x) for x in args.ports.split(",") if x.strip()]
        cfg["scan"]["ports"] = held
    if args.threads:
        cfg["scan"]["threads"] = args.threads
    if args.timeout:
        cfg["scan"]["timeout"] = args.timeout

    def progress(done, total):
        print(f"\r  probed {done}/{total}", end="", flush=True)

    found = scan_subnet(subnet, cfg, on_progress=progress)
    print()
    for f in found:
        print(f"  {f['ip']:<16} ports={','.join(map(str, f['ports'])):<12} banner={f['ssh_banner']}")
    out = Path(args.out or f"{cfg['state_dir']}/scan.json")
    state = {"scan": {"spec": subnet, "at": datetime.datetime.now().isoformat(timespec='seconds')},
             "hosts": found}
    save_state(state, str(out))
    print(f"inventory saved: {out}")


def cmd_plan(args, cfg) -> None:
    resolve_baselines(cfg, args, interactive=True)
    creds = resolve_credentials(cfg, args)
    inv_path = Path(args.inventory or f"{cfg['state_dir']}/scan.json")
    state = load_state(str(inv_path))
    hosts = [h for h in state.get("hosts", []) if h.get("mikrotik")]
    print(f"planning {len(hosts)} device(s) ...")
    out = Path(args.out or f"{cfg['state_dir']}/plan.json")
    previous: List[Dict[str, Any]] = []
    if out.exists():
        try:
            previous = load_state(str(out)).get("cpes", [])
        except Exception:
            previous = []
    ts = datetime.datetime.now().isoformat(timespec="seconds")
    cpes: List[Dict[str, Any]] = []
    workers = min(parallel_workers(cfg), max(1, len(hosts)))
    print(f"  reading {len(hosts)} device(s), {workers} at a time")
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(plan_one, h, creds, cfg, ts): h for h in hosts}
        for future in as_completed(futures):
            host = futures[future]
            try:
                e = future.result()
            except Exception as exc:
                e = {"ip": host["ip"], "ports": host.get("ports") or [],
                     "status": "skipped", "notes": f"query failed: {exc}"}
            cpes.append(e)
            print(f"  {e.get('ip','?')}  {e.get('identity','?')}  "
                  f"{e.get('version_num','?')}  [{e.get('status')}]")
    cpes.sort(key=lambda e: _ip_key(e.get("ip", "")))
    cpes = merge_plan_entries(previous, cpes)
    plan = {"baselines": cfg["baselines"], "created_at": ts, "cpes": cpes}
    save_state(plan, str(out))
    done = sum(1 for c in cpes if c["status"] == "completed")
    pend = sum(1 for c in cpes if c["status"] == "pending")
    skip = sum(1 for c in cpes if c["status"] == "skipped")
    missing = sum(1 for c in cpes if c["status"] == "missing")
    print(f"plan saved: {out}  (done={done} pending={pend} skipped={skip} "
          f"missing={missing})")


def audit_one(host: Dict[str, Any], creds: Dict[str, str], cfg: Dict) -> Dict[str, Any]:
    """Read-only: identity + OS version + arch/board. No set/install commands."""
    ip = host["ip"]
    ports = host.get("ports") or probe_ports(ip, cfg["scan"]["ports"], cfg["scan"]["timeout"])
    row = {"ip": ip, "ports": ports, "hostname": "", "version": "", "arch": "",
           "board": "", "baseline": "", "status": "unreachable", "notes": "",
           "fw_current": "", "fw_upgrade": "", "fw_status": "unknown"}
    has_login_port = any(p in ports for p in (22, 8728, 8729))
    if not has_login_port:
        row["status"] = "no transport"
        row["notes"] = "winbox only (8291) - no ssh/api"
        return row
    conn, _ = open_transport(ip, ports, creds["user"], creds["password"])
    if conn is None:
        row["status"] = "auth-failed"
        row["notes"] = "ssh/api reachable but login rejected (wrong user/password?)"
        return row
    try:
        info = fetch_device_info(conn)
    except Exception as e:
        row["status"] = "error"
        row["notes"] = str(e)[:100]
        return row
    finally:
        conn.close()
    row["hostname"] = info.get("identity") or ip
    row["version"] = info.get("version_num") or info.get("version") or "?"
    row["channel"] = info.get("channel") or ""
    row["arch"] = info.get("arch") or ""
    row["board"] = info.get("board") or ""
    row["serial"] = info.get("serial") or ""
    for key in ("fw_present", "fw_current", "fw_upgrade", "fw_status"):
        row[key] = info.get(key)
    sec, sec_note = security_status(row["version"], row["channel"], cfg)
    row["security_status"], row["security_note"] = sec, sec_note
    m = re.search(r"([0-9]+)", row["version"])
    major = int(m.group(1)) if m else 0
    if major in (6, 7):
        base = baseline_for(major, row["channel"], cfg)
        row["baseline"] = base
        if sec == "vulnerable":
            row["status"] = "vulnerable"
            row["notes"] = sec_note
        elif version_compare(row["version"], base or "") >= 0:
            row["status"] = "ok"
            row["notes"] = sec_note if sec == "eol" else ""
        else:
            row["status"] = "update"
            row["notes"] = sec_note if sec == "eol" else ""
    else:
        row["status"] = "other"
        row["notes"] = f"unmanaged RouterOS major ({row['version']})"
    return row


def _ip_key(ip: str):
    try:
        return socket.inet_aton(ip)
    except OSError:
        return b""



def render_table(entries: List[Dict]) -> None:
    print()
    print(f"{'#':<3} {'STATUS':<10} {'HOSTNAME':<22} {'IP':<16} {'CURRENT':<10} {'BASELINE':<10} NOTES")
    print("-" * 100)
    for i, e in enumerate(entries, 1):
        name = (e.get("identity") or e["ip"])[:22]
        notes = (e.get("notes") or "")[:30]
        print(f"{i:<3} {e.get('status','?')[:10]:<10} {name:<22} {e.get('ip',''):<16} "
              f"{e.get('version_num','?'):<10} {str(e.get('baseline') or '?'):<10} {notes}")
    print()


def run_patch_loop(entries: List[Dict], cfg: Dict, creds: Dict[str, str],
                   opts, state_path: str, state: Dict) -> None:
    idx = 0
    while idx < len(entries):
        e = entries[idx]
        if e["status"] not in STATUS_ACTIVE:
            idx += 1
            continue
        render_table(entries)
        if opts.auto:
            choice = str(idx + 1)
        else:
            choice = input(
                f"approve device #{idx+1} ({e.get('identity','?')})?  [1..n]=pick, a=all, "
                "r=refresh, q=quit > ").strip().lower()
        if choice in ("q", "quit", "exit"):
            print("bye")
            break
        if choice in ("r", "refresh", ""):
            continue
        if choice == "a":
            for sub in list(entries):
                if sub["status"] in STATUS_ACTIVE:
                    run_device(sub, cfg, creds, opts, state_path, state)
            break
        try:
            n = int(choice)
        except ValueError:
            print(f"  unknown input: {choice}")
            continue
        if n < 1 or n > len(entries):
            print(f"  index out of range: {n}")
            continue
        run_device(entries[n - 1], cfg, creds, opts, state_path, state)


def cmd_patch(args, cfg) -> None:
    creds = resolve_credentials(cfg, args)
    plan_path = Path(args.plan or f"{cfg['state_dir']}/plan.json")
    state = load_state(str(plan_path))
    lock = acquire_lock(str(plan_path.with_name(plan_path.name + ".lock")))
    try:
        entries = state["cpes"]
        active = [e for e in entries if e["status"] in STATUS_ACTIVE]
        if not active:
            print("nothing to approve - no pending devices")
            return
        print(f"patch session: {len(active)} device(s) awaiting approval "
              f"(update method: {cfg['update'].get('method','auto')})")
        if args.dry_run:
            print("dry-run mode - showing update plan, not executing")
            for e in active:
                ch = "long-term" if "long" in (e.get("channel") or "").lower() \
                    else cfg["update"].get("channel", "stable")
                print(f"  {e.get('identity'):<22} {e['ip']:<16} "
                      f"{e.get('version_num','?')} -> baseline {e.get('baseline')}")
                print(f"      /system package update set channel={ch}")
                if e.get("major", 0) >= 7:
                    print(f"      /system package update set version={e.get('baseline')}")
                print("      /system package update check-for-updates")
                print("      /system package update install   (+ reboot; next scan/plan verifies)")
            return
        run_patch_loop(entries, cfg, creds, args, str(plan_path), state)
    finally:
        lock.close()
    save_state(state, str(plan_path))
    print(f"state saved: {plan_path}")


STATUS_LABEL = {"pending": "pending", "patching": "patching", "rebooting": "rebooting",
                "rebooted": "rebooted", "sent": "sent", "completed": "done",
                "failed": "failed", "skipped": "skipped", "missing": "missing"}


def cmd_report(args, cfg) -> None:
    plan_path = Path(args.plan or f"{cfg['state_dir']}/plan.json")
    state = load_state(str(plan_path))
    entries = state["cpes"]
    render_table(entries)
    counts: Dict[str, int] = {}
    for e in entries:
        s = STATUS_LABEL.get(e.get("status", "?"), "?")
        counts[s] = counts.get(s, 0) + 1
    print("summary: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
                        or "no devices"))
    if args.json:
        print(json.dumps(state, indent=2))


def cmd_inventory(args, cfg) -> None:
    plan_path = Path(args.plan or f"{cfg['state_dir']}/plan.json")
    state = load_state(str(plan_path))
    entries = [e for e in state["cpes"]
               if e["status"] in STATUS_ACTIVE and e.get("identity")]
    user = getattr(args, "user", None) or cfg["credentials"].get("username")
    if not user:
        raise SystemExit("username required for inventory export (pass --user or set credentials.username)")
    lines = ["[cpe_pending]"]
    for e in entries:
        line = (f"{e['identity']} ansible_host={e['ip']} ansible_user={user} "
                "ansible_network_os=community.routeros.routeros "
                "ansible_connection=ansible.netcommon.network_cli")
        if args.include_pass:
            pw = os.environ.get(cfg["credentials"].get("password_env") or "MIKROTIK_PASSWORD", "")
            if pw:
                line += f" ansible_ssh_pass={pw}"
        lines.append(line)
    if args.include_pass:
        print("WARNING: inventory contains a plaintext password; protect/delete it after use",
              file=sys.stderr)
    if args.out:
        out = Path(args.out)
        out.write_text("\n".join(lines) + "\n")
        if args.include_pass:
            os.chmod(out, 0o600)
        print(f"ansible inventory saved: {args.out} ({len(entries)} host(s))")
    else:
        print("\n".join(lines))


AUDIT_STATUS_ORDER = ["vulnerable", "update", "ok", "eol-other", "no transport",
                     "auth-failed", "unreachable", "error", "other"]


def cmd_firmware(args, cfg) -> None:
    """Flash RouterBOARD firmware on devices already running the new RouterOS."""
    creds = resolve_credentials(cfg, args)
    plan_path = Path(args.plan or f"{cfg['state_dir']}/plan.json")
    state = load_state(str(plan_path))
    lock = acquire_lock(str(plan_path.with_name(plan_path.name + ".lock")))
    try:
        entries = state["cpes"]
        wanted = set(args.ip or [])
        if wanted:
            targets = [e for e in entries if e["ip"] in wanted]
        else:
            targets = [e for e in entries if e.get("fw_status") == "upgrade"]
        if not targets:
            print("nothing to do - no RouterBOARD firmware upgrades found")
            return
        print(f"RouterBOARD firmware: {len(targets)} device(s) to check")
        opts = argparse.Namespace(dry_run=args.dry_run, wait=args.wait)
        for i, entry in enumerate(targets, 1):
            name = entry.get("identity") or entry["ip"]
            print(f"=> {name} ({entry['ip']}) "
                  f"{entry.get('fw_current') or '?'} -> "
                  f"{entry.get('fw_upgrade') or '?'}")
            if not args.auto and not args.dry_run:
                answer = input(f"  upgrade routerboard firmware? [y/N] ").strip().lower()
                if answer not in ("y", "yes"):
                    continue
            do_firmware_device(entry, cfg, creds, opts)
            save_state(state, str(plan_path))
            print(f"  -> {entry.get('fw_status','?')}  {entry.get('notes','')}")
            if i < len(targets):
                print()
    finally:
        lock.close()
    print(f"state saved: {plan_path}")


def cmd_audit(args, cfg) -> None:
    """Read-only scan + version/security audit. Never sends set/install."""
    resolve_baselines(cfg, args, interactive=False)
    creds = resolve_credentials(cfg, args)

    if args.inventory:
        state = load_state(args.inventory)
        hosts = [h for h in state.get("hosts", []) if h.get("mikrotik")]
    else:
        subnet = args.subnet or cfg["scan"].get("subnet")
        if not subnet:
            raise SystemExit("no subnet: pass --subnet or set scan.subnet in config.yaml")
        if args.ports:
            cfg["scan"]["ports"] = [int(x) for x in args.ports.split(",") if x.strip()]
        if args.threads:
            cfg["scan"]["threads"] = args.threads
        if args.timeout:
            cfg["scan"]["timeout"] = args.timeout
        hosts = scan_subnet(subnet, cfg)
        out = Path(cfg["state_dir"]) / "scan.json"
        save_state({"scan": {"spec": subnet,
                             "at": datetime.datetime.now().isoformat(timespec="seconds")},
                    "hosts": hosts}, str(out))
        print(f"inventory saved: {out}")

    workers = min(parallel_workers(cfg), max(1, len(hosts)))
    print(f"auditing {len(hosts)} device(s) (read-only), {workers} at a time ...")
    rows: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(audit_one, h, creds, cfg): h for h in hosts}
        for future in as_completed(futures):
            host = futures[future]
            try:
                row = future.result()
            except Exception as exc:
                row = {"ip": host["ip"], "ports": host.get("ports") or [],
                       "hostname": "", "version": "", "status": "error",
                       "notes": f"query failed: {exc}"}
            rows.append(row)
            print(f"  {row.get('hostname') or row.get('ip','?')}  "
                  f"{row.get('version') or '?'}  [{row.get('status')}]")

    rows.sort(key=lambda r: _ip_key(r["ip"]))
    print()
    print(f"{'STATUS':<12} {'HOSTNAME':<24} {'IP':<16} {'VERSION':<10} "
          f"{'CHANNEL':<10} {'BASELINE':<10} {'KNOWN CVE':<12} NOTES")
    print("-" * 120)
    for r in rows:
        print(f"{r['status'][:12]:<12} {(r['hostname'] or '-')[:24]:<24} {r['ip']:<16} "
              f"{(r['version'] or '?')[:10]:<10} {(r.get('channel') or '-')[:10]:<10} "
              f"{str(r.get('baseline') or '-')[:10]:<10} "
              f"{(r.get('security_status') or '-')[:12]:<12} {(r.get('notes') or '')[:36]}")

    counts: Dict[str, int] = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print()
    if counts:
        print("summary: " + ", ".join(f"{k}={counts[k]}" for k in
                                      sorted(counts, key=lambda x: (AUDIT_STATUS_ORDER.index(x)
                                                                    if x in AUDIT_STATUS_ORDER else 99, x))))
    else:
        print("summary: no devices found")
    vulnerable = counts.get("vulnerable", 0) + counts.get("eol-other", 0)
    if vulnerable:
        print(f"ATTENTION: {vulnerable} device(s) need an update.")

    if args.out:
        audit = {"created_at": datetime.datetime.now().isoformat(timespec="seconds"),
                 "baselines": cfg["baselines"], "devices": rows}
        save_state(audit, args.out)
        print(f"audit saved: {args.out}")
    if args.json:
        print(json.dumps(rows, indent=2))


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=None, help="YAML config (see config.example.yaml)")
    ap = argparse.ArgumentParser(
        prog="cpe_patcher",
        description="Monthly MikroTik CPE patcher: scan -> plan -> approve -> patch/reboot -> next scan verifies")
    ap.add_argument("--config", default=None, help="YAML config (see config.example.yaml)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = ap.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", parents=[common], help="probe a subnet/IP range for MikroTik CPEs")
    p_scan.add_argument("--subnet", default=None, help="CIDR or range; defaults to scan.subnet in config.yaml")
    p_scan.add_argument("--ports", default=None, help="comma list, default 22,8291,8728,8729")
    p_scan.add_argument("--threads", type=int, default=None)
    p_scan.add_argument("--timeout", type=float, default=None)
    p_scan.add_argument("--out", default=None, help="inventory JSON path")

    p_plan = sub.add_parser("plan", parents=[common], help="login, read version, compute gap to baselines")
    p_plan.add_argument("--inventory", default=None, help="scan JSON (default state/scan.json)")
    p_plan.add_argument("--baseline-v6", default=None)
    p_plan.add_argument("--baseline-v7", default=None,
                        help="v7 stable baseline (default 7.25.3 - current stable)")
    p_plan.add_argument("--baseline-v7-longterm", default=None,
                        help="v7 long-term baseline (default 7.24.8 - current long-term)")
    p_plan.add_argument("--user", default=None)
    p_plan.add_argument("--out", default=None, help="plan JSON path")

    p_patch = sub.add_parser("patch", parents=[common], help="interactive per-device approval + update + reboot + verify")
    p_patch.add_argument("--plan", default=None, help="plan JSON (default state/plan.json)")
    p_patch.add_argument("--user", default=None)
    p_patch.add_argument("--auto", action="store_true", help="approve all without prompting")
    p_patch.add_argument("--wait", action="store_true",
                         help="wait for each device to go offline after install")
    p_patch.add_argument("--dry-run", action="store_true", help="show commands only")

    p_fw = sub.add_parser("firmware", parents=[common],
                          help="flash RouterBOARD firmware after a RouterOS reboot")
    p_fw.add_argument("--plan", default=None, help="plan JSON (default state/plan.json)")
    p_fw.add_argument("--ip", action="append", default=None,
                      help="device IP (repeatable); default: all with an upgrade available")
    p_fw.add_argument("--user", default=None)
    p_fw.add_argument("--auto", action="store_true", help="upgrade all without prompting")
    p_fw.add_argument("--wait", action="store_true",
                      help="wait for each device to go offline after the firmware reboot")
    p_fw.add_argument("--dry-run", action="store_true", help="show commands only")

    p_audit = sub.add_parser("audit", parents=[common],
                             help="read-only scan + version/security audit (never changes devices)")
    p_audit.add_argument("--subnet", default=None, help="CIDR or range; defaults to scan.subnet")
    p_audit.add_argument("--inventory", default=None, help="reuse an existing scan JSON instead of scanning")
    p_audit.add_argument("--ports", default=None)
    p_audit.add_argument("--threads", type=int, default=None)
    p_audit.add_argument("--timeout", type=float, default=None)
    p_audit.add_argument("--user", default=None)
    p_audit.add_argument("--out", default=None, help="save audit JSON here (default: not saved)")
    p_audit.add_argument("--json", action="store_true", help="also print JSON")

    p_rep = sub.add_parser("report", parents=[common], help="show status of the last plan")
    p_rep.add_argument("--plan", default=None)
    p_rep.add_argument("--json", action="store_true")

    p_inv = sub.add_parser("inventory", parents=[common],
                           help="export pending CPEs as an Ansible inventory")
    p_inv.add_argument("--plan", default=None)
    p_inv.add_argument("--user", default=None)
    p_inv.add_argument("--out", default=None)
    p_inv.add_argument("--include-pass", action="store_true", help="embed ssh password in inventory")

    args = ap.parse_args(argv)
    cfg = load_config(args.config)

    try:
        if args.command == "scan":
            cmd_scan(args, cfg)
        elif args.command == "plan":
            cmd_plan(args, cfg)
        elif args.command == "patch":
            cmd_patch(args, cfg)
        elif args.command == "firmware":
            cmd_firmware(args, cfg)
        elif args.command == "audit":
            cmd_audit(args, cfg)
        elif args.command == "report":
            cmd_report(args, cfg)
        elif args.command == "inventory":
            cmd_inventory(args, cfg)
    except (KeyboardInterrupt, EOFError):
        print("\ninterrupted - state preserved in JSON, resume later")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())