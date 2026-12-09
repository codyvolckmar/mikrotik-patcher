#!/usr/bin/env python3
"""
MikroTik CPE patch cycle: scan -> plan -> approve -> patch -> confirm reboot.

This is the interactive entry point.  It calls the same functions in
cpe_patcher.py that the CLI uses, so there is only one patching code path.

    python3 patch_cycle.py                 # interactive
    python3 patch_cycle.py --subnet 10.0.0.0/24
    python3 patch_cycle.py --subnet 10.0.0.0/24 --read-only
    python3 patch_cycle.py --subnet 10.0.0.0/24 --yes        # approve all
"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, Any, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

STATE_DIR = PROJECT_ROOT / "state"


def _reexec_into_venv() -> None:
    """If deps are missing but setup.sh made .venv, re-run inside it."""
    if os.environ.get("_CPE_PATCHER_REEXEC") == "1":
        return
    needed = ("paramiko", "routeros_api", "yaml")
    if all(importlib.util.find_spec(m) is not None for m in needed):
        return
    venv_py = PROJECT_ROOT / ".venv" / "bin" / "python"
    if venv_py.exists() and Path(sys.executable).resolve() != venv_py.resolve():
        os.environ["_CPE_PATCHER_REEXEC"] = "1"
        os.execv(str(venv_py), [str(venv_py), str(Path(__file__).resolve()), *sys.argv[1:]])


_reexec_into_venv()

try:
    import cpe_patcher as core
except Exception as exc:  # pragma: no cover - startup diagnostics
    print(f"❌ Could not import cpe_patcher.py: {exc}")
    print("   Run: bash setup.sh")
    sys.exit(1)


def config_path(explicit: str | None) -> str:
    if explicit:
        return explicit
    for name in ("config.yaml", "config.example.yaml"):
        p = PROJECT_ROOT / name
        if p.exists():
            return str(p)
    raise SystemExit("no config found: expected config.yaml or config.example.yaml")


def pick_account(read_only: bool, assume_yes: bool = False) -> bool:
    if read_only:
        print("\n📋 READ-ONLY mode (audit only, no changes)")
        return True
    if assume_yes:
        return False
    if not sys.stdin.isatty():
        raise SystemExit("non-interactive input: pass --read-only (audit) or --yes (patch all)")
    print("\nAccount type:")
    print("  1. Admin account (can patch devices)")
    print("  2. Read-only account (audit only)")
    choice = (input("  Choose (1 or 2, default: 1): ").strip() or "1")
    return choice == "2"


def audit_with_plan(cfg: Dict, subnet: str, user: str, password: str) -> List[Dict[str, Any]]:
    """Scan + version plan. Read-only: no set/install commands."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    print("\n" + "=" * 78)
    print("PHASE 1: SCAN")
    print("=" * 78)

    def progress(done: int, total: int) -> None:
        print(f"\r  probed {done}/{total}", end="", flush=True)

    hosts = core.scan_subnet(subnet, cfg, on_progress=progress)
    print()
    scan_path = STATE_DIR / "scan.json"
    core.save_state({"scan": {"spec": subnet, "at": datetime.datetime.now().isoformat(
        timespec="seconds")}, "hosts": hosts}, str(scan_path))
    print(f"✓ inventory saved: {scan_path}")

    print("\n" + "=" * 78)
    print("PHASE 2: PLAN (read-only)")
    print("=" * 78)
    creds = {"user": user, "password": password}
    ts = datetime.datetime.now().isoformat(timespec="seconds")
    entries: List[Dict[str, Any]] = []
    workers = min(core.parallel_workers(cfg), max(1, len(hosts)))
    print(f"  reading {len(hosts)} device(s), {workers} at a time")
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(core.plan_one, h, creds, cfg, ts): h
                   for h in hosts}
        for future in as_completed(futures):
            host = futures[future]
            try:
                entry = future.result()
            except Exception as exc:
                entry = {"ip": host["ip"], "ports": host.get("ports") or [],
                         "status": "skipped", "notes": f"query failed: {exc}"}
            entries.append(entry)
            print(f"  {entry.get('ip', '?')}  {entry.get('identity', '?')}  "
                  f"{entry.get('version_num', '?')}  [{entry.get('status')}]")
    entries.sort(key=lambda e: core._ip_key(e.get("ip", "")))

    plan = {"baselines": cfg["baselines"], "created_at": ts, "cpes": entries}
    plan_path = STATE_DIR / "plan.json"
    core.save_state(plan, str(plan_path))
    print(f"✓ plan saved: {plan_path}")
    return entries


def print_summary(entries: List[Dict[str, Any]]) -> None:
    pending = [e for e in entries if e["status"] == "pending"]
    completed = [e for e in entries if e["status"] == "completed"]
    skipped = [e for e in entries if e["status"] == "skipped"]
    vulnerable = [e for e in entries if e.get("security_status") == "vulnerable"]
    eol = [e for e in entries if e.get("security_status") == "eol"]

    print("\n" + "=" * 78)
    print("PLAN SUMMARY")
    print("=" * 78)
    print(f"  Needs update:  {len(pending)}")
    print(f"  At baseline:   {len(completed)}")
    print(f"  Skipped:       {len(skipped)}")
    print(f"  Vulnerable:    {len(vulnerable)}")
    print(f"  v6 legacy:     {len(eol)}")
    print(f"  Total:         {len(entries)}")


def patch_one(dev: Dict[str, Any], cfg: Dict, creds: Dict[str, str],
              dry_run: bool, plan: Optional[Dict] = None) -> None:
    """Connect, check/pin, install. Never raises; updates dev['status']/notes."""
    ip = dev["ip"]
    if dry_run:
        print(f"  [dry-run] {dev.get('identity', ip)} ({ip}): "
              f"{dev.get('version_num', '?')} -> {dev.get('baseline', '?')}")
        return

    conn, transport = core.open_transport(ip, dev.get("ports") or [],
                                          creds["user"], creds["password"])
    if conn is None:
        dev["status"] = "failed"
        dev["notes"] = "cannot connect at patch time (SSH/API)"
        print("  ❌ cannot connect")
        return
    try:
        try:
            res = core.apply_update(conn, dev, cfg)
        except Exception as exc:
            dev["status"] = "failed"
            dev["notes"] = f"update check failed: {exc}"
            print(f"  ❌ {exc}")
            return

        dev["notes"] = "; ".join(res.get("notes", []))
        if res.get("error"):
            dev["status"] = "failed"
            dev["notes"] = "; ".join(x for x in (dev["notes"], res["error"]) if x)
            print(f"  ❌ {res['error']}")
            return
        if not res.get("install_needed"):
            if cfg["update"].get("routerboard", True):
                try:
                    if core.upgrade_firmware_if_needed(conn, dev, cfg):
                        dev["status"] = "rebooting"
                        core.save_state(plan, str(STATE_DIR / "plan.json"))
                        print("  ✓ RouterBOARD firmware upgrade sent (rebooting)")
                        return
                except Exception as exc:
                    dev["notes"] = "; ".join(x for x in [
                        dev.get("notes", ""),
                        f"RouterBOARD check failed: {exc}"] if x)
            dev["status"] = "completed"
            dev["notes"] = "; ".join(x for x in (dev["notes"], "nothing to install") if x)
            print("  ✓ already up to date")
            return

        dev["target_version"] = res.get("latest") or dev.get("baseline")
        if cfg["update"].get("method") == "npk":
            core.run_reboot(conn)
        else:
            core.run_install(conn)
        dev["status"] = "rebooting"
        dev["notes"] = f"install issued for {dev['target_version']}; rebooting"
        print(f"  ✓ install sent -> {dev['target_version']} (rebooting)")
    finally:
        conn.close()


def confirm_reboots(entries: List[Dict[str, Any]], cfg: Dict, enabled: bool = True) -> None:
    """Wait (in parallel) until each rebooting device stops answering."""
    rebooting = [e for e in entries if e["status"] == "rebooting"]
    if not rebooting or not enabled:
        return
    timeout = int(cfg["reboot"].get("offline_timeout", 240))
    print(f"\nWaiting for {len(rebooting)} device(s) to reboot "
          f"(up to {timeout}s, in parallel)...")

    def check(dev: Dict[str, Any]) -> bool:
        deadline = core.time.time() + timeout
        ports = dev.get("ports") or [22, 8728]
        while core.time.time() < deadline:
            if not any(core.port_open(dev["ip"], p, 2.0) for p in ports):
                return True
            core.time.sleep(2)
        return False

    with ThreadPoolExecutor(max_workers=min(32, len(rebooting))) as ex:
        results = list(ex.map(check, rebooting))
    for dev, went_down in zip(rebooting, results):
        if went_down:
            dev["status"] = "rebooted"
            dev["notes"] = "reboot confirmed; re-run this tool in ~10 min to verify version"
            print(f"  ✓ {dev.get('identity', dev['ip'])} rebooted")
        else:
            dev["status"] = "failed"
            dev["notes"] = "device never went offline after install"
            print(f"  ❌ {dev.get('identity', dev['ip'])} did not go offline")


def approve_and_patch(plan: Dict, cfg: Dict, creds: Dict[str, str],
                      assume_yes: bool, dry_run: bool, wait: bool = False) -> None:
    entries = plan["cpes"]
    pending = [e for e in entries if e["status"] == "pending"]
    if not pending:
        print("\n✓ No devices need approval.")
        return

    print(f"\n{'=' * 78}")
    print("PHASE 3: APPROVE & PATCH")
    print(f"{'=' * 78}")
    print(f"Baselines: v7 stable {plan['baselines']['v7']} | "
          f"v7 long-term {plan['baselines']['v7_longterm']} | "
          f"v6 legacy {plan['baselines']['v6']}")

    plan_path = STATE_DIR / "plan.json"
    for idx, dev in enumerate(pending):
        print(f"\n{'─' * 78}")
        print(f"[{idx + 1}/{len(pending)}] {dev.get('identity', '?'):<30} {dev['ip']:<15}")
        print(f"    Current:  {dev.get('version_num', '?')} ({dev.get('channel') or 'unknown'})")
        print(f"    Baseline: {dev.get('baseline', '?')}")
        print(f"    Security: {dev.get('security_note') or 'unknown'}")

        if assume_yes:
            answer = "1"
        else:
            answer = input("\n  [1=approve & patch, 0=skip, a=patch all remaining, q=quit]: "
                           ).strip().lower()

        if answer == "q":
            print("Stopped. Progress is saved.")
            return
        if answer == "0":
            dev["status"] = "skipped"
            core.save_state(plan, str(plan_path))
            print("  ⊘ skipped")
            continue
        if answer == "a":
            rest = [e for e in entries if e["status"] == "pending"]
            for sub in rest:
                print(f"\n  → {sub.get('identity', sub['ip'])}")
                patch_one(sub, cfg, creds, dry_run, plan)
                core.save_state(plan, str(plan_path))
            break
        if answer not in ("1", "y"):
            print("  unknown input, skipping")
            continue

        patch_one(dev, cfg, creds, dry_run, plan)
        core.save_state(plan, str(plan_path))

    if not dry_run:
        if wait:
            confirm_reboots(entries, cfg, enabled=True)
        else:
            core.mark_install_sent(entries)
        core.save_state(plan, str(plan_path))


def final_report(plan: Dict, dry_run: bool) -> None:
    entries = plan["cpes"]
    counts: Dict[str, int] = {}
    for e in entries:
        counts[e["status"]] = counts.get(e["status"], 0) + 1
    print("\n" + "=" * 78)
    print("FINAL REPORT")
    print("=" * 78)
    core.render_table(entries)
    for status in ("completed", "rebooted", "rebooting", "sent", "failed",
                   "skipped", "pending"):
        if counts.get(status):
            print(f"  {status:<12} {counts[status]}")
    if dry_run:
        print("\nDry run only - nothing was changed.")
    else:
        print("\nNext step: re-run this tool in ~10 minutes to verify versions.")
        if any(e.get("fw_present") for e in entries):
            print("RouterBOARD: after the reboot, run the tool again (or "
                  "`cpe_patcher.py firmware --auto`) to flash the matching "
                  "board firmware; it needs a second reboot.")
        print("Devices already at baseline show as 'completed'.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Scan, plan and patch MikroTik CPEs")
    ap.add_argument("--subnet", help="CIDR or IP range (otherwise prompt/config)")
    ap.add_argument("--user", help="RouterOS username (otherwise prompt/config)")
    ap.add_argument("--config", help="YAML config (default: config.yaml, else config.example.yaml)")
    ap.add_argument("--read-only", action="store_true", help="audit only; never changes devices")
    ap.add_argument("--yes", action="store_true", help="approve every pending device without prompting")
    ap.add_argument("--dry-run", action="store_true", help="show what would be done, change nothing")
    ap.add_argument("--wait", action="store_true",
                    help="wait for devices to go offline after install")
    ap.add_argument("--no-wait", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()

    cfg = core.load_config(config_path(args.config))

    print("\n" + "=" * 78)
    print("MIKROTIK CPE PATCH CYCLE")
    print("=" * 78)
    print("Scan → Plan → Approve → Patch → Confirm reboot")

    subnet = args.subnet or cfg["scan"].get("subnet")
    if not subnet:
        if not sys.stdin.isatty():
            raise SystemExit("subnet required: pass --subnet or set scan.subnet")
        subnet = input("\n  Enter subnet/IP range (e.g. 192.168.1.0/24): ").strip()
    if not subnet:
        print("❌ Subnet is required")
        return 1

    read_only = pick_account(args.read_only, assume_yes=args.yes)
    user = args.user or cfg["credentials"].get("username")
    if not user:
        if not sys.stdin.isatty():
            raise SystemExit("username required: pass --user or set credentials.username")
        user = input("  Username: ").strip()
    if not user:
        print("❌ Username is required")
        return 1
    # Resolve password from env or getpass prompt.
    args.user = user
    creds = core.resolve_credentials(cfg, args)

    try:
        entries = audit_with_plan(cfg, subnet, creds["user"], creds["password"])
    except KeyboardInterrupt:
        print("\ninterrupted - nothing was changed")
        return 130

    core.render_table(entries)
    print_summary(entries)

    if read_only:
        print("\n📋 READ-ONLY: no changes made.")
        return 0

    if not any(e["status"] == "pending" for e in entries):
        print("\n✓ Nothing to patch.")
        return 0

    plan = core.load_state(str(STATE_DIR / "plan.json"))
    if args.dry_run:
        print("\nDRY RUN - no commands will be sent.")
        for e in plan["cpes"]:
            if e["status"] == "pending":
                print(f"  {e.get('identity', e['ip'])}: {e.get('version_num')} -> {e.get('baseline')}")
        return 0

    approve_and_patch(plan, cfg, creds, args.yes, args.dry_run,
                      wait=args.wait and not args.no_wait)
    final_report(plan, args.dry_run)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\ninterrupted - state saved in state/")
        sys.exit(130)
