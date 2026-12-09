#!/usr/bin/env python3
"""
Single-device check / optional patch.

Default is read-only: it connects, prints the device details and the baseline it
would move to.  Add --install to actually send the update (and --yes to skip the
confirmation).

    python3 test_patch.py --ip 192.0.2.10 --user admin
    python3 test_patch.py --ip 192.0.2.10 --user admin --install
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cpe_patcher as core


def default_config() -> str | None:
    for name in ("config.yaml", "config.example.yaml"):
        p = Path(__file__).resolve().parent / name
        if p.exists():
            return str(p)
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Check or patch one RouterOS device")
    ap.add_argument("--ip", required=True, help="device IP/hostname")
    ap.add_argument("--user", help="RouterOS username")
    ap.add_argument("--config", default=default_config())
    ap.add_argument("--baseline", help="override target version")
    ap.add_argument("--channel", help="override update channel (stable / long-term)")
    ap.add_argument("--install", action="store_true", help="actually send the update")
    ap.add_argument("--wait", action="store_true",
                    help="wait for the device to go offline after install")
    ap.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    args = ap.parse_args()

    cfg = core.load_config(args.config)
    args.user = args.user or cfg["credentials"].get("username") or input("Username: ").strip()
    if not args.user:
        print("❌ Username is required")
        return 1
    creds = core.resolve_credentials(cfg, args)

    print(f"Device: {args.ip}")
    ports = core.probe_ports(args.ip, cfg["scan"]["ports"], cfg["scan"]["timeout"])
    print(f"Open ports: {ports or 'none'}")
    conn, transport = core.open_transport(args.ip, ports, creds["user"], creds["password"])
    if conn is None:
        print("❌ Could not connect (SSH 22 / API 8728 / API-SSL 8729)")
        return 1

    try:
        info = core.fetch_device_info(conn)
        print(f"Identity:  {info.get('identity') or '?'}")
        print(f"Version:   {info.get('version') or '?'}")
        print(f"Board:     {info.get('board') or '?'}  ({info.get('arch') or '?'})")
        print(f"Channel:   {info.get('channel') or '?'}  via {transport}")

        version = info.get("version_num") or ""
        major = int(version.split(".")[0]) if version.split(".")[0].isdigit() else 0
        channel = args.channel or info.get("channel") or "stable"
        baseline = args.baseline or core.baseline_for(major, channel, cfg)
        security, note = core.security_status(version, channel, cfg)
        print(f"Security:  {security} - {note}")
        print(f"Target:    {baseline or 'unmanaged'}")
    finally:
        conn.close()

    if not args.install:
        print("\nRead-only check. Add --install to apply the update.")
        return 0
    if not baseline:
        print("❌ No baseline for this RouterOS major; refusing to patch.")
        return 1
    if not args.yes:
        answer = input(f"\nType 'yes' to update {args.ip} to {baseline}: ").strip().lower()
        if answer != "yes":
            print("Cancelled.")
            return 1

    conn, transport = core.open_transport(args.ip, ports, creds["user"], creds["password"])
    if conn is None:
        print("❌ Lost connection before patching")
        return 1
    cpe = dict(info)
    cpe.update({"ip": args.ip, "ports": ports, "major": major,
                "channel": channel, "baseline": baseline})
    try:
        res = core.apply_update(conn, cpe, cfg)
        print("  " + "; ".join(res.get("notes", [])))
        if res.get("error"):
            print(f"❌ Could not determine update state: {res['error']}")
            return 2
        if not res.get("install_needed"):
            print("✓ Nothing to install")
            return 0
        if cfg["update"].get("method") == "npk":
            core.run_reboot(conn)
        else:
            core.run_install(conn)
    finally:
        conn.close()

    if args.wait:
        print("Waiting for the device to go offline ...")
        if core.wait_offline(cpe, cfg):
            print("✓ Device rebooted. Re-run this check in a few minutes to confirm the version.")
            return 0
        print("⚠️  Device did not go offline within the timeout; check it manually.")
        return 2
    print("✓ Update sent. Re-run this check in a few minutes to verify the version.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\ninterrupted")
        sys.exit(130)
