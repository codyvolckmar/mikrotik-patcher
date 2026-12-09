#!/usr/bin/env python3
"""
Find devices that only expose Winbox (8291/8292) and have no SSH or API.
Those cannot be patched remotely by this tool.
"""
import json
from pathlib import Path

STATE_DIR = Path(__file__).parent / "state"
SCAN_FILE = STATE_DIR / "scan.json"

if not SCAN_FILE.exists():
    print(f"❌ {SCAN_FILE} not found. Run: python3 cpe_patcher.py scan --subnet <cidr>")
    raise SystemExit(1)

scan = json.loads(SCAN_FILE.read_text())
devices = scan.get("hosts", [])
winbox_only = []
for device in devices:
    if not device.get("mikrotik"):
        continue
    ports = device.get("ports", [])
    has_winbox = any(p in ports for p in (8291, 8292))
    has_remote_login = any(p in ports for p in (22, 8728, 8729))
    if has_winbox and not has_remote_login:
        winbox_only.append(device)

print(f"\n{'=' * 80}")
print("WINBOX-ONLY DEVICES (8291/8292 open; no SSH 22 or API 8728/8729)")
print(f"{'=' * 80}\n")

if not winbox_only:
    print("✓ None found.\n")
    raise SystemExit(0)

print(f"Found {len(winbox_only)} device(s):\n")
print(f"{'IP':<16} {'Ports':<20} {'SSH Banner':<30}")
print(f"{'─' * 16} {'─' * 20} {'─' * 30}")
for device in winbox_only:
    print(f"{device.get('ip', '?'):<16} "
          f"{','.join(str(p) for p in device.get('ports', [])):<20} "
          f"{(device.get('ssh_banner') or 'N/A'):<30}")

print(f"\nOptions for these {len(winbox_only)} device(s):")
print("  1. Enable SSH or the API on the device (via Winbox)")
print("  2. Patch manually via Winbox")
print("  3. Use the NPK method after enabling SSH\n")
