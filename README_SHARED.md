# MikroTik CPE Patch Cycle — field guide

The full documentation now lives in **[README.md](README.md)**. This page is the
short checklist to keep beside you during a maintenance window.

Service install:
   `curl -fsSL https://raw.githubusercontent.com/codyvolckmar/mikrotik-patcher/main/install.sh | sudo bash -s -- --iface eth0`

Manual setup:
1. `bash setup.sh`
2. Audit: `.venv/bin/python patch_cycle.py --subnet <cidr> --read-only`
   — or use the browser UI: `.venv/bin/python web_ui.py --open`
   (LAN: `.venv/bin/python web_ui.py --iface eth0`)
3. Review vulnerable / update / unreachable / Winbox-only devices.
4. Pilot one: `.venv/bin/python test_patch.py --ip <ip> --user admin` then
   `--install` if it looks right.
5. Patch: `.venv/bin/python patch_cycle.py --subnet <cidr>`
6. Wait ~10 minutes, then audit again. If it flags firmware, run
   `.venv/bin/python cpe_patcher.py firmware --auto` (second reboot).
7. Verify with a final read-only audit.

Passwords come from `MIKROTIK_PASSWORD` or an interactive prompt. They are not
stored. Use a read-only account for step 2.

If something looks wrong, stop and check `state/plan.json`; progress is saved
after every device and the cycle can be resumed.
