# MikroTik CPE Patch Cycle

Scan, audit and patch a fleet of MikroTik RouterOS CPEs, with a human approving
each device before anything changes.

The tool has one patching code path (`cpe_patcher.py`). The interactive wizard
(`patch_cycle.py`), the local web UI (`web_ui.py`) and the CLI are thin front
ends over it.

- **Audit first** — read versions and security posture without changing anything.
- **Approve per device** — `1` patch, `0` skip, `a` patch the rest, `q` quit.
- **Verify by re-running** — devices that reached baseline show as `completed`.

## Install as a service (Linux/systemd)

One line, localhost-only:

```bash
curl -fsSL https://raw.githubusercontent.com/codyvolckmar/mikrotik-patcher/main/install.sh | sudo bash
```

To bind the web UI to a LAN interface:

```bash
curl -fsSL https://raw.githubusercontent.com/codyvolckmar/mikrotik-patcher/main/install.sh \
  | sudo bash -s -- --iface eth0
```

The installer:

- Clones/updates the repo in `/opt/mikrotik-patcher`
- Creates a locked `mikrotik-patcher` system user
- Builds `.venv`, installs requirements, and creates `config.yaml`
- Installs and enables a hardened `mikrotik-patcher.service`
- Starts the web UI on port `8765`

Manage it with:

```bash
systemctl status mikrotik-patcher
journalctl -u mikrotik-patcher -f
systemctl restart mikrotik-patcher
```

Edit `/opt/mikrotik-patcher/config.yaml` for baselines/subnet. Re-run the same
one-line installer to update. Options: `--host`, `--iface`, `--port`, `--dir`,
`--branch`, `--no-start`.

Uninstall:

```bash
curl -fsSL .../install.sh | sudo bash -s -- --uninstall
# add --purge to also remove /opt/mikrotik-patcher and the service user
```

The service binds to `127.0.0.1` by default. `--iface eth0` exposes it on that
LAN interface; it has no login, and its token only prevents cross-site requests.
Firewall it to trusted management hosts.

## Quick start (manual / development)

```bash
bash setup.sh                 # creates .venv + config.yaml
```

Audit the network (no changes):

```bash
.venv/bin/python patch_cycle.py --subnet 192.168.1.0/24 --read-only
```

Pilot one device:

```bash
.venv/bin/python test_patch.py --ip 192.168.1.10 --user admin
# add --install when you are ready to change that one device
```

Run the cycle:

```bash
.venv/bin/python patch_cycle.py --subnet 192.168.1.0/24
```

Then wait ~10 minutes and run the read-only audit again to confirm versions.
If the audit shows RouterBOARD firmware updates, run:

```bash
.venv/bin/python cpe_patcher.py firmware --auto
```

`python3 patch_cycle.py` also works after setup: the script re-executes itself
inside `.venv` if the dependencies are not available in the current interpreter.

## RouterBOARD firmware

RouterOS and RouterBOARD firmware are separate. Each RouterOS release bundles a
matching board firmware, but it only becomes installable **after the RouterOS
upgrade has rebooted** into the new release. The tool handles this as two passes:

1. `patch` installs RouterOS and reboots. (With no `--wait`, it records `sent`.)
2. After the device is back, `audit`/`plan` marks it `fw_status=upgrade`, and
   `cpe_patcher.py firmware --auto` flashes the board.

The firmware pass logs in, compares `current-firmware` with `upgrade-firmware`,
runs `/system routerboard upgrade` (answering the `y` prompt), then reboots.
A normal `patch` run also does this automatically when RouterOS is already
current, so re-running `patch` after the reboot has the same effect.

Set `update.routerboard: false` to skip the firmware phase. Devices without a
RouterBOARD (CHR/x86) report `none`.

## IP changes and verification

CPE addresses often change when a device reboots, so verification does **not**
poll the old IP. `audit`/`plan` rescans the configured range and matches each
device by:

1. RouterBOARD serial number (preferred),
2. the full set of interface MAC addresses,
3. a unique device identity name.

When a match is found at a new address, the plan records `previous_ip` and
`ip_changed`; the web table shows “was <old IP>”, and the activity log notes the
move. Searching by serial, MAC or the old IP also finds the device.

In-flight devices (`sent`, `rebooting`, `rebooted`) that are not found in the
new scan are kept as **missing** instead of disappearing, so you can decide
whether they are offline or moved outside the scanned range. Completed devices
that are no longer present are dropped from the fresh plan.

## Web UI

If you prefer a browser:

```bash
.venv/bin/python web_ui.py --open          # localhost only
.venv/bin/python web_ui.py --iface eth0    # bind to a LAN interface
```

Patching, firmware and the per-device audit reads use up to
`update.max_parallel` workers (default 5). **Emergency stop** stops starting new
devices and closes active connections; any install already accepted still
reboots.

It serves a single-page UI on port 8765 (`http://127.0.0.1:8765/` by default,
or the interface address with `--iface`):

1. Enter the network, username and password, then **Scan & audit**.
2. Review status and current/baseline version.
3. Use the search box to match a device name, IP, board or version. Click a
   summary chip — **need update**, **vulnerable**, **awaiting verify**,
   **firmware**, **at baseline**, **skipped** or **failed** — to combine a
   status filter with the search. Click the active chip again (or **total**)
   to show everything.
4. Tick devices, or use **Select pending**, **Select visible** or **Select
   firmware**; then press **Patch selected** or **Upgrade firmware**.
5. After the RouterOS reboot, use the **firmware** chip, tick those devices and
   press **Upgrade firmware**.
6. Use **Retry failed** to put failed/missing devices back in the queue. A
   missing device is only patched if its serial/MAC still matches the old
   record at that IP; otherwise it is refused as a likely reassigned address.
7. Hover a status for the failure reason and the IP for “last checked”; press
   `/` to focus search and `Esc` to clear it. **Export CSV** and **Download
   log** save the current results and activity log.
8. Watch progress and the activity log; results are saved to `state/plan.json`.
   Installs are sent without blocking; re-run the audit in ~10 minutes to
   verify versions. Use `--wait` on the CLI if you explicitly want to block.

The last plan is reloaded after a restart (the activity log shows
`Loaded N device(s)`). Credentials are not persisted, so after a restart use
**Unlock patching** to enter them without rescanning.

Starting a new audit replaces the current results. The browser asks for
confirmation, and the previous plan is copied to `state/plan.previous.json`.

The server binds to `127.0.0.1` by default and is a single-user local tool.
There is no login, but every API request needs a random per-start token embedded
in the page. That token stops cross-site request forgery, **not** another user on
the same LAN. Binding to a LAN interface makes the patcher reachable by anyone
who can connect to that port; restrict it with a firewall/VPN, or use an SSH
tunnel (`ssh -L 8765:127.0.0.1:8765 user@host`). A non-loopback `--host` also
requires `--allow-remote`. Credentials live in server memory only;
**Clear results** or restarting forgets them.

## Recommended sequence for a maintenance window

1. **Audit** with a read-only RouterOS account. Review the **need update**
   filter and the list of unreachable/Winbox-only devices.
2. **Dry run** the wizard (`--dry-run`) to see each current → target pair.
3. **Pilot** one low-risk CPE with `test_patch.py --install`.
4. **Patch** the fleet with the wizard (or `--yes` only if you really mean it).
5. **RouterBOARD firmware**: after the RouterOS reboot, run the audit again and
   then `cpe_patcher.py firmware --auto` for devices showing an upgrade. This
   needs a second reboot.
6. **Verify** with another read-only audit. Rebooted CPEs sometimes change IP;
   scan the management range that is stable.

## Commands

| Command | Purpose |
| --- | --- |
| `web_ui.py` | Local browser UI for scan/audit/approve/patch |
| `patch_cycle.py` | Interactive scan → plan → approve → patch (verify by re-audit) |
| `test_patch.py --ip IP` | Inspect one device; `--install` to patch it |
| `cpe_patcher.py audit --subnet CIDR` | Read-only scan + version report |
| `cpe_patcher.py scan --subnet CIDR` | Discover devices, write `state/scan.json` |
| `cpe_patcher.py plan --user NAME` | Read versions, compute gaps, write `state/plan.json` |
| `cpe_patcher.py patch --user NAME` | Approve/patch RouterOS from an existing plan |
| `cpe_patcher.py firmware --auto` | Flash RouterBOARD firmware after the RouterOS reboot |
| `cpe_patcher.py report` | Show the last plan |
| `cpe_patcher.py inventory --out hosts.ini` | Export pending devices for Ansible |
| `winbox_only.py` | List devices with Winbox but no SSH/API |

Run the CLI examples below with `.venv/bin/python` (or activate the venv first).

Useful flags:

```bash
python3 patch_cycle.py --subnet 10.0.0.0/24 --read-only   # audit only
python3 patch_cycle.py --subnet 10.0.0.0/24 --dry-run    # show targets, no changes
python3 patch_cycle.py --subnet 10.0.0.0/24 --yes        # approve all (careful)
python3 patch_cycle.py --wait                            # wait for devices to go offline
python3 cpe_patcher.py audit --subnet 10.0.0.0/24 --json --out state/audit.json
.venv/bin/python web_ui.py --open                         # browser UI
```

Credentials come from `--user` + the `MIKROTIK_PASSWORD` environment variable, or
an interactive password prompt. They are never written to config or state files.

## Baselines

Defaults live in `cpe_patcher.py` and `config.example.yaml`. They are
**refreshed automatically** from MikroTik's upgrade feeds and cached for six
hours in `state/versions.json`; the values below are the offline fallback.

| Branch | Fallback baseline |
| --- | --- |
| RouterOS 7 stable | `7.25.3` |
| RouterOS 7 long-term | `7.24.8` |
| RouterOS 6 (legacy) | `6.49.24` |

Baselines are a **planning policy**: `scan`/`plan` use them to decide which
devices are candidates. Actual patching follows the channel the device is
already on — it runs `check-for-updates` and installs whatever that channel
offers. `update.preserve_channel: true` is the default.

Set `update.pin_baseline: true` only if you deliberately want to force
`baselines.v7`/`v7_longterm` (v7 only). v6 has no version pin in the updater; use
`update.method: npk` if you need an exact v6 package (requires SSH/SFTP).

Patching still follows each device's own channel, so a stale baseline never
pins a device to an old release. Set `baselines.auto_refresh: false` to keep the
configured versions fixed; `baselines.cache_ttl` controls how often the feeds
are checked (default 21600 seconds). With no internet access the tool uses the
cached values, then the configured fallbacks.

**Check these numbers before a fleet run.** They are configuration, not eternal
truths.

The **vulnerable** / **v6 legacy** summary filters use the configured CVE fix
thresholds and RouterOS major. They are not a live vulnerability scan.

## Configuration

`setup.sh` copies `config.example.yaml` to `config.yaml`. The wizard prefers
`config.yaml` and falls back to `config.example.yaml`.

```yaml
scan:
  subnet: 192.168.1.0/24
  ports: [22, 8291, 8728, 8729]
  threads: 128
  timeout: 0.7

update:
  method: auto          # auto = built-in updater; npk = SFTP upload (exact pin, SSH only)
  preserve_channel: true   # keep stable/long-term/testing and install its latest
  pin_baseline: false      # true = force the baseline versions instead
  channel: stable          # only when preserve_channel is false or channel is unknown

reboot:
  offline_timeout: 240
```

`state/` holds `scan.json` and `plan.json`; it is git-ignored. Delete it to start
fresh.

## Troubleshooting

**No devices found**
- Confirm the scan range and that you are scanning the management network.
- Ports 8728/8729 may be disabled; SSH 22 or Winbox 8291 should still show up.

**`auth-failed` / `no transport`**
- Wrong credentials, or the device only exposes Winbox. Run `winbox_only.py`.
- Enable SSH or the API on the device, or patch it manually via Winbox.

**`version pin not supported`**
- Some early v7 builds ignore `set version=`. The device still updates to the
  latest release on its channel, which includes the security fix.

**Device did not go offline**
- The install may not have been accepted. Log in and check
  `/system package update print` and `/log print`.
- Reboot detection uses the ports recorded during the scan.

**Device rebooted but still shows the old version**
- Re-run the audit after 10 minutes. If it still shows old, check the updater
  state on the device; the mirror may not have the package yet.

## Security notes

- Prefer a **read-only account** for audits; patching requires a
  **write/full** account.
- Prefer **SSH (22) or API-SSL (8729)** over plaintext API (8728).
- SSH host keys are accepted on first use (`AutoAddPolicy`) and API-SSL accepts
  RouterOS's self-signed certificate. This tool is built for trusted management
  networks, not the public internet.
- `inventory --include-pass` writes a plaintext password. It warns, and sets
  file mode `0600`, but delete the file after use.
- The web UI is localhost-only by default. `--iface eth0` intentionally exposes
  it on that LAN interface. Its token stops cross-site request forgery, not
  another user on the LAN, so restrict access with a firewall/VPN or an SSH
  tunnel. Never bind it to a public interface.
- `test_patch.py` no longer contains a hard-coded CPE; always pass `--ip`.

## Development

```bash
python3 -m py_compile cpe_patcher.py patch_cycle.py test_patch.py winbox_only.py
python3 -m unittest discover -s tests -v
```

The tests are offline and use a fake transport; no RouterOS device required.

## Files

```
patch_cycle.py       Interactive wizard (terminal)
web_ui.py            Local browser UI (scan/audit/approve/patch)
install.sh           One-line installer / updater + systemd service
deploy/              systemd unit template
test_patch.py        One-device audit / optional patch
winbox_only.py       Devices with no remote login path
cpe_patcher.py       Core library + CLI (scan/audit/plan/patch/report/inventory)
config.example.yaml  Configuration template (setup.sh copies to config.yaml)
setup.sh             Creates .venv, installs deps, creates config.yaml
ansible/             Optional Ansible check/patch playbook
tests/               Offline regression tests
```

## License

No LICENSE file is included in this repository. Add one before redistributing.
