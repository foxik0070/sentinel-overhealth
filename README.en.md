# Sentinel Atomic Fetch Orchestrator

Centralized, atomic telemetry collection from all Sentinel infrastructure nodes. Replaces the legacy suite of bash scripts with a single Python 3 orchestrator.

## Key Features

* **Single-Session SSH Multiplexing:** One SSH connection per node. All remote commands run in a single stream, parsed locally.
* **Atomic Writes:** Files are staged in `.collect_tmp` within the log directory before an atomic `os.replace()` swap — prevents cross-device link errors (tmpfs `/tmp`) and guarantees the monitoring daemon never reads a partial file.
* **Zero External Dependencies:** Standard library only (`urllib.request` for HA API).
* **Dual Output Modes:**
  * **Standard:** ANSI-colored TUI for interactive use.
  * **Clean (`-c` / `--clean`):** No ANSI sequences — required for Systemd/Cron.

## Prerequisites

* Python 3.12+
* SSH Ed25519 key at `conf/id_ed25519`
* Read access to `/etc/hosts` (node list)
* `/etc/sentinel/config.yaml` (Home Assistant URL and token)

## Usage

```bash
# Interactive run with colored output
./sentinel_orchestrator.py

# Automated run (Systemd timer, every 55 minutes)
./sentinel_orchestrator.py --clean
```

## Collected Metrics

All payloads are atomically written to `/var/log/sentinel/logs/`:

| File | Content |
|---|---|
| `availability.log` | ICMP ping status per node (independent of SSH) |
| `capacity.log` | Filesystems above 85% usage |
| `storage.log` | ZFS pool health (`zpool status -x`) |
| `services.log` | Failed systemd units |
| `system.log` | journalctl errors from the last 60 minutes (priorities 0–4) |
| `temperature.log` | Peak thermal zone temperature per node |
| `ports.log` | Listening ports (`ss -tuln`), change detection against baseline |
| `security.log` | Fail2ban jail statistics |
| `secure.log` | Failed SSH attempts from `auth.log` (Invalid user, Failed password) |
| `audit.log` | Pending apt upgrades, debsecan CVE count, reboot-required flag |
| `homeassistant.log` | Filtered HA API entities (see below) |

### Home Assistant Entity Filter

Instead of dumping all entities (typically 3,000+), only those consumed by the `ha_detector` plugin are fetched:

- **Updates** – `update.*` (HA core, add-ons, HACS, Zigbee firmware)
- **Backups** – HA backup manager state (`sensor.backup_*`, `event.backup_*`)
- **Batteries** – Low-battery binary sensors (`*_battery_plus_low`)
- **Disk temperatures** – SMART temps for HDD/SSD/NVMe on servers
- **Voltage** – Mains voltage from smart plugs, UPS (Eaton)

Excluded: `switch.*`, `device_tracker.*`, Uptime Kuma PBS monitoring, RPi network stats, Zigbee battery voltage (mV), Xiaomi battery sensors.

## Configuration (`/etc/sentinel/config.yaml`)

```yaml
homeassistant:
  url: http://<ha-ip>:8123
  token: <long-lived-access-token>
```

## Systemd Timer

Collection runs every 55 minutes via `sentinel-collector.timer` + `sentinel-collector.service`.

The journalctl window in the SYSTEM section is set to 60 minutes — a deliberate 5-minute overlap to prevent gaps between collection cycles.
