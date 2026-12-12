# Sentinel Overhealth
![sentinel-overhealth](sentinel_overhealt.png)
![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-cyan.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Mode](https://img.shields.io/badge/mode-pull%20collector-blue)

**Pull collector for hosts without an agent.** Overhealth connects to the
hosts over SSH, runs one collection script per host and writes the results as
log files that the detectors of [Sentinel](https://github.com/foxik0070/Sentinel)
read. It complements [sentinel-agent](https://github.com/foxik0070/sentinel-agent)
on machines where installing an agent is not possible or wanted.

## How it works

- **One SSH session per host.** All remote commands run as a single script
  over `bash -s`; the output is split into sections and parsed locally.
- **Parallel.** A thread pool (20 workers by default) polls the hosts at once.
- **Atomic writes.** Files are staged in `.collect_tmp` inside the log
  directory and swapped in with `os.replace()`, so Sentinel never reads a
  half-written file.
- **Healthy hosts are reported too.** Sections that describe the current state
  (capacity, storage, services, temperature, ports, audit) always carry a
  `SERVER: <host>` header, so Sentinel can close earlier findings of a host
  that is fine now.
- **Standard library only**: `ssh` and `ping` from the system.

Hosts come from `/etc/hosts` (loopback entries and duplicates are skipped).

## Collected data

Written to `/var/log/sentinel/logs/`:

| File | Content |
|---|---|
| `availability.log` | ping state per host (independent of SSH) |
| `capacity.log` | filesystems above 85 % |
| `storage.log` | ZFS pool health (`zpool status -x`) |
| `services.log` | failed systemd units |
| `system.log` | journal errors of the last 60 minutes (priorities 0–4) |
| `temperature.log` | highest thermal zone temperature |
| `ports.log` | listening ports (`ss -tuln`) |
| `security.log` | fail2ban jail statistics |
| `secure.log` | failed SSH logins (`Invalid user`, `Failed password`) |
| `audit.log` | pending apt upgrades, debsecan CVE count, reboot-required flag |
| `homeassistant.log` | selected Home Assistant entities (optional, see below) |

The journal window is 60 minutes while the timer runs every 55 minutes: the
overlap prevents gaps between runs.

## Installation

Packages (`.deb`, `.rpm`) are attached to the releases. The package installs
the code to `/opt/sentinel-overhealth` and a oneshot unit. Run it from a timer,
for example the `sentinel-collector.timer` in this repository (every 55
minutes).

The SSH key is expected at `/opt/sentinel-overhealth/conf/id_ed25519`
(never commit it). The collector logs in as `root` with `BatchMode=yes`.

```bash
/opt/sentinel-overhealth/sentinel_orchestrator.py        # interactive, coloured output
/opt/sentinel-overhealth/sentinel_orchestrator.py -c     # clean output for systemd/cron
/opt/sentinel-overhealth/sentinel_orchestrator.py -w 8   # 8 parallel workers
```

## Home Assistant (optional)

When `/etc/sentinel/config.yaml` has a `homeassistant` block with `url` and
`token`, the collector also reads `/api/states` and keeps only entities the
Home Assistant detector uses (updates, backups, low batteries, disk
temperatures, mains voltage). Sentinel itself recommends connecting Home
Assistant through webhooks instead of a token. Without the block this part
is skipped.

## Overhealth or agent?

| | sentinel-overhealth | sentinel-agent |
|---|---|---|
| Model | pull (central → hosts) | push (host → Sentinel) |
| Deployment | one instance | one per host |
| Needs | SSH as root to every host | outbound HTTPS from the host |
| On the host | nothing | Python daemon |

## Tests

```bash
python3 -m pytest tests
```

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the
software for any noncommercial purpose. Commercial use requires written
permission from the author. Contributions are welcome as pull requests; the
author decides what is merged.

Copyright © 2026 foxik0070.
