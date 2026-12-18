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

Hosts come from `/etc/hosts` (loopback entries, comments and duplicates are skipped; `exclude` leaves out more).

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

## Configuration

Everything is optional. Without a settings file every name in `/etc/hosts` (except loopback) is collected.

`/etc/sentinel/overhealth.conf` (or `SENTINEL_OVERHEALTH_CONFIG`, or `--config`):

```ini
[overhealth]
exclude = nas, printer, ^lab-      ; case-insensitive regular expressions on the host name, a match is skipped
workers = 10
ssh_key = /opt/sentinel-overhealth/conf/id_ed25519
hosts_file = /etc/hosts
```

Command line: `-w N` workers, `-x REGEX` skip hosts (repeatable, adds to `exclude`), `-H FILE` hosts file, `-c` plain output.

**SSH.** Only the collector's own key is offered (`IdentitiesOnly=yes`, no ssh-agent), a changed host key is refused and a new one is remembered on the first connection.

**Exit code.** `0` at least one host was collected, `1` none was (so a broken collection shows as a failed unit), `2` it could not start (no key, no hosts).

**Limits.** The audit section uses `apt-get` and `debsecan`: on a host without them (RHEL and derivatives) `audit.log` says nothing useful, use the agent there. Home Assistant is not collected (it needed a long-lived token): connect it to Sentinel through webhooks.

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
