# Sentinel Overhealth
![sentinel-overhealth](sentinel_overhealt.png)
![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)
![Python](https://img.shields.io/badge/python-3.13%2B-blue)
![Mode](https://img.shields.io/badge/mode-pull%20orchestrator-blue)

**Central pull orchestrator for multi-node log collection.**

Sentinel Overhealth complements [sentinel-agent](https://github.com/foxik0070/sentinel-agent) with a centralized SSH-based pull approach. It connects to monitored nodes via SSH, executes collection scripts, and POSTs results to [Sentinel Commander](https://github.com/foxik0070/Sentinel). Runs as a cron job or systemd timer every 5 minutes.

---

## Features

- **20 concurrent workers** via `ThreadPoolExecutor` — polls all nodes in parallel
- **SSH multiplexing** — single-session stdin piping, no per-command shell overhead
- **11 log types collected** per node — system, security, services, storage, temperature, audit, availability, capacity, HA, ports, network
- **Atomic file writes** — no partial reads by Sentinel on the other end
- **Home Assistant API** — optional pull from HA REST API alongside SSH nodes
- **Stateless** — no local database, safe to restart at any time

---

## Quick Start

### Requirements

- Python 3.13+
- SSH access (root or sudo) to monitored nodes
- SSH key configured (no password auth)
- Running [Sentinel Commander](https://github.com/foxik0070/Sentinel) instance

### Install

```bash
git clone https://github.com/foxik0070/sentinel-overhealth /opt/sentinel-overhealth
cd /opt/sentinel-overhealth
pip install paramiko requests
```

### Configure

Edit `sentinel_orchestrator.py` — set the node list and Sentinel URL at the top:

```python
SENTINEL_URL = "http://192.168.1.100:5050"
SENTINEL_TOKEN = "CHANGE_ME"       # API token from Sentinel web UI → API Keys

NODES = [
    {"host": "192.168.1.10", "user": "root"},
    {"host": "192.168.1.11", "user": "root"},
]
```

Place your SSH private key in a secure location (not in the repo):

```bash
mkdir -p /etc/sentinel-overhealth/
cp ~/.ssh/id_ed25519 /etc/sentinel-overhealth/id_ed25519
chmod 600 /etc/sentinel-overhealth/id_ed25519
```

### Schedule (systemd timer — recommended)

```bash
cp sentinel-collector.service /etc/systemd/system/
cp sentinel-collector.timer   /etc/systemd/system/
systemctl enable --now sentinel-collector.timer
```

Or via cron:

```
*/5 * * * * /usr/bin/python3 /opt/sentinel-overhealth/sentinel_orchestrator.py
```

---

## Architecture

```
sentinel_orchestrator.py
│
├── ThreadPoolExecutor (20 workers)
│   ├── Node 01 ──SSH──► bash payload ──► parse ──► POST /api/v1/agent/ingest
│   ├── Node 02 ──SSH──► bash payload ──► parse ──► POST /api/v1/agent/ingest
│   └── ...
└── Home Assistant API ──HTTP──► parse ──► POST /api/v1/agent/ingest
```

---

## vs. sentinel-agent

| | sentinel-overhealth | sentinel-agent |
|---|---|---|
| Model | Pull (central → nodes) | Push (node → central) |
| Deployment | One instance, central | One per monitored node |
| SSH required | Yes (on central) | No |
| Node install | Nothing | Python daemon |
| Best for | Nodes you can SSH into | Nodes that push outbound |

---

## Documentation

Full documentation: **https://sentinel-docs.example.com**

---

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 foxik0070.
