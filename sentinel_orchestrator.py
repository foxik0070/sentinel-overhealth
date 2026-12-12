#!/usr/bin/env python3
"""
SENTINEL ATOMIC FETCH ORCHESTRATOR (PYTHON EXPERT EDITION)
==============================================================================
Optimized network IO via single-session SSH multiplexing & ThreadPool Concurrency.
Features ansi-colored TUI output and a strict clean text mode for cron/logging.
Safe atomic file swaps prevent daemon race conditions.
"""

import os
import re
import json
import subprocess
import argparse
import urllib.request
from datetime import datetime
import concurrent.futures

# --- Configuration Paths ---
LOG_DIR = "/var/log/sentinel/logs"
CONFIG_FILE = "/etc/sentinel/config.yaml"
SSH_KEY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "conf/id_ed25519")
TMP_DIR = os.path.join(LOG_DIR, ".collect_tmp")

LOG_TYPES = [
    "availability", "capacity", "storage", "services", 
    "system", "temperature", "ports", "security", "secure", "audit", "homeassistant"
]
# Sections holding the full state of a host (not events over a window): a
# healthy host still gets its header, so the detector can close earlier findings.
SNAPSHOT_TYPES = ["capacity", "storage", "services", "temperature", "ports", "audit"]

# --- Remote Shell Script Payload ---
SSH_SCRIPT_PAYLOAD = r"""
echo "===SYSTEM==="
journalctl --since "60 minutes ago" -p 0..4 --no-pager 2>/dev/null

echo "===SERVICES==="
systemctl list-units --state=failed --no-pager --plain 2>/dev/null | grep '\.service'

echo "===CAPACITY==="
df -hl 2>/dev/null | grep -vE "^tmpfs|cdrom|loop|udev|efivar" | awk 'NR>1 && int($5) > 85 {print $0}'

echo "===PORTS==="
ss -tuln 2>/dev/null

echo "===TEMPERATURE==="
cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null | sort -nr | head -n 1

echo "===SECURITY==="
if command -v fail2ban-client >/dev/null; then 
    jails=$(fail2ban-client status 2>/dev/null | grep 'Jail list:' | sed 's/.*Jail list://;s/,//g');
    for j in $jails; do fail2ban-client status $j 2>/dev/null; done;
fi

echo "===SECURE==="
if [ -f /var/log/auth.log ]; then
    tail -n 1000 /var/log/auth.log | grep -E "sshd.*(Invalid user|Failed password)"
else
    journalctl _COMM=sshd --since "1 hour ago" --no-pager 2>/dev/null | grep -E "(Invalid user|Failed password)"
fi

echo "===AUDIT==="
echo -n "UPDATES: "; apt-get -s upgrade 2>/dev/null | grep -c '^Inst';
if command -v debsecan >/dev/null; then echo -n "VULN: "; debsecan --suite=$(lsb_release -cs 2>/dev/null) --only-match 2>/dev/null | grep -c 'high'; fi;
if [ -f /var/run/reboot-required ]; then echo "REBOOT: REQUIRED"; fi

echo "===STORAGE==="
if command -v zpool >/dev/null; then
    zpool status -x 2>/dev/null
fi

# Safety net: never return exit code 1 (e.g. when the last grep finds nothing)
exit 0
"""

class ColorPrinter:
    def __init__(self, clean_mode=False):
        self.C_BLUE = "" if clean_mode else "\033[94m"
        self.C_GREEN = "" if clean_mode else "\033[92m"
        self.C_YELLOW = "" if clean_mode else "\033[93m"
        self.C_RED = "" if clean_mode else "\033[91m"
        self.C_RESET = "" if clean_mode else "\033[0m"

    def info(self, msg): print(f"{self.C_BLUE}[INFO]{self.C_RESET} {msg}")
    def success(self, msg): print(f"{self.C_GREEN}[OK]{self.C_RESET} {msg}")
    def warn(self, msg): print(f"{self.C_YELLOW}[WARN]{self.C_RESET} {msg}")
    def error(self, msg): print(f"{self.C_RED}[ERROR]{self.C_RESET} {msg}")

def parse_hosts():
    hosts = []
    if not os.path.exists("/etc/hosts"): return hosts
        
    with open("/etc/hosts", "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"): continue
            parts = line.split()
            if len(parts) >= 2:
                hostname = parts[1]
                if parts[0].startswith("127.") or hostname == "localhost": continue
                if re.search(r"nas|mikrotik|homeassistant|f2-210|qnap", hostname, re.IGNORECASE): continue
                hosts.append(hostname)
                
    # Drop duplicates (e.g. IPv4 and IPv6 entries of one hostname), keeping the order
    return list(dict.fromkeys(hosts))

def parse_yaml_fallback(key_block, key_param):
    if not os.path.exists(CONFIG_FILE): return None
    try:
        with open(CONFIG_FILE, "r") as f: content = f.read()
        block_match = re.search(rf"^{key_block}:(.*?)^\w", content, re.MULTILINE | re.DOTALL)
        block_data = block_match.group(1) if block_match else content
        param_match = re.search(rf"{key_param}:\s*[\"']?([^\"'\n]+)[\"']?", block_data)
        if param_match: return param_match.group(1).strip()
    except Exception: pass
    return None

def _is_relevant_ha_entity(entity_id: str) -> bool:
    """True for entities that ha_detector.py actually processes."""
    eid = entity_id.lower()
    # Same exclusions as in ha_detector.py
    if "threshold" in eid or "nas326" in eid:
        return False
    # Domains without measurements
    domain = eid.split(".")[0]
    if domain in ("switch", "device_tracker"):
        return False
    # Noise: Uptime Kuma backup-server monitoring, Pi network statistics and sensors
    if "proxmox_backup_server" in eid or "rpi_backup" in eid or "rpi_sensors" in eid:
        return False
    # Noise: battery voltage (not mains voltage), raw Zigbee hex entities, Xiaomi batteries
    if "battery_voltage" in eid:
        return False
    entity_name = eid.split(".", 1)[1] if "." in eid else eid
    if entity_name.startswith("0x"):
        return False
    if "xiaomi" in eid and "voltage" in eid:
        return False

    if eid.startswith("update."):
        return True
    if "backup" in eid:
        return True
    if "_battery_plus_" in eid:
        return True
    if "temp" in eid and any(x in eid for x in ["hdd", "ssd", "nvme", "disk"]):
        return True
    if "voltage" in eid or "napeti" in eid:
        return True
    return False

def collect_homeassistant_metrics(buffers):
    ha_url = parse_yaml_fallback("homeassistant", "url")
    ha_token = parse_yaml_fallback("homeassistant", "token")
    if not ha_url or not ha_token: return

    req = urllib.request.Request(f"{ha_url.rstrip('/')}/api/states")
    req.add_header("Authorization", f"Bearer {ha_token}")
    req.add_header("Content-Type", "application/json")

    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            if response.getcode() == 200:
                all_entities = json.loads(response.read().decode("utf-8"))
                relevant = [e for e in all_entities if _is_relevant_ha_entity(e.get("entity_id", ""))]
                buffers["homeassistant"] = "SERVER: HomeAssistant\n" + json.dumps(relevant)
    except Exception: pass

def process_ssh_stream(host: str, payload: str) -> dict:
    data = {log: "" for log in LOG_TYPES}
    
    sections = re.split(r"^===([A-Z]+)===$", payload, flags=re.MULTILINE)
    if len(sections) < 2: return data

    for idx in range(1, len(sections), 2):
        tag = sections[idx].strip()
        content = sections[idx+1].strip()

        if not content: continue

        if tag == "SYSTEM" and content != "-- No entries --":
            data["system"] = f"SERVER: {host}\n{content}\n"
        elif tag == "SERVICES":
            data["services"] = f"SERVER: {host}\nChecking node: {host} ...\n{content}\n----------------------------------------\n"
        elif tag == "CAPACITY":
            data["capacity"] = f"SERVER: {host}\n{content}\n"
        elif tag == "PORTS":
            data["ports"] = f"SERVER: {host}\n{content}\n"
        elif tag == "TEMPERATURE":
            data["temperature"] = f"SERVER: {host}\n{content}\n"
        elif tag == "SECURITY":
            data["security"] = f"SERVER: {host}\n{content}\n"
        elif tag == "SECURE":
            data["secure"] = f"SERVER: {host}\nChecking node: {host} ...\n{content}\n----------------------------------------\n"
        elif tag == "AUDIT":
            data["audit"] = f"SERVER: {host}\n{content}\n"
        elif tag == "STORAGE":
            data["storage"] = f"SERVER: {host}\n"
            if "all pools are healthy" in content:
                data["storage"] += "STATUS: HEALTHY\n"
            else:
                data["storage"] += f"{content}\n"

    # Sections describing the CURRENT STATE get a header even for a healthy host.
    # From "SERVER: host" with no further lines the detector knows the host
    # passed without findings and closes its earlier findings. Before, a healthy
    # host was missing from the output and SERVICE_FAILED/DISK_FULL stayed
    # open after a fix until they expired.
    for log in SNAPSHOT_TYPES:
        if not data.get(log):
            data[log] = f"SERVER: {host}\n"
    return data

def fetch_node_data(host: str) -> dict:
    result = {log: "" for log in LOG_TYPES}
    result["_host"] = host

    # 1. Ping check (record it, but do NOT stop: SSH may still work)
    ping = subprocess.run(["ping", "-c", "1", "-W", "2", host], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if ping.returncode != 0:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        result["availability"] = f"SERVER: {host}\n[{ts}] HOST_DOWN: {host}\n"
    else:
        result["availability"] = f"SERVER: {host}\nSTATUS: UP\n"

    # 2. SSH fetch (longer timeout for heavier operations such as apt and debsecan)
    ssh_cmd = [
        "ssh", "-i", SSH_KEY, 
        "-o", "ConnectTimeout=4", 
        "-o", "BatchMode=yes", 
        "-o", "StrictHostKeyChecking=no", 
        "-o", "ServerAliveInterval=2", 
        f"root@{host}", "bash -s"
    ]
    
    try:
        # 45 seconds for slower hosts (Raspberry Pi, loaded VMs)
        ssh_proc = subprocess.run(ssh_cmd, input=SSH_SCRIPT_PAYLOAD, capture_output=True, text=True, timeout=45)
        
        if ssh_proc.returncode == 0 and ssh_proc.stdout:
            parsed_data = process_ssh_stream(host, ssh_proc.stdout)
            result.update(parsed_data)
        else:
            result["_error"] = f"SSH Exec Failed or Stream Empty (Exit Code: {ssh_proc.returncode})"
            
    except subprocess.TimeoutExpired:
        result["_error"] = "SSH Execution Timeout (>45s) - Node is too slow or hung"
    except Exception as e:
        result["_error"] = f"Worker Exception: {str(e)}"
        
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-c", "--clean", action="store_true", help="Disable colored TUI formatting")
    parser.add_argument("-w", "--workers", type=int, default=20, help="Number of concurrent SSH workers")
    args = parser.parse_args()

    cp = ColorPrinter(clean_mode=args.clean)
    cp.info("Starting production telemetry orchestration stream loop...")

    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(TMP_DIR, exist_ok=True)

    buffers = {log_type: "" for log_type in LOG_TYPES}
    hosts = parse_hosts()
    cp.info(f"Identified {len(hosts)} unique infrastructure targets. Spawning {args.workers} workers...")

    collect_homeassistant_metrics(buffers)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(fetch_node_data, host): host for host in hosts}
        
        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                res = future.result()
                
                # Errors (ping does not stop the SSH attempt, so _error is only for fatal SSH errors)
                if "_error" in res:
                    cp.error(f"Node {host} failed: {res['_error']}")
                else:
                    cp.success(f"Successfully multiplexed telemetry profile layers for: {host}")
                
                for log_type in LOG_TYPES:
                    if res.get(log_type):
                        buffers[log_type] += res[log_type]
                        
            except Exception as e:
                cp.error(f"Critical thread failure for {host}: {e}")

    cp.info("Initiating atomic data layer database commitments swaps...")
    for log_type in LOG_TYPES:
        data_payload = buffers[log_type].strip()
        if not data_payload:
            continue

        tmp_path = os.path.join(TMP_DIR, f"{log_type}.log.tmp")
        final_path = os.path.join(LOG_DIR, f"{log_type}.log")

        with open(tmp_path, "w") as f:
            f.write(data_payload + "\n")

        os.replace(tmp_path, final_path)

    subprocess.run(["rm", "-rf", TMP_DIR], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cp.success("Sentinel Engine Unified Orchestration iteration sequence terminated successfully.")

if __name__ == "__main__":
    main()
