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
import sys
import shutil
import configparser
import subprocess
import argparse
from datetime import datetime
import concurrent.futures

# --- Configuration Paths ---
LOG_DIR = "/var/log/sentinel/logs"
# Optional settings (INI, section [overhealth]); SENTINEL_OVERHEALTH_CONFIG points elsewhere.
CONFIG_FILE = os.environ.get("SENTINEL_OVERHEALTH_CONFIG", "/etc/sentinel/overhealth.conf")
HOSTS_FILE = "/etc/hosts"
SSH_KEY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "conf/id_ed25519")
TMP_DIR = os.path.join(LOG_DIR, ".collect_tmp")

LOG_TYPES = [
    "availability", "capacity", "storage", "services", 
    "system", "temperature", "ports", "security", "secure", "audit"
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

def load_settings(path=None):
    """Settings from the optional INI file: {"exclude": [regex...], "workers": int|None, "ssh_key": str|None, "hosts_file": str|None}.

        [overhealth]
        exclude = nas|printer, ^lab-          # regular expressions, a host matching any is skipped
        workers = 10
        ssh_key = /path/to/key
        hosts_file = /etc/hosts
    """
    out = {"exclude": [], "workers": None, "ssh_key": None, "hosts_file": None}
    cp = configparser.ConfigParser()
    try:
        if not cp.read(path or CONFIG_FILE):
            return out
    except configparser.Error:
        return out
    sec = cp["overhealth"] if cp.has_section("overhealth") else {}
    out["exclude"] = [x.strip() for x in str(sec.get("exclude", "")).split(",") if x.strip()]
    try:
        out["workers"] = max(1, int(sec.get("workers"))) if sec.get("workers") else None
    except ValueError:
        pass
    out["ssh_key"] = sec.get("ssh_key") or None
    out["hosts_file"] = sec.get("hosts_file") or None
    return out


_HOST_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")


def parse_hosts(hosts_file=None, exclude=()):
    """Host names from the hosts file: loopback entries, duplicates and hosts matching an `exclude` pattern are skipped."""
    hosts = []
    path = hosts_file or HOSTS_FILE
    if not os.path.exists(path): return hosts
    skip = [re.compile(x, re.IGNORECASE) for x in exclude]

    with open(path, "r") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line: continue
            parts = line.split()
            if len(parts) >= 2:
                hostname = parts[1]
                if parts[0].startswith("127.") or parts[0] == "::1" or hostname == "localhost": continue
                if any(r.search(hostname) for r in skip): continue
                if not _HOST_OK.match(hostname): continue   # an argument for ping and ssh: never an option, a path or shell syntax
                hosts.append(hostname)
                
    # Drop duplicates (e.g. IPv4 and IPv6 entries of one hostname), keeping the order
    return list(dict.fromkeys(hosts))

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

def ssh_command(host: str, key: str) -> list:
    """The ssh command line for one host. Only the collector's own key is offered: keys from a running ssh-agent
    would be tried first and a host that limits attempts answers "Too many authentication failures"."""
    return [
        "ssh", "-i", key,
        "-o", "IdentitiesOnly=yes",
        "-o", "IdentityAgent=none",
        "-o", "ConnectTimeout=4",
        "-o", "BatchMode=yes",
        # A new host is stored on the first connection; a CHANGED key is refused
        # ("no" would still connect with the key, i.e. to an impostor).
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ServerAliveInterval=2",
        f"root@{host}", "bash -s",
    ]


def fetch_node_data(host: str) -> dict:
    result = {log: "" for log in LOG_TYPES}
    result["_host"] = host

    # 1. Ping check (record it, but do NOT stop: SSH may still work)
    ping = subprocess.run(["ping", "-c", "1", "-W", "2", "--", host], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if ping.returncode != 0:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        result["availability"] = f"SERVER: {host}\n[{ts}] HOST_DOWN: {host}\n"
    else:
        result["availability"] = f"SERVER: {host}\nSTATUS: UP\n"

    # 2. SSH fetch (longer timeout for heavier operations such as apt and debsecan)
    ssh_cmd = ssh_command(host, SSH_KEY)
    
    try:
        # 45 seconds for slower hosts (Raspberry Pi, loaded VMs)
        ssh_proc = subprocess.run(ssh_cmd, input=SSH_SCRIPT_PAYLOAD, capture_output=True, text=True, timeout=45)
        
        if ssh_proc.returncode == 0 and ssh_proc.stdout:
            parsed_data = process_ssh_stream(host, ssh_proc.stdout)
            # The ping result is already in place; the SSH script has no availability section and must not blank it.
            parsed_data.pop("availability", None)
            result.update(parsed_data)
        else:
            result["_error"] = f"SSH Exec Failed or Stream Empty (Exit Code: {ssh_proc.returncode})"
            
    except subprocess.TimeoutExpired:
        result["_error"] = "SSH Execution Timeout (>45s) - Node is too slow or hung"
    except Exception as e:
        result["_error"] = f"Worker Exception: {str(e)}"
        
    return result

def run(workers=20, clean=True, exclude=(), hosts_file=None):
    """One collection pass. Returns the exit code: 0 = at least one host was collected, 1 = none was, 2 = cannot start."""
    cp = ColorPrinter(clean_mode=clean)
    cp.info("Starting telemetry collection...")

    if not os.path.isfile(SSH_KEY):
        cp.error(f"SSH key not found: {SSH_KEY}")
        return 2
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(TMP_DIR, exist_ok=True)

    buffers = {log_type: "" for log_type in LOG_TYPES}
    hosts = parse_hosts(hosts_file, exclude)
    if not hosts:
        cp.error("No hosts to collect (the hosts file is empty or everything is excluded)")
        return 2
    cp.info(f"Identified {len(hosts)} unique hosts. Spawning {workers} workers...")

    ok_hosts, failed = 0, []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(fetch_node_data, host): host for host in hosts}
        
        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                res = future.result()
                
                # Errors (ping does not stop the SSH attempt, so _error is only for fatal SSH errors)
                if "_error" in res:
                    cp.error(f"Host {host} failed: {res['_error']}")
                    failed.append(host)
                else:
                    cp.success(f"Collected: {host}")
                    ok_hosts += 1
                
                for log_type in LOG_TYPES:
                    if res.get(log_type):
                        buffers[log_type] += res[log_type]
                        
            except Exception as e:
                cp.error(f"Critical thread failure for {host}: {e}")
                failed.append(host)

    cp.info("Writing the logs (atomic swap)...")
    for log_type in LOG_TYPES:
        data_payload = buffers[log_type].strip()
        if not data_payload:
            continue

        tmp_path = os.path.join(TMP_DIR, f"{log_type}.log.tmp")
        final_path = os.path.join(LOG_DIR, f"{log_type}.log")

        with open(tmp_path, "w") as f:
            f.write(data_payload + "\n")

        os.replace(tmp_path, final_path)

    shutil.rmtree(TMP_DIR, ignore_errors=True)
    if ok_hosts == 0:
        cp.error(f"No host could be collected over SSH ({len(failed)} failed)")
        return 1
    note = f", {len(failed)} failed" if failed else ""
    cp.success(f"Done: {ok_hosts} of {len(hosts)} hosts collected{note}.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Pull collector: SSH to the hosts of a hosts file, one script per host, logs for Sentinel.")
    parser.add_argument("-c", "--clean", action="store_true", help="Disable colored TUI formatting")
    parser.add_argument("-w", "--workers", type=int, default=None, help="Number of concurrent SSH workers (default 20, or `workers` in the config)")
    parser.add_argument("-x", "--exclude", action="append", default=[], metavar="REGEX", help="Skip hosts whose name matches this regular expression (repeatable; adds to `exclude` in the config)")
    parser.add_argument("-H", "--hosts-file", default=None, help="Hosts file to read the targets from (default /etc/hosts)")
    parser.add_argument("--config", default=None, help="Settings file (default /etc/sentinel/overhealth.conf)")
    args = parser.parse_args(argv)

    cfg = load_settings(args.config)
    global SSH_KEY
    if cfg["ssh_key"]:
        SSH_KEY = cfg["ssh_key"]
    return run(workers=args.workers or cfg["workers"] or 20, clean=args.clean,
               exclude=list(cfg["exclude"]) + list(args.exclude), hosts_file=args.hosts_file or cfg["hosts_file"])


if __name__ == "__main__":
    sys.exit(main())
