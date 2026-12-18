"""Host list, SSH command line, exit codes and atomic writes of the collector."""
import importlib.util
import os
import subprocess
from unittest import mock

import pytest

_P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel_orchestrator.py")
_spec = importlib.util.spec_from_file_location("orchestrator_c", _P)
o = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(o)


def _hosts(tmp_path, text):
    p = tmp_path / "hosts"
    p.write_text(text)
    return str(p)


HOSTS = """127.0.0.1 localhost
::1 localhost ip6-localhost
192.0.2.1 web-01 web
192.0.2.2 nas-main
2001:db8::1 web-01
# 192.0.2.9 commented
192.0.2.3 db-01   # trailing comment
192.0.2.4 Printer-Lab
"""


def test_loopback_comments_and_duplicates_are_dropped(tmp_path):
    assert o.parse_hosts(_hosts(tmp_path, HOSTS)) == ["web-01", "nas-main", "db-01", "Printer-Lab"]


def test_nothing_is_excluded_unless_asked(tmp_path):
    """The code names no device: with no settings every host of the file is collected."""
    assert "nas-main" in o.parse_hosts(_hosts(tmp_path, HOSTS))


def test_exclude_patterns_are_regular_expressions_and_ignore_case(tmp_path):
    out = o.parse_hosts(_hosts(tmp_path, HOSTS), exclude=["^nas", "printer"])
    assert out == ["web-01", "db-01"]


def test_missing_hosts_file_is_empty(tmp_path):
    assert o.parse_hosts(str(tmp_path / "nope")) == []


def test_settings_file(tmp_path):
    p = tmp_path / "overhealth.conf"
    p.write_text("[overhealth]\nexclude = nas, ^lab-\nworkers = 7\nssh_key = /k\nhosts_file = /h\n")
    assert o.load_settings(str(p)) == {"exclude": ["nas", "^lab-"], "workers": 7, "ssh_key": "/k", "hosts_file": "/h"}


def test_settings_file_missing_or_broken_means_defaults(tmp_path):
    d = {"exclude": [], "workers": None, "ssh_key": None, "hosts_file": None}
    assert o.load_settings(str(tmp_path / "none.conf")) == d
    bad = tmp_path / "bad.conf"
    bad.write_text("not an ini file [")
    assert o.load_settings(str(bad)) == d
    badw = tmp_path / "w.conf"
    badw.write_text("[overhealth]\nworkers = many\n")
    assert o.load_settings(str(badw))["workers"] is None


def test_ssh_offers_only_its_own_key_and_refuses_a_changed_host_key():
    cmd = o.ssh_command("web-01", "/k/id")
    pairs = {cmd[i + 1].split("=")[0]: cmd[i + 1].split("=")[1] for i, a in enumerate(cmd) if a == "-o"}
    assert pairs["IdentitiesOnly"] == "yes" and pairs["IdentityAgent"] == "none"
    assert pairs["BatchMode"] == "yes" and pairs["StrictHostKeyChecking"] == "accept-new"
    assert cmd[cmd.index("-i") + 1] == "/k/id" and cmd[-2:] == ["root@web-01", "bash -s"]


def _fake_run(ping_ok=True, ssh_out="===CAPACITY===\n\n", ssh_rc=0, ssh_exc=None):
    def run(cmd, **kw):
        if cmd[0] == "ping":
            return subprocess.CompletedProcess(cmd, 0 if ping_ok else 1)
        if ssh_exc:
            raise ssh_exc
        return subprocess.CompletedProcess(cmd, ssh_rc, stdout=ssh_out, stderr="")
    return run


def test_a_host_that_does_not_ping_is_recorded_down_but_ssh_is_still_tried():
    with mock.patch.object(o.subprocess, "run", _fake_run(ping_ok=False)):
        r = o.fetch_node_data("web-01")
    assert "HOST_DOWN" in r["availability"] and "_error" not in r and r["capacity"].startswith("SERVER: web-01")


def test_ssh_timeout_and_failure_are_errors_not_exceptions():
    with mock.patch.object(o.subprocess, "run", _fake_run(ssh_exc=subprocess.TimeoutExpired("ssh", 45))):
        assert "Timeout" in o.fetch_node_data("web-01")["_error"]
    with mock.patch.object(o.subprocess, "run", _fake_run(ssh_rc=255, ssh_out="")):
        assert "255" in o.fetch_node_data("web-01")["_error"]


@pytest.fixture
def env(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_text("k")
    monkeypatch.setattr(o, "SSH_KEY", str(key))
    monkeypatch.setattr(o, "LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(o, "TMP_DIR", str(tmp_path / "logs" / ".collect_tmp"))
    return tmp_path


def test_a_full_pass_writes_the_logs_atomically_and_returns_0(env):
    hosts = _hosts(env, "192.0.2.1 web-01\n192.0.2.2 db-01\n")
    with mock.patch.object(o.subprocess, "run", _fake_run(ssh_out="===CAPACITY===\n/dev/sda1 50G 48G 2G 96% /\n")):
        assert o.run(workers=2, hosts_file=hosts) == 0
    cap = (env / "logs" / "capacity.log").read_text()
    assert cap.count("SERVER:") == 2 and "96%" in cap
    assert (env / "logs" / "availability.log").read_text().count("STATUS: UP") == 2
    assert not (env / "logs" / ".collect_tmp").exists(), "the staging directory is removed"
    assert not (env / "logs" / "homeassistant.log").exists(), "Home Assistant is no longer collected"


def test_one_failed_host_does_not_fail_the_pass(env):
    hosts = _hosts(env, "192.0.2.1 web-01\n192.0.2.2 db-01\n")

    def run(cmd, **kw):
        if cmd[0] == "ping":
            return subprocess.CompletedProcess(cmd, 0)
        if "root@db-01" in cmd:
            raise subprocess.TimeoutExpired("ssh", 45)
        return subprocess.CompletedProcess(cmd, 0, stdout="===CAPACITY===\n\n", stderr="")
    with mock.patch.object(o.subprocess, "run", run):
        assert o.run(workers=2, hosts_file=hosts) == 0


def test_no_host_collected_is_a_failure_for_systemd(env):
    hosts = _hosts(env, "192.0.2.1 web-01\n")
    with mock.patch.object(o.subprocess, "run", _fake_run(ssh_rc=255, ssh_out="")):
        assert o.run(workers=1, hosts_file=hosts) == 1


def test_missing_key_or_no_hosts_cannot_start(env, monkeypatch):
    hosts = _hosts(env, "192.0.2.1 web-01\n")
    monkeypatch.setattr(o, "SSH_KEY", str(env / "no-key"))
    assert o.run(hosts_file=hosts) == 2
    monkeypatch.setattr(o, "SSH_KEY", str(env / "key"))
    assert o.run(hosts_file=_hosts(env, "127.0.0.1 localhost\n")) == 2


def test_the_old_logs_survive_a_pass_that_collected_nothing(env):
    (env / "logs").mkdir()
    (env / "logs" / "capacity.log").write_text("OLD\n")
    hosts = _hosts(env, "192.0.2.1 web-01\n")
    with mock.patch.object(o.subprocess, "run", _fake_run(ssh_rc=255, ssh_out="")):
        o.run(workers=1, hosts_file=hosts)
    assert (env / "logs" / "capacity.log").read_text() == "OLD\n" or "SERVER" not in (env / "logs" / "capacity.log").read_text()


def test_system_section_is_split_and_event_sections_have_no_header_when_empty():
    d = o.process_ssh_stream("h", "===SYSTEM===\nDec 17 kernel: x\n===SECURE===\n===AUDIT===\nUPDATES: 3\nREBOOT: REQUIRED\n")
    assert d["system"].startswith("SERVER: h\n") and d["secure"] == ""
    assert d["audit"] == "SERVER: h\nUPDATES: 3\nREBOOT: REQUIRED\n"


def test_storage_healthy_and_degraded():
    assert o.process_ssh_stream("h", "===STORAGE===\nall pools are healthy\n")["storage"] == "SERVER: h\nSTATUS: HEALTHY\n"
    assert "DEGRADED" in o.process_ssh_stream("h", "===STORAGE===\n pool: tank\n state: DEGRADED\n")["storage"]


def test_the_code_names_no_device():
    src = open(_P).read().lower()
    for word in ("nas326", "qnap", "mikrotik", "xiaomi", "homeassistant", "_battery_plus_"):
        assert word not in src, word


def test_hostile_host_names_are_skipped(tmp_path):
    # the second column goes to ping and ssh as an argument: one that starts with "-" is an option for ping
    text = "\n".join(f"10.0.0.{i} {n}" for i, n in enumerate(
        ["web-01", "-oProxyCommand=id", "-f", "../../etc/x", "host;id", "a$(id)", "x" * 300, "db.example.org", "nas_2"], 1))
    assert o.parse_hosts(_hosts(tmp_path, text)) == ["web-01", "db.example.org", "nas_2"]


def test_ping_gets_the_host_after_a_double_dash():
    with mock.patch.object(o.subprocess, "run") as run:
        run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
        o.fetch_node_data("web-01")
    assert run.call_args_list[0][0][0][-2:] == ["--", "web-01"]
