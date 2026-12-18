"""A healthy host appears in the output with a header, so the detector closes earlier findings."""
import importlib.util
import os

_P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel_orchestrator.py")
_spec = importlib.util.spec_from_file_location("orchestrator", _P)
o = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(o)


def test_healthy_host_has_header_in_state_sections():
    d = o.process_ssh_stream("web-01", "===SERVICES===\n\n===CAPACITY===\n\n===SYSTEM===\n-- No entries --\n")
    for section in o.SNAPSHOT_TYPES:
        assert d[section] == "SERVER: web-01\n", section


def test_event_sections_without_header():
    d = o.process_ssh_stream("web-01", "===SYSTEM===\n-- No entries --\n")
    assert d["system"] == "" and d["secure"] == ""


def test_finding_is_kept():
    d = o.process_ssh_stream("web-01", "===CAPACITY===\n/dev/sda1 50G 48G 2G 96% /\n")
    assert d["capacity"] == "SERVER: web-01\n/dev/sda1 50G 48G 2G 96% /\n"


def test_unreachable_host_nothing():
    d = o.process_ssh_stream("web-01", "")
    assert all(v == "" for v in d.values())


def test_ssh_refuses_changed_host_key():
    import os
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "sentinel_orchestrator.py")).read()
    assert "StrictHostKeyChecking=no" not in src
    assert "StrictHostKeyChecking=accept-new" in src
