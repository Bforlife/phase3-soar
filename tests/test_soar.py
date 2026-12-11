import json
import soar_query_engine as engine
import soar_playbook as playbook


def sample_events():
    ip = "192.168.233.128"
    events = [
        {
            "timestamp": 1000,
            "source_ip": ip,
            "event_type": "suricata_scan"
        }
    ]

    for timestamp in (1010, 1020, 1030):
        events.append({
            "timestamp": timestamp,
            "source_ip": ip,
            "event_type": "ssh_failed_login"
        })

    return events


def test_correlation_detects_scan_and_three_failures():
    incidents = engine.correlate_events(sample_events())

    assert len(incidents) == 1
    assert incidents[0]["source_ip"] == "192.168.233.128"
    assert incidents[0]["severity"] == "CRITICAL"
    assert incidents[0]["threat_score"] == 85


def test_correlation_rejects_fewer_than_three_failures():
    events = sample_events()[:3]

    assert engine.correlate_events(events) == []


def test_correlation_rejects_different_source_ips():
    events = sample_events()
    events[-1]["source_ip"] = "192.168.233.129"

    assert engine.correlate_events(events) == []


def test_correlation_rejects_events_outside_300_seconds():
    events = sample_events()
    events[-1]["timestamp"] = 1400

    assert engine.correlate_events(events) == []


def test_allowlisted_ip_is_not_processed(tmp_path, monkeypatch):
    monkeypatch.setattr(
        playbook, "REPORT_FILE", tmp_path / "report.jsonl"
    )

    incident = {
        "source_ip": "192.168.233.130",
        "severity": "CRITICAL",
        "threat_score": 85
    }

    playbook.process_incident(incident)

    assert not playbook.REPORT_FILE.exists()


def test_dry_run_does_not_execute_firewall(tmp_path, monkeypatch):
    monkeypatch.setattr(
        playbook, "REPORT_FILE", tmp_path / "report.jsonl"
    )

    def forbidden_firewall(*args, **kwargs):
        raise AssertionError("Firewall must not run in dry-run mode")

    monkeypatch.setattr(playbook.subprocess, "run", forbidden_firewall)

    incident = {
        "source_ip": "192.168.233.128",
        "severity": "CRITICAL",
        "threat_score": 85
    }

    playbook.process_incident(incident, execute=False)

    saved = json.loads(playbook.REPORT_FILE.read_text().strip())
    assert saved["response_mode"] == "dry-run"


def test_execute_mode_uses_mocked_firewall(tmp_path, monkeypatch):
    monkeypatch.setattr(
        playbook, "REPORT_FILE", tmp_path / "report.jsonl"
    )
    monkeypatch.setattr(playbook.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        playbook.subprocess,
        "run",
        lambda *args, **kwargs: type(
            "Result", (), {"returncode": 0, "stderr": ""}
        )()
    )

    incident = {
        "source_ip": "192.168.233.128",
        "severity": "CRITICAL",
        "threat_score": 85
    }

    playbook.process_incident(incident, execute=True)

    saved = json.loads(playbook.REPORT_FILE.read_text().strip())
    assert saved["response_mode"] == "execute"


def test_stale_pending_incident_file_is_cleared(tmp_path, monkeypatch):
    pending = tmp_path / "reports" / "pending-incidents.jsonl"
    pending.parent.mkdir()
    pending.write_text('{"source_ip":"192.168.233.128"}\n')

    monkeypatch.setattr(engine, "__file__", str(tmp_path / "soar_query_engine.py"))
    monkeypatch.setattr(engine, "normalize_events", lambda lookback_seconds: [])

    engine.main()

    assert pending.read_text() == ""


def test_scan_only_does_not_create_incident():
    events = [
        {
            "timestamp": 1000,
            "source_ip": "192.168.233.128",
            "event_type": "suricata_scan"
        }
    ]
    assert engine.correlate_events(events) == []


def test_two_failed_logins_only_do_not_create_incident():
    events = [
        {
            "timestamp": 1010,
            "source_ip": "192.168.233.128",
            "event_type": "ssh_failed_login"
        },
        {
            "timestamp": 1020,
            "source_ip": "192.168.233.128",
            "event_type": "ssh_failed_login"
        }
    ]
    assert engine.correlate_events(events) == []


def test_failures_spread_over_ten_minutes_do_not_create_incident():
    ip = "192.168.233.128"
    events = [
        {"timestamp": 1000, "source_ip": ip, "event_type": "suricata_scan"},
        {"timestamp": 1010, "source_ip": ip, "event_type": "ssh_failed_login"},
        {"timestamp": 1310, "source_ip": ip, "event_type": "ssh_failed_login"},
        {"timestamp": 1610, "source_ip": ip, "event_type": "ssh_failed_login"}
    ]
    assert engine.correlate_events(events) == []


def test_rollback_removes_previously_recorded_block(tmp_path, monkeypatch):
    ip = "192.168.233.128"
    report = tmp_path / "soar-incidents.jsonl"
    report.write_text(json.dumps({
        "source_ip": ip,
        "response_mode": "execute"
    }) + "\n")

    monkeypatch.setattr(playbook, "REPORT_FILE", report)
    monkeypatch.setattr(playbook.os, "geteuid", lambda: 0)

    commands = []

    def fake_run(command, capture_output, text):
        commands.append(command)
        return type("Result", (), {"returncode": 0, "stderr": ""})()

    monkeypatch.setattr(playbook.subprocess, "run", fake_run)

    playbook.rollback(ip)

    records = [
        json.loads(line)
        for line in report.read_text().splitlines()
    ]

    assert commands == [["ufw", "delete", "deny", "from", ip, "to", "any"]]
    assert records[-1]["response_mode"] == "rollback"
    assert records[-1]["source_ip"] == ip
