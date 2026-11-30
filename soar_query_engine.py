import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

LOKI_URL = "http://lab-loki:3100/loki/api/v1/query_range"

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)
SSH_SOURCE_PATTERN = re.compile(
    r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b"
)

SCAN_SID = 1000001
SCAN_SIGNATURE = "LOCAL NMAP SYN Scan Detected"


def valid_ip(ip):
    try:
        parts = ip.split(".")
        return len(parts) == 4 and all(
            0 <= int(part) <= 255 for part in parts
        )
    except (ValueError, AttributeError):
        return False


def query_loki(logql, lookback_seconds=300):
    end_ns = int(time.time() * 1_000_000_000)
    start_ns = end_ns - lookback_seconds * 1_000_000_000

    params = urllib.parse.urlencode({
        "query": logql,
        "start": str(start_ns),
        "end": str(end_ns),
        "limit": "500",
        "direction": "backward"
    })

    request = urllib.request.Request(
        f"{LOKI_URL}?{params}",
        headers={"Accept": "application/json"}
    )

    with urllib.request.urlopen(request, timeout=10) as response:
        payload = json.loads(response.read().decode())

    entries = []

    for stream in payload.get("data", {}).get("result", []):
        for timestamp_ns, line in stream.get("values", []):
            entries.append({
                "timestamp": int(timestamp_ns) / 1_000_000_000,
                "line": line
            })

    return entries


def normalize_events(lookback_seconds=300):
    events = []

    queries = [
        ('{job="auth"} |= "Failed password"', "ssh"),
        ('{job="suricata"} |= "\\"event_type\\":\\"alert\\""', "suricata")
    ]

    for logql, source in queries:
        try:
            entries = query_loki(logql, lookback_seconds)
        except Exception as error:
            print(f"[ERROR] Loki query failed for {source}: {error}")
            continue

        for entry in entries:
            line = entry["line"]

            if source == "ssh":
                match = SSH_SOURCE_PATTERN.search(line)
                if not match:
                    continue

                source_ip = match.group(1)
                if not valid_ip(source_ip):
                    continue

                events.append({
                    "timestamp": entry["timestamp"],
                    "source_ip": source_ip,
                    "event_type": "ssh_failed_login",
                    "raw": line
                })

            else:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if record.get("event_type") != "alert":
                    continue

                alert = record.get("alert", {})
                sid = alert.get("signature_id")
                signature = alert.get("signature", "")

                if sid != SCAN_SID and signature != SCAN_SIGNATURE:
                    continue

                source_ip = record.get("src_ip")

                if not source_ip or not valid_ip(source_ip):
                    continue

                events.append({
                    "timestamp": entry["timestamp"],
                    "source_ip": source_ip,
                    "event_type": "suricata_scan",
                    "signature_id": sid,
                    "signature": signature,
                    "raw": line
                })

    return events


def correlate_events(events):
    incidents = []
    sources = {}

    for event in events:
        sources.setdefault(event["source_ip"], []).append(event)

    for source_ip, source_events in sources.items():
        scans = [
            event for event in source_events
            if event["event_type"] == "suricata_scan"
        ]

        failures = [
            event for event in source_events
            if event["event_type"] == "ssh_failed_login"
        ]

        for scan in scans:
            related = [
                event for event in failures
                if abs(event["timestamp"] - scan["timestamp"]) <= 300
            ]

            if len(related) >= 3:
                incidents.append({
                    "source_ip": source_ip,
                    "severity": "CRITICAL",
                    "threat_score": 85,
                    "scan_timestamp": scan["timestamp"],
                    "failed_login_count": len(related),
                    "event_type": "correlated_scan_and_ssh_failures"
                })
                break

    return incidents


def main():
    print("[SOAR] Querying Loki for the last five minutes...")

    events = normalize_events(300)

    scans = [
        event for event in events
        if event["event_type"] == "suricata_scan"
    ]

    failures = [
        event for event in events
        if event["event_type"] == "ssh_failed_login"
    ]

    print(f"[SOAR] Retrieved {len(events)} normalized events.")
    print(f"[SOAR] Confirmed scan alerts: {len(scans)}")
    print(f"[SOAR] Failed SSH logins: {len(failures)}")

    incidents = correlate_events(events)

    pending_file = Path(__file__).resolve().parent / "reports" / "pending-incidents.jsonl"
    pending_file.parent.mkdir(parents=True, exist_ok=True)

    if not incidents:
        pending_file.write_text("", encoding="utf-8")
        print("[SOAR] No qualifying correlated incidents detected.")
        print("[SOAR] Pending incident file cleared.")
        return

    with pending_file.open("w", encoding="utf-8") as output:
        for incident in incidents:
            print("[ALERT] CRITICAL INCIDENT DETECTED")
            print(json.dumps(incident, indent=2))
            output.write(json.dumps(incident) + "\\n")

    print(f"[SOAR] Qualifying incidents saved to {pending_file}")


if __name__ == "__main__":
    main()
