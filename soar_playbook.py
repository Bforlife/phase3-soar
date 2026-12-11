import argparse
import json
import os
import ipaddress
import subprocess
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "reports" / "pending-incidents.jsonl"
REPORT_FILE = BASE_DIR / "reports" / "soar-incidents.jsonl"

# Never block these infrastructure addresses.
ALLOWLIST = {
    "127.0.0.1",
    "192.168.233.130",  # Ubuntu server
    "192.168.233.2",    # Network gateway
}

def send_webhook(incident):
    url = os.getenv("SOAR_WEBHOOK_URL")

    if not url:
        print("[INFO] No webhook URL configured. Skipping notification.")
        return

    data = json.dumps(incident).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            print(f"[WEBHOOK] Notification sent: HTTP {response.status}")
    except Exception as error:
        print(f"[WEBHOOK ERROR] {error}")


def process_incident(incident, execute=False):
    source_ip = incident.get("source_ip")
    severity = incident.get("severity")
    score = incident.get("threat_score", 0)

    if not source_ip or severity != "CRITICAL" or score < 85:
        print("[SKIP] Incident does not meet response requirements.")
        return

    if source_ip in ALLOWLIST:
        print(f"[BLOCKED FROM ACTION] {source_ip} is allowlisted.")
        return

    print(f"[SOAR] Qualifying incident from {source_ip}")
    print(f"[SOAR] Severity: {severity} | Threat score: {score}")

    if not execute:
        print(f"[DRY-RUN] Would block {source_ip} using UFW.")
    else:
        if os.geteuid() != 0:
            print("[ERROR] Run with sudo to execute firewall actions.")
            return

        result = subprocess.run(
            ["ufw", "insert", "1", "deny", "from", source_ip, "to", "any"],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            print(f"[UFW ERROR] {result.stderr.strip()}")
            return

        print(f"[UFW] Block rule added for {source_ip}")

    incident["response_timestamp"] = datetime.now(
        timezone.utc
    ).isoformat()
    incident["response_mode"] = "execute" if execute else "dry-run"

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with REPORT_FILE.open("a", encoding="utf-8") as report:
        report.write(json.dumps(incident) + "\n")

    print(f"[REPORT] Incident recorded in {REPORT_FILE}")

    send_webhook(incident)



def rollback(source_ip):
    try:
        source_ip = str(ipaddress.ip_address(source_ip))
    except ValueError:
        print("[ERROR] Invalid IP address.")
        return

    if source_ip in ALLOWLIST:
        print(f"[BLOCKED FROM ACTION] {source_ip} is allowlisted.")
        return

    if os.geteuid() != 0:
        print("[ERROR] Run with sudo to execute firewall rollback.")
        return

    if not REPORT_FILE.exists():
        print("[ERROR] No incident history found. Rollback refused.")
        return

    records = [
        json.loads(line)
        for line in REPORT_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    successful_block = any(
        record.get("source_ip") == source_ip
        and record.get("response_mode") == "execute"
        for record in records
    )
    already_rolled_back = any(
        record.get("source_ip") == source_ip
        and record.get("response_mode") == "rollback"
        for record in records
    )

    if not successful_block or already_rolled_back:
        print("[ERROR] No eligible SOAR block found, or it was already rolled back.")
        return

    result = subprocess.run(
        ["ufw", "delete", "deny", "from", source_ip, "to", "any"],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        print(f"[UFW ERROR] {result.stderr.strip()}")
        return

    record = {
        "source_ip": source_ip,
        "response_mode": "rollback",
        "rollback_timestamp": datetime.now(timezone.utc).isoformat()
    }

    with REPORT_FILE.open("a", encoding="utf-8") as report:
        report.write(json.dumps(record) + "\n")

    print(f"[UFW] Rollback completed for {source_ip}")
    print(f"[REPORT] Rollback recorded in {REPORT_FILE}")


def main():
    parser = argparse.ArgumentParser(description="Phase 3 SOAR response playbook")
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Enable live UFW blocking. Dry-run is the default."
    )
    parser.add_argument(
        "--rollback",
        metavar="IP",
        help="Undo a previously recorded SOAR UFW block for this IP."
    )
    args = parser.parse_args()
    if args.rollback:
        rollback(args.rollback)
        return

    print("[SOAR] Starting response playbook")
    print(f"[SOAR] Mode: {'LIVE EXECUTION' if args.execute else 'DRY-RUN'}")

    if not INPUT_FILE.exists():
        print(f"[INFO] No pending incident file found: {INPUT_FILE}")
        return

    with INPUT_FILE.open(encoding="utf-8") as source:
        incidents = [
            json.loads(line)
            for line in source
            if line.strip()
        ]

    if not incidents:
        print("[SOAR] No pending incidents.")
        return

    for incident in incidents:
        process_incident(incident, args.execute)


if __name__ == "__main__":
    main()
