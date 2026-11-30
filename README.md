# Phase 3 SOAR Security Automation

## Project Overview
This project implements a Security Orchestration, Automation and Response (SOAR) workflow using Suricata, Loki and Python.

## Project Components

- local.rules: Custom Suricata SYN scan detection rule (SID 1000001).
- soar_query_engine.py: Retrieves, filters and correlates security events from Loki.
- soar_playbook.py: Processes critical incidents and supports dry-run and optional UFW blocking.
- reports/soar-incidents.jsonl: Records a simulated critical incident processed in dry-run mode.
- tests/fixtures/: Simulated incident test input.

## Detection Logic

The query engine correlates:
- At least one confirmed Suricata scan alert.
- At least three failed SSH login attempts.
- Events from the same source IP within 300 seconds.

Qualifying incidents receive CRITICAL severity and a threat score of 85.

## Response

The playbook defaults to dry-run mode. Live UFW blocking requires the explicit --execute option.

## Validation

- Suricata configuration test passed.
- Custom scan rule generated an alert with SID 1000001.
- Both Python scripts passed syntax compilation.
- Simulated critical incident successfully processed in dry-run mode.

Full live Loki correlation, live UFW blocking and webhook delivery remain unverified.
