# Phase 3 SOAR Architecture

Kali Security Testing -> Suricata IDS -> eve.json -> Grafana Alloy -> Loki -> Python SOAR Query Engine -> Pending Incidents -> SOAR Response Playbook -> UFW Firewall

The playbook supports dry-run by default, optional live UFW blocking, rollback of previously recorded blocks, incident logging, and optional webhook notifications.

Safety: Rollback was tested with a mocked firewall command. No live firewall block or rollback was performed during validation.
