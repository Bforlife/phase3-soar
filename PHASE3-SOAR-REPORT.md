# PHASE 3 SOAR SECURITY AUTOMATION
## Technical Implementation and Testing Report

**Project:** Aegis-SecureChain  
**Date:** 26 November 2026  
**Repository:** https://github.com/Bforlife/phase3-soar

### 1. Introduction

This project implements a Security Orchestration, Automation and Response (SOAR) workflow designed to detect network scanning activities, correlate suspicious events and support automated incident response.

### 2. Environment

- Ubuntu monitoring host: 192.168.233.130
- Kali test host: 192.168.233.128
- Gateway: 192.168.233.2
- Suricata 8.0.3
- Loki and Grafana monitoring stack
- Python-based SOAR scripts

### 3. Implementation

**Suricata Detection**

A custom Suricata rule was created with SID 1000001 to detect TCP SYN scanning activities targeting the Ubuntu host. The rule was loaded successfully, and a controlled Nmap scan from Kali generated a matching Suricata alert.

**SOAR Query Engine**

The `soar_query_engine.py` script retrieves security events from Loki, filters confirmed Suricata alerts and failed SSH login attempts, and correlates events from the same source IP within a 300-second window.

A qualifying incident requires at least one confirmed scan alert and three or more failed SSH logins. Qualifying incidents are assigned CRITICAL severity and a threat score of 85.

**SOAR Response Playbook**

The `soar_playbook.py` script validates incident severity and threat scores, checks source IPs against an allowlist, supports dry-run mode and provides optional UFW blocking through the `--execute` argument.

Incident records are stored in JSONL format. Optional webhook notification is also supported.

### 4. Testing and Results

| Test | Result |
|---|---|
| Suricata configuration validation | Passed |
| Custom SYN scan detection | Passed |
| Python syntax validation | Passed |
| Simulated CRITICAL incident processing | Passed |
| Dry-run incident logging | Passed |
| Full live Loki correlation | Pending verification |
| Live UFW blocking | Not executed |
| Webhook delivery | Not configured |

### 5. Incident Evidence

A simulated incident was successfully processed by the playbook in dry-run mode.

- Source IP: 192.168.233.128
- Severity: CRITICAL
- Threat score: 85
- Failed login count: 3
- Response mode: dry-run

The incident was recorded in `reports/soar-incidents.jsonl`.

This is simulated playbook test evidence and is not presented as proof of a live correlated attack.

### 6. Conclusion

The custom Suricata detection rule, SOAR query engine and response playbook have been implemented. Detection, syntax validation and simulated dry-run response have been demonstrated.

Full live correlation testing, final evidence capture and live response validation remain outstanding.

