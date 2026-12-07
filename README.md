# Project 4 — Real-Time Log Analysis and Threat Detection

A defensive SIEM lab with a runnable Python log collector/detector/dashboard, QRadar deployment and rule configuration guide, and Wazuh custom-rule alternative.

## Quick start (Windows)
1. Install Python 3.10+.
2. Extract the project.
3. Double-click `START_LAB.bat`.
4. Open http://127.0.0.1:8090.
5. In a second terminal, run `GENERATE_EVENTS.bat` to create safe synthetic incidents.
6. Refresh the dashboard to see alerts and investigation summaries.

Linux/macOS:
```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r app/requirements.txt
python app/server.py
# second terminal:
python scripts/generate_events.py --scenario all
```

## What runs
- JSONL log collector and local SIEM-style correlation engine.
- Detection rules for excessive failed logins, unauthorized access, and port scanning.
- Web dashboard and JSON API.
- Safe synthetic event generator.
- Incident records, ATT&CK mapping, response playbooks, tests, reports and slides.

## QRadar / Wazuh
This project includes QRadar DSM/log-source onboarding, CRE rule logic, offense investigation, alerting and report guidance in `qradar/`. If QRadar is not available for the lab, `wazuh/` contains an alternative deployment guide, agent configuration example and custom XML detection rules. The local Python dashboard is a reproducible test harness; it is not IBM QRadar or a Wazuh manager.

## Validation
Run `python -m unittest discover -s tests -v`. The detector tests use synthetic logs only. No real brute force, DDoS, malware execution, scanning, or unauthorized access is performed.

## Screenshots
PNG images are clearly labeled illustrative mockups based on the included test data. They are not captures from a live QRadar or Wazuh installation. For platform evidence, deploy the selected SIEM and capture its actual UI.

## Safety
All source IPs are documentation-only addresses; target hostnames and usernames are fictional. The event generator writes records to the local lab log and does not send network traffic.
