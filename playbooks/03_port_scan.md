# Incident Playbook — Potential Port Scanning
**Rule:** QR-1003 | **ATT&CK:** T1046 Network Service Discovery

**Detection:** 8+ distinct destination ports attempted from one source within 2 minutes.

**Investigate:** Check approved vulnerability scanners, maintenance windows, target scope, ports, connection outcomes and subsequent exploitation indicators.

**Contain:** If unauthorized, apply approved firewall rate limits/blocks and isolate the source only when warranted; preserve firewall/router logs.

**Recover:** Validate exposed services, close unnecessary ports, patch affected systems and monitor for recurrence.

**Evidence:** source/destination, distinct ports, timestamps, allow/deny outcomes, asset owner and scanner authorization.
