# QRadar CRE custom rules and alert configuration

Rule names and exact UI labels may vary by QRadar release. Build and test rules using the normalized event properties/QIDs actually parsed by your installed DSMs.

## Rule QR-1001 — Excessive failed logins
- Event property: authentication failure (for example, SSH/Windows logon failure).
- Group by: source IP + username.
- Threshold: at least 5 failures within 5 minutes.
- Response: create an offense; notify SOC email/syslog integration.
- ATT&CK: T1110.001 Password Guessing.
- Triage: inspect subsequent success, account privilege and source reputation.

## Rule QR-1002 — Restricted resource access denied
- Event property: access denied / authorization failure.
- Filter: resource or event category identifies a restricted asset.
- Response: create offense and notify SOC.
- ATT&CK: T1078 Valid Accounts (contextual; a denied attempt alone does not prove valid-account abuse).
- Triage: validate identity, target, authorization and related events.

## Rule QR-1003 — Potential port scan
- Event property: firewall/router connection attempt or deny.
- Group by: source IP.
- Threshold: 8 or more distinct destination ports within 2 minutes.
- Response: create offense; notify SOC.
- ATT&CK: T1046 Network Service Discovery.
- Triage: correlate destination hosts, allow/deny outcomes and approved scanner inventory.

## Alert routing
Configure QRadar email notification or an approved ticket/syslog integration in the deployment's system notification settings. Use a dedicated SOC test recipient. Test delivery with a synthetic event before enabling production alerting.

## Validation
For each rule: generate authorized lab events, verify Log Activity parsing, confirm rule match/offense creation, inspect contributing events, test notification, then document false positives and tune thresholds.
