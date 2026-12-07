# QRadar incident investigation and reporting workflow

1. Open Offenses and record offense ID, rule, magnitude/severity and start time.
2. Review contributing events and validate source, destination, username, hostname and QID.
3. Pivot into Log Activity around the event time; search for preceding/following authentication and network activity.
4. Determine scope: additional hosts/accounts, successful logins, privileged actions and repeated indicators.
5. Preserve event exports and relevant endpoint/network evidence under the lab evidence policy.
6. Classify using ATT&CK as a behavioral reference; avoid claiming technique attribution from a single alert.
7. Record disposition, confidence, impact, containment and remediation.
8. Close or escalate the offense according to SOC procedure.

## Report fields
Incident ID; rule/offense; timeline; affected assets; source/destination; account; evidence; ATT&CK mapping; impact; confidence; response; root cause; corrective/preventive actions; analyst and closure time.
