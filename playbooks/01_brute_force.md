# Incident Playbook — Excessive Login Attempts
**Rule:** QR-1001 | **ATT&CK:** T1110.001 Password Guessing

**Detection:** 5+ failed authentication events for one account from one source within 5 minutes.

**Investigate:** Confirm source and target; review authentication method; search for a subsequent successful login; identify account privilege and whether source is an approved scanner/test host.

**Contain:** If unauthorized activity is credible, temporarily block or rate-limit the source at the approved control; disable/reset the affected account only under account-owner/IR approval; preserve logs.

**Recover:** Validate account owner, rotate exposed credentials if compromise is supported, monitor for repeat attempts, tune MFA and lockout controls.

**Evidence:** event IDs, timestamps, account, source IP, target host, success/failure sequence, offense ID.
