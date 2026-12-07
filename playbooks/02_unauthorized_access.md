# Incident Playbook — Unauthorized Access Attempt
**Rule:** QR-1002 | **ATT&CK context:** T1078 Valid Accounts (not proof by itself)

**Detection:** Access denied for a restricted resource.

**Investigate:** Verify identity, resource sensitivity, access policy, recent role changes, source host and adjacent successful actions.

**Contain:** Revoke or suspend access only if misuse is confirmed and authorized; preserve audit logs; isolate endpoint only when supporting evidence warrants it.

**Recover:** Correct permissions, review least privilege, confirm service availability and monitor repeated denials.

**Evidence:** event ID, username, resource, policy decision, source IP, related events, approvals.
