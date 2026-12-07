# IBM QRadar — setup and log-source onboarding

1. Deploy an entitled QRadar appliance/virtual appliance according to the IBM documentation for the exact version and license available to your institution.
2. Configure management interface, DNS, NTP, routes and storage; restrict console access to the lab network.
3. Open the QRadar Console and confirm system health.
4. Navigate to **Admin → Data Sources → Events → Log Sources** (labels can vary by version).
5. Add each source with the correct vendor/product and protocol. Prefer supported DSM auto-detection; use Syslog (TCP/TLS where supported) or the supported agent/collector for the source.
6. Configure Linux auth/syslog, Windows event collection, router and firewall forwarding. Verify each source's status and event parsing in Log Activity.
7. Confirm normalized username, source/destination IP, event category, severity and QID fields before writing rules.

## Lab source inventory
| Source | Example | Transport | Validation |
|---|---|---|---|
| Linux server | LAB-SRV-01 auth.log | Syslog | SSH success/failure parsed |
| Windows endpoint | LAB-WIN-01 Security events | WinCollect / supported method | Logon audit events visible |
| Router | LAB-RTR-01 | Syslog | ACL/connection events visible |
| Firewall | LAB-FW-01 | Syslog / supported DSM | allow/deny events visible |

Use fictional lab assets only. Do not point this exercise at production systems without authorization.

## Reference
IBM QRadar documentation: https://www.ibm.com/docs/en/qradar-common
