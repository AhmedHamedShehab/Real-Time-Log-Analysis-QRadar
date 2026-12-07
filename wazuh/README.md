# Wazuh alternative SIEM configuration

Use Wazuh when IBM QRadar is not available in the academic lab. Wazuh is a separate SIEM/XDR platform; the included Python dashboard is not Wazuh.

## Deployment
Follow the official current single-node Docker deployment instructions because Wazuh releases, certificates and resource requirements change:
https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html

After deployment:
1. Add a Linux/Windows agent using the current Wazuh dashboard enrollment workflow.
2. Configure the agent to collect authentication and system logs.
3. Add the custom rules from `custom_rules.xml` to the manager rules directory (commonly `/var/ossec/etc/rules/`).
4. Validate syntax with `wazuh-logtest` before restarting the manager.
5. Confirm events and rule IDs in the Wazuh dashboard.

Do not paste custom XML into production before validating it against your installed Wazuh version.
