# Ironwatch documentation

[Deutsch](../de/README.md)

0. **[Complete setup, step by step](full-setup.md)** – a full setup from the VM to acceptance: reverse proxy,
   firewall, Wazuh, agents, Proxmox, extensions, escalation, backups; small hardware.
1. **[Installation](installation.md)** – requirements, installing the stack, first steps, ports, HTTPS,
   configuration reference.
2. **[Connecting systems](connecting.md)** – Windows and Linux servers, profiles (databases, IIS, log files),
   site collectors, [network discovery](connecting.md#network-discovery), [Greenbone scans](connecting.md#network-vulnerability-scans-greenbone--openvas), network devices (SNMP, syslog), website/port/ping checks.
3. **[Using Ironwatch](using.md)** – overview page, system detail page, log explorer, checks & devices, alerts,
   [topology map](using.md#topology-map), maintenance windows,
   [reports & SLA](using.md#reports--sla) (availability per tenant, PDF, monthly e-mail).
4. **[Administration](administration.md)** – users and roles, two-factor authentication, single sign-on (OIDC), LDAP / Active Directory, tenants and tenant visibility, notifications,
   alert rules, log processing (masking, fields), appearance (white-label), integrations, audit log.
5. **[Extensions](extensions.md)** – installing packages (FRITZ!Box, Elasticsearch, Kibana …), dashboards,
   and the package format for writing your own.
6. **[Operations](operations.md)** – updates, backup and restore, watchdog, data retention, troubleshooting.

## Terms

| Term | Meaning |
|---|---|
| **Tenant** | A customer or organisational unit. Every system, log line and alert belongs to exactly one tenant. Ironwatch's own components appear under the built-in tenant `platform`. |
| **Agent** | Grafana Alloy installed on a server; collects metrics and logs and sends them to Ironwatch. |
| **Agent token** | Secret per tenant (`iw_…`) that agents use to authenticate, either for servers or for site collectors. It determines the tenant – an agent cannot write into another tenant. |
| **Agent key** | Secret per system (`ik_…`), issued on its first contact. It binds the system's name to this one installation, so another system with the same token cannot fetch its configuration. |
| **Site** | Free-text location name (e.g. `hq`, `branch-berlin`) used for filtering and to assign devices and checks to a collector. |
| **Collector** | An agent that queries things it can reach over the network: SNMP devices, syslog, website/port/ping checks. The stack contains a **central collector**; additional **site collectors** run inside customer networks. |
| **Profile** | Central rule describing what is monitored on which servers (e.g. "SQL Server on all Windows servers of tenant X"). |
