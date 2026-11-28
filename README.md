# Ironwatch

**Self-hosted monitoring and security for servers, network devices, websites and logs** – multi-tenant,
white-label and bilingual (English/German). Runs as a single Docker Compose stack.

[Deutsch](README.de.md) · [Documentation](docs/en/README.md) · [Dokumentation](docs/de/README.md)

> **Status: early development (phase 1).** Usable for testing and small installations; interfaces and
> configuration may still change between versions. Feedback and issues are welcome.

![Overview](docs/images/en/overview.png)

<sub>More screenshots: [system details](docs/images/en/host-detail.png) · [log explorer](docs/images/en/logs.png) ·
[checks & devices](docs/images/en/checks.png) · [extensions](docs/images/en/extensions.png) ·
[FRITZ!Box via extension](docs/images/en/fritzbox.png) · [dashboard](docs/images/en/dashboard.png)</sub>

## What it does

- **Servers** (Windows Server, Debian/Ubuntu): CPU, memory, disks, network, services, uptime, event log /
  journal / log files – via one small agent ([Grafana Alloy](https://grafana.com/docs/alloy/)) installed with
  a one-line command. What is checked on which server is configured centrally in the web UI.
- **Software:** IIS, Microsoft SQL Server, MySQL/MariaDB, PostgreSQL, Redis/Valkey, MongoDB, any log files.
- **Network devices** without an agent: switches, firewalls, UPS, printers, NAS via SNMP v2c/v3, plus syslog.
- **Websites and ports:** HTTP(S), TCP and ping checks including TLS certificate expiry.
- **Overview:** utilisation across all systems (median, average, maximum), alert and error history,
  top 5, disk-full forecast, a detail page per system and a full-text **log explorer**.
- **Alerting:** e-mail, Telegram, push notifications (bundled [ntfy](https://ntfy.sh) server) and webhooks,
  with thresholds, delays, reminders, acknowledgement and maintenance windows. An independent **watchdog** on a second host
  reports a total failure of Ironwatch itself.
- **Extensions:** connect further devices and services (FRITZ!Box, Elasticsearch, Kibana, any HTTP/JSON/XML or
  Prometheus endpoint) with a single YAML file – form, polling, charts, dashboards and alert rules included,
  no extra container. Catalog in [extensions/](extensions/).
- **Security (optional):** [Wazuh](https://wazuh.com) for file integrity, vulnerability and configuration
  audits.
- **Sign-in:** single sign-on via OpenID Connect (Microsoft Entra ID, Keycloak, …) and LDAP / Active Directory,
  with groups mapped to roles and tenants, plus local accounts with two-factor authentication (authenticator app, recovery codes), optionally
  required for administrators or all users; every change in the audit log.
- **Multi-tenant:** one installation for many customers; agents can only write into their own tenant,
  and users can be restricted to selected tenants.
- **White-label:** product name, logo, colours and legal links are set in the web UI – no rebuild.
- **Everything in the browser:** besides the initial admin password, no configuration files to edit;
  all internal passwords and certificates are generated automatically.

## Quick start

Requirements: Docker with Compose v2, about 1 GB free RAM, or about 6 GB with the optional Wazuh security module.
On Linux additionally `sysctl -w vm.max_map_count=262144` (only needed for Wazuh).

```bash
curl -fsSL https://github.com/marcwoge/infrastructure-monitoring/releases/latest/download/ironwatch-deploy.tar.gz | tar xz
cd ironwatch
cp .env.example .env      # set IRONWATCH_ADMIN_PASSWORD (at least 10 characters)
docker compose up -d
```

Open `http://<server>:8080`, sign in as `admin` with the initial password and choose your own password.
Then follow the [getting started guide](docs/en/installation.md#first-steps): create a tenant, an agent
token, and copy the install command to your first server.

## Documentation

| Guide | Contents |
|---|---|
| [Complete setup](docs/en/full-setup.md) | step by step from the VM to acceptance: proxy, firewall, Wazuh, agents, extensions, backups |
| [Installation](docs/en/installation.md) | requirements, install, first steps, ports, HTTPS, configuration reference |
| [Connecting systems](docs/en/connecting.md) | servers, profiles, databases, log files, network devices, checks, syslog |
| [Using Ironwatch](docs/en/using.md) | overview, system details, log explorer, checks & devices, alerts |
| [Administration](docs/en/administration.md) | users, roles, tenants, notifications, alert rules, branding, integrations |
| [Extensions](docs/en/extensions.md) | FRITZ!Box, Elasticsearch, Kibana and more; dashboards; writing your own packages |
| [Operations](docs/en/operations.md) | updates, backup and restore, data retention, troubleshooting |

## Architecture

```
 Servers (agent)  ─┐                       ┌─ VictoriaMetrics (metrics)
 Site collectors  ─┼──► gateway ──► core ──┼─ VictoriaLogs (logs)
 Devices (SNMP,    │    (Caddy)   (Go API) ├─ PostgreSQL (users, settings, alerts)
 syslog, checks) ──┘                       ├─ ntfy (push), Wazuh (security, optional)
                                           └─ web UI (React)
```

Ironwatch does not reinvent the measuring engines – it combines proven open-source components
(Grafana Alloy, VictoriaMetrics, VictoriaLogs, Wazuh, ntfy, Caddy) and adds the data model, central
configuration, alerting, multi-tenancy, white-label UI and translations.

## Development

```bash
# Backend tests without a local Go installation; the API tests need PostgreSQL:
docker run -d --name ironwatch-test-pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:18.7-alpine3.24
docker run --rm --add-host=host.docker.internal:host-gateway \
  -e IRONWATCH_TEST_DATABASE_URL="postgres://postgres:test@host.docker.internal:55432/postgres?sslmode=disable" \
  -v "$PWD:/src" -w /src/backend golang:1.27.4-alpine go test ./...
# The LDAP test also needs an OpenLDAP server: scripts/ci/ldap-test-server.sh starts one and prints the variables

# Frontend (proxies /api to a running stack); npm run check:locales compares the translations
cd web && npm ci && IRONWATCH_API=http://localhost:8080 npm run dev

# Whole stack built from source instead of the published images
cd deploy && docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

Changes go into [CHANGELOG.md](CHANGELOG.md); releases are described in [CONTRIBUTING.md](CONTRIBUTING.md).

See [CONTRIBUTING.md](CONTRIBUTING.md). Planned work: [GitHub issues](https://github.com/marcwoge/infrastructure-monitoring/issues) (labels *phase 1–5*). Concept (German): [PLAN.md](PLAN.md).

## License

Dual-licensed: **AGPLv3** ([LICENSE](LICENSE)) or a commercial license ([COMMERCIAL.md](COMMERCIAL.md)).
Contributions require the [CLA](CLA.md). Third-party components: [THIRD_PARTY.md](THIRD_PARTY.md).
Security issues: [SECURITY.md](SECURITY.md).
