# Complete setup, step by step

[Manual](README.md) · [Deutsch](../de/full-setup.md)

This guide walks once through a complete setup as it runs in production: Ironwatch with the security module
(Wazuh) on its own VM behind an existing reverse proxy, Linux and Windows servers with agents, a Proxmox host,
Docker hosts, network devices, extensions, notifications with escalation, and backups. The details are in the
linked chapters of the manual. This page is about the order of the steps and the places where a real setup gets
stuck (firewalls, proxy, Wazuh ports).

All names and addresses are examples: `monitoring.example.com` for the public address, `10.0.0.20` for the
Ironwatch VM, `10.0.0.2` for the reverse proxy.

## Target picture

```
                       Browsers, phones (ntfy)
                                │ HTTPS 443
                    ┌───────────▼────────────┐
                    │ Reverse proxy (HAProxy)│  /ironwatch → 10.0.0.20:8090
                    │ 10.0.0.2               │  /wazuh     → 10.0.0.20:8443
                    └───────────┬────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────┐
│ Ironwatch VM 10.0.0.20 (Debian, Docker)                          │
│ Web UI/API · Postgres · VictoriaMetrics · VictoriaLogs           │
│ central collector (SNMP, syslog, checks) · extension runner      │
│ Wazuh manager, indexer, dashboard (profile "security")           │
└──▲───────────────▲───────────────────▲──────────────────▲────────┘
   │ 8090 (HTTP)   │ 1514/1515 (Wazuh) │ 514 syslog       │ 8006 API (outgoing)
   │               │                   │ 161 SNMP (outg.) │
 Linux/Windows servers              switches, UPS,      Proxmox VE,
 with Alloy + Wazuh agent           printers, firewalls Elasticsearch, …
   ▲
   │ HTTPS outgoing
 Site collector in a customer network (SNMP, syslog, checks, extensions on site)
```

## 1. Plan

**VM for Ironwatch:** Debian 12 or 13, 4 vCPU, 8 GB RAM, 60 GB disk (for about 100 systems with Wazuh, 90 days of
metrics, 30 days of logs). Without Wazuh, 2 vCPU and 2 GB RAM are enough. See
[Requirements](installation.md#requirements).

**Address:** either a host name of its own (`monitoring.example.com`) or a path below an existing host name
(`https://example.com/ironwatch/`). This guide uses the path because it is the harder case; with a host name of
its own, `IRONWATCH_BASE_PATH` and `WAZUH_DASHBOARD_BASE_PATH` are not needed.

**Connections** – agree on them with whoever runs the firewalls first:

| From | To | Port | Purpose |
|---|---|---|---|
| reverse proxy | Ironwatch VM | `8090/tcp` | web UI, API, installers |
| reverse proxy | Ironwatch VM | `8443/tcp` | Wazuh dashboard |
| monitored servers | Ironwatch VM (direct) or proxy | `8090/tcp` or `443/tcp` | agent metrics and logs |
| monitored servers | Ironwatch VM (direct) | `1514/tcp`, `1515/tcp` | Wazuh agent (events, enrolment) |
| network devices | Ironwatch VM | `514/udp+tcp` | syslog |
| Ironwatch VM | network devices | `161/udp` | SNMP queries |
| Ironwatch VM | Proxmox nodes | `8006/tcp` | Proxmox API (extension) |
| Ironwatch VM | extension services | per service, e.g. `9200/tcp` | Elasticsearch, Kibana, … |
| Ironwatch VM | internet | `443/tcp` | images, threat intelligence data, notifications |
| site collector | proxy | `443/tcp` | data from customer networks |

Agents only open outgoing connections; nothing needs to be opened on the monitored servers.

## 2. Prepare the VM

As root on the Ironwatch VM. Install Docker from the official repository:

```bash
apt-get update && apt-get install -y ca-certificates curl
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo $VERSION_CODENAME) stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update && apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
docker compose version
```

For the Wazuh indexer (OpenSearch):

```bash
echo 'vm.max_map_count=262144' > /etc/sysctl.d/90-wazuh.conf
sysctl --system
```

The clock must be right (`timedatectl` → *System clock synchronized: yes*), otherwise time series, 2FA codes and
Wazuh certificates do not match.

## 3. Install Ironwatch

```bash
mkdir -p /opt && cd /opt
curl -fsSL https://github.com/marcwoge/infrastructure-monitoring/releases/latest/download/ironwatch-deploy.tar.gz | tar xz
cd ironwatch
cp .env.example .env
chmod 600 .env
```

In `.env`:

```ini
# one-time initial password for "admin" (at least 10 characters); a new one is set at the first login
IRONWATCH_ADMIN_PASSWORD=a-long-initial-password

# start the security module (Wazuh)
COMPOSE_PROFILES=security

# port the reverse proxy connects to (8080 is often taken on this VM)
IRONWATCH_HTTP_PORT=8090

# behind HTTPS
IRONWATCH_COOKIE_SECURE=true

# below a path instead of a host name of its own
IRONWATCH_BASE_PATH=/ironwatch
WAZUH_DASHBOARD_BASE_PATH=/wazuh

# The Wazuh dashboard is bound to 127.0.0.1 by default. The proxy runs on another VM, so publish it on
# this VM's LAN address here (the firewall below restricts the port to the proxy).
WAZUH_DASHBOARD_BIND=10.0.0.20
```

Start:

```bash
docker compose up -d
docker compose ps
```

The first start takes 3–10 minutes: the images are pulled, the `init` container creates all internal passwords
and certificates and exits with `(0)`, then the Wazuh indexer, manager and dashboard start. It is done when all
services are *running* or *healthy*. Check locally:

```bash
curl -s http://127.0.0.1:8090/api/v1/version
```

All options: [Configuration](installation.md#configuration-reference-deployenv).

### On small hardware (mini PC, Raspberry Pi)

All images exist for x86-64 and ARM64, including Wazuh's. Ironwatch therefore also runs on a mini PC or a
Raspberry Pi – what matters is memory and storage:

| Device | Without Wazuh | With Wazuh |
|---|---|---|
| x86-64 mini PC (e.g. Intel N100, 16 GB RAM, NVMe SSD) | good | good, the recommended small option |
| Raspberry Pi 5 with 8 GB | good | tight, for a few systems |
| Raspberry Pi 5 with 16 GB | good | suitable for small environments |
| Raspberry Pi 4 / 4 GB and less | for a few systems | no (the Wazuh indexer alone needs 2–3 GB) |

- **Storage:** an SSD (on a Pi 5 NVMe via HAT or a USB SSD), **no SD card**: metrics, logs and the Wazuh index
  write constantly and wear out SD cards within weeks.
- **Raspberry Pi OS / Debian 64-bit** (`uname -m` → `aarch64`). By default the Pi 5 uses a kernel with 16 KB memory
  pages, which some databases and Java programs cannot run on. If a container (above all the Wazuh indexer)
  crashes, add `kernel=kernel8.img` to `/boot/firmware/config.txt` and reboot (`getconf PAGESIZE` → `4096`).
- Choose shorter retention, e.g. `VM_RETENTION=30d` and `VL_RETENTION=14d`.
- A Pi also makes a good **site collector** (step 13) – 1–2 GB are enough for that.

## 4. Reverse proxy

The proxy forwards `/ironwatch` and `/wazuh` **with the path unchanged** and passes on host and scheme. Example for
HAProxy:

```haproxy
frontend https
    bind :443 ssl crt /etc/haproxy/certs/
    http-request set-header X-Forwarded-Proto https
    acl is_ironwatch path_beg /ironwatch
    acl is_wazuh     path_beg /wazuh
    use_backend bk_ironwatch if is_ironwatch
    use_backend bk_wazuh     if is_wazuh

backend bk_ironwatch
    option forwardfor
    timeout server 120s
    server ironwatch 10.0.0.20:8090 check

backend bk_wazuh
    # the dashboard uses a self-signed certificate of the stack
    server wazuh 10.0.0.20:8443 ssl verify none check
```

Check with `haproxy -c -f /etc/haproxy/haproxy.cfg`, then `systemctl reload haproxy`. Examples for nginx and
Caddy: [HTTPS](installation.md#https) and [Under a path](installation.md#under-a-path).

Then open `https://example.com/ironwatch/`. Ironwatch trusts the `X-Forwarded-*` headers only from proxies in
private networks (10/8, 172.16/12, 192.168/16); with `IRONWATCH_TRUSTED_PROXIES=<HAProxy IP>/32` in `.env` only
the HAProxy (recommended).

## 5. Firewall on the Ironwatch VM

**Important:** Docker publishes ports past the `INPUT` chain. Rules for `8090`, `8443`, `1514`, `1515` and `514`
therefore belong in the `DOCKER-USER` chain, not in `INPUT` (and not only in ufw). Example with iptables – only the
proxy on web UI and dashboard, only the server networks on the agent and Wazuh ports:

```bash
# incoming interface of the VM, e.g. ens18
IF=ens18
iptables -I DOCKER-USER -i $IF -p tcp -m multiport --dports 8090,8443,1514,1515 -j DROP
iptables -I DOCKER-USER -i $IF -p tcp -s 10.0.0.2  -m multiport --dports 8090,8443 -j RETURN
iptables -I DOCKER-USER -i $IF -p tcp -s 10.0.0.0/24 -m multiport --dports 8090,1514,1515 -j RETURN
iptables -I DOCKER-USER -i $IF -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
```

`-I` inserts at the top, so the order above is the reverse of how the rules apply. Make them persistent, e.g. with
`iptables-persistent` (`netfilter-persistent save`) or in the existing firewall script. If there is also a
firewall on the hypervisor or between the networks, open the same connections there – see the table in step 1.

## 6. First login and basic settings

1. Sign in as `admin` with the initial password and set your own. Then remove `IRONWATCH_ADMIN_PASSWORD` from
   `.env`; it is not used any more anyway.
2. User menu → *Account & sign-in*: set up **two-factor sign-in** ([details](administration.md#two-factor-authentication)).
3. *Settings → Notifications*: **Web UI address** `https://example.com/ironwatch`, time zone, reminder interval.
4. Create **channels** and press **Send test** for each ([details](administration.md#notifications)). A proven
   setup with escalation:

   | Channel | Minimum severity | Escalation | On-call hours |
   |---|---|---|---|
   | e-mail to the team | warning | immediately | always |
   | push (ntfy) to the on-call phone | critical | after 15 min unacknowledged | Mon–Sun 18:00–08:00 and Sat–Sun all day |
   | Telegram to the team lead | critical | after 60 min unacknowledged | always |

   For push, go through the [ntfy setup](administration.md#push-to-the-phone). Publish the ntfy port (`8089`) through
   the proxy under a host name of its own and set `NTFY_BASE_URL` if phones connect from outside.
5. *Settings → Users*: personal accounts instead of sharing `admin`, roles administrator / operator / viewer. Or
   sign-in via [LDAP / Active Directory](administration.md#ldap--active-directory) or
   [single sign-on](administration.md#single-sign-on-openid-connect) with group mapping.
6. *Settings → Appearance*: product name, logo, colours, links to imprint and privacy policy
   ([white label](administration.md#appearance-white-label)).
7. *Settings → Integrations*: check that **Wazuh** is connected and **Threat intelligence** shows a data status
   (a few minutes after the start). Enter the address of the Wazuh dashboard (`https://example.com/wazuh/`);
   **Show credentials** gives the sign-in for it.

## 7. Tenants and agent tokens

*Settings → Tenants & agents*: one tenant per customer or business unit (e.g. `internal`, `customer-a`), then one
**agent token** per tenant. The token is shown only once, together with ready-made install commands
([details](connecting.md#1-create-a-tenant-and-an-agent-token)).

**Which address in the install commands?** The commands contain the address the page is currently opened with. The
Wazuh agent connects to exactly this host name on `1514`/`1515` – that does not work through the HTTP proxy. Two
ways:

- **Servers in your own network:** open Ironwatch once directly at `http://10.0.0.20:8090/` (direct access without
  the path keeps working) and copy the commands there. The agent and the Wazuh agent then talk to the VM directly.
- **Servers outside:** copy the commands via `https://example.com/ironwatch/` and forward `1514`/`1515` on the
  proxy as TCP (HAProxy `mode tcp`) to the VM, or leave out the Wazuh agent there with `IRONWATCH_WAZUH=0` or
  `-NoWazuh`.

## 8. Linux servers

On every server as root (Debian, Ubuntu; LXC containers too):

```bash
curl -fsSL http://10.0.0.20:8090/install/linux.sh | IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=hq bash
```

This installs Grafana Alloy and the Wazuh agent as systemd services. After about a minute the server appears in
the overview, and after a few minutes under *Security* with its agent and – after the first package scan – its
vulnerabilities.

- **Docker hosts:** add `IRONWATCH_DOCKER=1` (gives the agent access to the Docker socket; that equals root rights,
  so only on purpose) and a profile with the *Docker containers* module ([details](connecting.md#docker-containers)).
  Connect the Ironwatch VM itself this way too: all stack containers then appear with their logs.
- **Proxmox host:** install the agent directly on the Proxmox node (it is a Debian) – for CPU, memory, file
  systems, journal and Wazuh. Guests and storage are read additionally by the extension (step 11).
- Running the command again updates the agent; the server keeps its identity.

## 9. Windows servers

PowerShell as administrator:

```powershell
& ([scriptblock]::Create((irm http://10.0.0.20:8090/install/windows.ps1))) -Token iw_… -Site hq
```

Installs Alloy and the Wazuh agent as services. For many servers, save the script and distribute it as a **GPO
computer startup script** with the same parameters ([details](connecting.md#windows-server-powershell-as-administrator)).

## 10. Profiles: what else is monitored

*Settings → Agents → Profiles* ([details](connecting.md#3a-profiles-databases-iis-and-log-files)) – for example:

| Profile | Applies to | Checks |
|---|---|---|
| Docker hosts | Linux, server names of the Docker hosts | Docker containers |
| Application logs | Linux, tenant `internal` | log files `/opt/*/logs/*.log` |
| Databases | server names of the DB servers | PostgreSQL / MySQL / SQL Server with a read-only user |
| IIS | Windows, server names of the web servers | IIS |
| Prometheus | individual servers | Prometheus endpoint, e.g. NiFi, exporters |

Changes reach the agents within a minute; *Settings → Agents* shows the status *Fetched* per agent.

## 11. Extensions

*Settings → Extensions → Catalog* ([details](extensions.md#using-extensions)):

- **Proxmox VE:** create the user `ironwatch@pve` with role `PVEAuditor` and an API token, add a device with
  `https://<node>:8006` ([guide](extensions.md#setting-up-proxmox-ve)). The Ironwatch VM needs access to port
  `8006` of the node for this – hypervisor firewalls often block it.
- **Elasticsearch, Kibana, MediaWiki:** add the service with address and (read-only) access, **Test connection**.
- **VMware vSphere:** via the bundled exporter ([guide](extensions.md#setting-up-vmware-vsphere)).
- **FRITZ!Box** and devices in customer networks: via a site collector (step 13)
  ([guide](extensions.md#setting-up-a-fritzbox)).

Every device gets a detail page; packages bring alert rules and dashboards.

## 12. Network devices and checks

*Settings → Devices & checks*:

- **SNMP devices** (switches, firewalls, UPS with `apcups`, printers, NAS): address, modules, v2c community or v3
  ([details](connecting.md#4-network-devices-snmp)). On the devices, allow read access for `10.0.0.20` only.
- Send the devices' **syslog** to `10.0.0.20:514`; Ironwatch assigns it by IP address.
- **Web checks** for all public addresses (certificate expiry included), **port checks** for mail, VPN and so on,
  **ping** for devices without SNMP ([details](connecting.md#5-website-port-and-ping-checks)).

## 13. Site collectors

For customer networks the Ironwatch VM cannot reach: on a Linux machine with Docker in the customer network (a
Raspberry Pi is enough)

```bash
curl -fsSL https://example.com/ironwatch/install/collector.sh | sudo IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=customer-a bash
```

The collector connects outbound via HTTPS through the proxy. Then select it under *Polled by* for devices, checks
and extensions ([details](connecting.md#6-site-collectors-for-remote-networks)).

## 14. Alert rules, log rules, maintenance windows

- *Settings → Alert rules*: review thresholds and durations of the built-in rules
  ([details](administration.md#alert-rules)). The security rules (*Security event*, *Actively exploited
  vulnerability*, *Out of vendor support*) are on.
- **Log rules** for recurring problems, fastest from the log explorer with **As alert rule**, e.g. "failed
  password" from 10 matches in 5 minutes ([details](administration.md#log-rules)).
- **Log processing:** mask e-mail addresses, IP addresses and passwords in logs before they leave the server,
  and extract fields such as response times ([details](administration.md#log-processing)).
- **Maintenance windows** for planned work (updates, reboots), so nobody is woken up at night
  ([details](using.md#maintenance-windows)).

## 15. Secure operations

- **Back up** the volumes `ironwatch_secrets` and `ironwatch_pg-data` daily, the others as needed
  ([Backup](operations.md#backup)). Without `ironwatch_secrets`, stored credentials can no longer be decrypted.
- **External watchdog** that reports when Ironwatch itself fails ([Watchdog](operations.md#watchdog)).
- **Updates:** new release as in [Updating](operations.md#updating) – maintenance window, backup, unpack the deploy
  package, `docker compose pull && docker compose up -d`. Agents keep running.
- Adjust **retention** to the storage: `VM_RETENTION`, `VL_RETENTION` ([Data retention](operations.md#data-retention)).

## Acceptance checklist

- [ ] Web UI reachable at `https://example.com/ironwatch/`, version at the bottom of the page is right
- [ ] Wazuh dashboard reachable at `https://example.com/wazuh/`
- [ ] Admin with own password and 2FA, personal accounts created
- [ ] Every channel has a successful **Send test**; the escalation channel checked once with a test alert
- [ ] All servers *online* in the overview, under *Security* with a connected agent and vulnerabilities
- [ ] *Settings → Integrations*: Wazuh connected, threat intelligence up to date
- [ ] Docker hosts show their containers, the Proxmox host its guests in the dashboard
- [ ] SNMP devices and checks green, syslog visible in the log explorer
- [ ] Firewall: from outside the allowed networks, `8090`, `8443`, `1514`, `1515` are not reachable
- [ ] Backup runs and has been restored once as a test
- [ ] External watchdog set up

## Common pitfalls

| Symptom | Cause |
|---|---|
| Proxy returns 503, local `curl` on `:8090` works | firewall of the VM (`DOCKER-USER`) or of the hypervisor does not let the proxy through |
| Page loads without styles, links without `/ironwatch` | the proxy strips the path or `IRONWATCH_BASE_PATH` is missing |
| Sign-in works but you are logged out at once | `IRONWATCH_COOKIE_SECURE=true` with access over HTTP |
| Server present, but no agent under *Security* | `1514`/`1515` blocked or install command copied via the proxy host name (step 7) |
| Wazuh indexer does not start | `vm.max_map_count` not set or too little RAM |
| Proxmox extension: *Test connection* times out | port `8006` blocked from the Ironwatch host |
| Docker containers missing | agent installed without `IRONWATCH_DOCKER=1` or no profile with *Docker containers* |

More hints: [Troubleshooting](operations.md#troubleshooting).
