# Connecting systems

[Documentation index](README.md) · [Deutsch](../de/connecting.md)

All monitored data reaches Ironwatch through three ways:

| What | How | Installed where |
|---|---|---|
| Windows and Linux servers | **agent** (Grafana Alloy) | on each server |
| Network devices (SNMP, syslog), websites, ports, ping | **collector** | central collector is part of the stack; optional **site collector** in remote networks |
| Ironwatch itself | built-in self-monitoring | nothing to do |

Agents and collectors only need **outgoing** HTTP(S) access to the Ironwatch web port. Their
configuration is managed centrally: on the system there is only a small start configuration and the
token; everything else is fetched from Ironwatch and re-checked every minute.

## 1. Create a tenant and an agent token

*Settings → Tenants & agents*

1. **Create tenant** – name (e.g. "Example Ltd") and short name (e.g. `example`; lowercase letters, digits, hyphen).
2. **Create agent token** for this tenant and choose its type: **Servers** or **Site collectors**
   (section 6). The token (`iw_…`) is shown **once** together with ready-made install commands – copy them now.
   Tokens are stored only as a hash; a lost token cannot be shown again, just create a new one.

The token determines the tenant on the server side. Revoking a token (*Revoke*) immediately stops all
agents using it. A server token cannot fetch the configuration of a site collector (SNMP credentials) and vice
versa. Tokens created before Ironwatch 0.1.17 are shown as *Servers and site collectors (old)*; replace them with
separate tokens.

### Agent keys: one system per name

All systems of a tenant share its token, and each system reports its own name. So that a compromised system
cannot pose as another one and fetch its configuration (database connections, SNMP credentials, values of
extensions), every system gets its own **agent key** (`ik_…`) on first contact. Ironwatch binds the name to
this installation (and to its type, server or collector); requests for this name without the key are refused
(HTTP 403).

- The key is stored next to the token: Linux `/etc/alloy/ironwatch-agent-key`, Windows
  `C:\ProgramData\Ironwatch\agent-key`, site collector `/opt/ironwatch-collector/key/agent-key`. Running the
  installer again keeps it.
- *Settings → Agents*, column **Binding**: *Agent key* – bound with key; *Without key* – installed before
  Ironwatch 0.1.17 (run the installer again); *Released* – the next system with this name takes it over.
- **Reinstalled a system from scratch** (or renamed a collector to a name used before)? Its key is gone, and
  Ironwatch refuses it. Click **Reset binding** for it in *Settings → Agents*; the next contact binds the name
  anew and issues a new key.
- *Settings → Tokens & agents* shows under **Used by** which systems use a token.
- **Require agent keys** (*Settings → Agents*) refuses systems without key. It is on for new installations; after
  an update from an older version switch it on once all agents have their key – it is the most important
  hardening step for agents.
- The first contact wins: anyone with a token of the tenant (say, from a compromised system) can take a name before
  the real system is installed. So every new binding (`agent.bound`) and every refusal for a foreign key or the
  wrong type (`agent.refused`, at most once an hour per reason) is in the **audit log** (*Settings → Audit log*).
  If a freshly installed system is refused, check there who bound the name, then reset the binding and, if in
  doubt, renew the tenant's token.

## 2. Install the agent on servers

The **site** is optional and free text (e.g. `hq`); it helps with filtering and with profiles.

### Linux (Debian, Ubuntu)

```bash
curl -fsSL https://monitoring.example.com/install/linux.sh | sudo IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=hq IRONWATCH_WAZUH_PASSWORD=… bash
```

Installs Grafana Alloy from the official package repository, the Wazuh agent (if the security module is
active; skip with `IRONWATCH_WAZUH=0`) and starts both as systemd services. Alloy runs as user `alloy`
with read access to the journal. `IRONWATCH_WAZUH_PASSWORD` only exists with the security module, see
[Enrollment password](#enrollment-password-security-module).

The installer trusts the signing keys of the Grafana and Wazuh repositories only if their fingerprint matches the
one pinned in the script (Grafana `B53A E77B ADB6 30A6 8304 6005 963F A277 1045 8545`, Wazuh
`0DCF CA55 47B1 9D2A 6099 5060 96B3 EE5F 2911 1145`) and aborts otherwise. Alloy and the Wazuh agent are
installed in exactly the versions pinned by Ironwatch and held (`apt-mark hold`); running the install command
again after an Ironwatch update brings them to the new versions.

### Windows Server (PowerShell as administrator)

```powershell
& ([scriptblock]::Create((irm https://monitoring.example.com/install/windows.ps1))) -Token iw_… -Site hq -WazuhPassword …
```

Installs Alloy and – unless `-NoWazuh` – the Wazuh agent as Windows services (automatic restart on failure).
For mass rollout, save the script and run it as a **GPO computer startup script** with the same
parameters; running it again is safe.

The installer checks the Alloy installer and the Wazuh MSI against SHA-256 sums pinned for the pinned versions
before running them and aborts on a mismatch. It also warns when the Authenticode signature is missing or not
from the expected publisher (Grafana Labs, Wazuh, Inc).

### Enrollment password (security module)

Wazuh accepts new agents only with the **enrollment password**. Ironwatch generates it during installation; it is
not part of the public install scripts. In the install commands of the web UI (*Settings → Agents* and after
creating a token), **Insert enrollment password** adds it – every reveal is recorded in the audit log.

The installer asks Ironwatch with the agent token for the **Wazuh group of the tenant** (`ironwatch-<short name>`)
and enrolls the Wazuh agent into it. Ironwatch uses this group to assign security events and vulnerabilities to
the tenant: if two tenants have a system with the same name, each sees only the findings of its own system.

The password is the same for all tenants. Share commands that contain it with trusted administrators only, and
restrict port `1515` to the servers' networks once they are enrolled
(see [Installation → Network ports](installation.md#network-ports)).

### What is always collected

| Linux | Windows |
|---|---|
| CPU, memory, file systems, network, load, uptime | CPU, memory, logical disks, network, uptime |
| failed systemd services | services set to start automatically that are not running |
| systemd journal (with severity), `/var/log/*.log` | event logs *System*, *Application*, *Security* (with severity) |

**Containers (LXC, e.g. on Proxmox):** inside a container the CPU counters show the whole host. The installer
detects the container (`systemd-detect-virt -c`), and Ironwatch then shows the container's own CPU usage
(100 % = all cores assigned to the container). Agents installed before 0.1.5 get this after running the installer
again.

After about a minute the server appears on the overview page and under *Settings → Agents* with
configuration status **Delivered**.

### When Ironwatch is unreachable

The agent fetches its configuration every minute (Linux: systemd timer `ironwatch-module.timer`, Windows: scheduled
task *Ironwatch agent configuration*) and keeps it locally. If Ironwatch is unreachable – maintenance, network
outage, both sides rebooting – the agent starts and keeps running with the last configuration and buffers:

- **Metrics** on disk (up to 8 hours) and sends them afterwards.
- **Logs** for up to 3 days: journal, log files and Windows event logs pause and continue from their saved
  position afterwards. If the agent is restarted during the outage, the lines waiting at that moment (a few
  seconds at most) are lost. A collector cannot buffer syslog from devices.

Agents installed before 0.1.14 need Ironwatch at start; run the install command once more to get the behaviour
above (the server keeps its identity and data).

## 3. Detected – monitor with one click

Every minute the agent reports what runs on its system: Docker, PostgreSQL, MySQL/MariaDB, Redis, MongoDB, SQL
Server, IIS, the logs of nginx and Apache, HAProxy, Traefik and Caddy, disks/RAID arrays and the Windows roles Active
Directory, DNS server, DHCP server and Hyper-V (names only, no data). Whatever is not monitored yet appears under *Settings → Agents* and on the system's detail page (for administrators) as
**Detected – monitor it?**:

- **Docker, IIS, web servers (Apache, nginx):** one click on **Monitor**. Ironwatch creates a profile *Auto: … (tenant)* or adds
  the system to it.
- **Reverse proxies (HAProxy, Traefik, Caddy):** one click on **Monitor** as well; the proxy's metrics endpoint must be
  switched on once by hand, see [reverse proxies](#reverse-proxies-haproxy-traefik-caddy).
- **Disks and RAID:** one click on **Monitor**; on Linux, SMART is read once smartmontools are installed
  (`apt install smartmontools`), see [disks and RAID](#disks-and-raid).
- **Windows server roles (Active Directory, DNS, DHCP, Hyper-V):** one click on **Monitor** per role, see
  [Windows server roles](#windows-server-roles-active-directory-dns-dhcp-hyper-v).
- **Databases:** Ironwatch shows the one command that gives the agent read access – for PostgreSQL on Linux without
  a password (the agent signs in as the local user `alloy`), otherwise with a random password for a user
  `ironwatch`. Run it on the server, then **Monitor now**; the connection is stored encrypted in the profile
  *Auto: … – system*.
- **Docker without access:** access to Docker equals root access and is therefore not granted from Ironwatch: run the
  install command once with `IRONWATCH_DOCKER=1`, then *Monitor* appears.

Detection needs agents from 0.1.14 (older ones: run the install command again).

## 3a. Profiles: databases, IIS and log files

![Agents and profiles](../images/en/profiles.png)

*Settings → Agents → Profiles*

A profile adds checks to all servers that match it:

- **Applies to:** tenant (optional), operating system (Linux/Windows/all), site (optional) and optionally
  an explicit list of server names.
- **Checks:**

  | Check | Configuration |
  |---|---|
  | Log files | absolute paths, one per line, `*` allowed (e.g. `/opt/app/logs/*.log`, `D:\Apps\Log\*.txt`) |
  | IIS (Windows) | nothing – adds IIS metrics and the IIS log files |
  | Microsoft SQL Server | label + connection, e.g. `sqlserver://user:password@localhost:1433` |
  | MySQL / MariaDB | label + connection, e.g. `user:password@(localhost:3306)/` |
  | PostgreSQL | label + connection, e.g. `postgresql://user:password@localhost:5432/postgres?sslmode=disable` |
  | Redis / Valkey | label + connection, e.g. `redis://ironwatch:password@localhost:6379` – [Redis](#redis) |
  | MongoDB | label + connection, e.g. `mongodb://ironwatch:password@localhost:27017/admin` – [MongoDB](#mongodb) |
  | Prometheus endpoint | label (e.g. `nifi`) + metrics URL, e.g. `http://localhost:9090/metrics` or `https://user:password@localhost:8443/nifi-api/flow/metrics/prometheus` – any tool with Prometheus metrics, read by the agent on the server |
  | Docker containers (Linux) | nothing – state, CPU, memory, network and logs of all containers on the server; needs [access to Docker](#docker-containers) |
  | Apache (Linux) | log files (default `/var/log/apache2/*.log`), optionally the address of the status page – [web servers](#web-servers-apache-nginx) |
  | nginx (Linux) | log files (default `/var/log/nginx/*.log`), optionally the metrics of an nginx-prometheus-exporter – [web servers](#web-servers-apache-nginx) |
  | HAProxy, Traefik, Caddy | optionally the address of the metrics endpoint (empty = the default below) – [reverse proxies](#reverse-proxies-haproxy-traefik-caddy) |

The **label** (e.g. `erp-db`) identifies the database in alerts and on the detail page. Connection
strings are stored encrypted and are never shown again; leave the field empty when editing to keep the
stored value. Use a dedicated read-only monitoring user on the database.

Changes reach the agents within a minute. The severity of log file lines is detected from the first level
word near the start of the line (`ERROR`, `warn`, `level=info` …).

### Docker containers

The module **Docker containers** shows all containers of a Linux server on its detail page – state, CPU
(100 % = one core), memory, Compose project and how long they have been running – and collects their logs
(log explorer, field `container`). A container that ran for at least 15 minutes and stops raises the alert
**Container no longer running**; stopped and removed containers stay visible for 24 hours.

The agent reads this through the Docker socket. Membership in the `docker` group is equivalent to root
access on the server, so it is not granted automatically. Grant it when installing:

```bash
curl -fsSL https://monitoring.example.com/install/linux.sh | sudo IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=hq IRONWATCH_DOCKER=1 bash
```

With Docker's containerd image store (the default for new installations since Docker 29) the installer
also gives the `docker` group access to the containerd socket (systemd drop-in
`/etc/systemd/system/containerd.service.d/ironwatch.conf`). To grant access afterwards on a server with the
agent already installed, run the installer again with `IRONWATCH_DOCKER=1` – the server keeps its identity
and data.

Then add the module to a profile that applies to the server.

### Redis

The **Redis / Valkey** module reads the figures from `INFO` – also from Valkey and Memurai. The system's detail page
shows per instance: state, version, memory used against `maxmemory` (with the eviction policy), clients, keys,
evicted keys per second, role (primary with its number of replicas, or replica), the persistence state (last RDB
snapshot and AOF write) and uptime, plus charts for memory, clients and commands per second.

Alerts (thresholds under *Settings → Alert rules*):

| Rule | Fires when |
|---|---|
| **Database unreachable** | the agent cannot reach Redis (wrong address, password or permissions) |
| **Redis memory almost full** | more than 90 % of `maxmemory` used for 5 minutes (without `maxmemory`, *Memory* applies instead) |
| **Redis persistence failed** | the last RDB snapshot (`BGSAVE`) or AOF write/rewrite failed – e.g. disk full or no write permission; Redis may then refuse writes |

**Reachability:** the agent connects like any client, normally locally to `localhost:6379`. If Redis only listens on
another address (`bind` in `redis.conf`) or a Unix socket, put the TCP address into the connection; with TLS use
`rediss://…`. If Redis runs in a container, its port must be published on the host (e.g. `127.0.0.1:6379:6379`).

**User with minimal rights (Redis 6 and later, ACL):** Ironwatch only needs `INFO` – no keys, no `CONFIG` (the agent
deliberately does not call `CONFIG GET`: that would need rights to read the whole configuration including passwords):

```bash
redis-cli ACL SETUSER ironwatch on '>A-LONG-RANDOM-PASSWORD' -@all +@connection +info +latency
redis-cli CONFIG REWRITE      # keep the user in redis.conf; with an aclfile use: redis-cli ACL SAVE
```

If the default user has a password, call `redis-cli` with `--user`/`--pass` or `-a`. Connection in the profile:
`redis://ironwatch:PASSWORD@localhost:6379`. URL-encode special characters in the password (`@` → `%40`).

**Without ACL:** for Redis before 6 (`requirepass` only) use `redis://:PASSWORD@localhost:6379`; without a password
(reachable locally only) simply `localhost:6379`.

When the agent detects Redis (Linux: port 6379, Windows: service *Redis*/*Memurai*), **Detected – monitor it?** shows
the ACL command with a random password.

### MongoDB

The **MongoDB** module reports whether the database is reachable (list *Databases* on the detail page and the alert
**Database unreachable**); the agent reads the server and replica set status for it. Create a user with the role
`clusterMonitor`:

```bash
mongosh admin --eval 'db.createUser({user: "ironwatch", pwd: "A-LONG-RANDOM-PASSWORD",
  roles: [{role: "clusterMonitor", db: "admin"}, {role: "read", db: "local"}]})'
```

Connection in the profile: `mongodb://ironwatch:PASSWORD@localhost:27017/admin` (with TLS `…?tls=true`). The agent
connects directly to this one instance, not to the whole replica set – set up an agent with its own profile on every
member. MongoDB is detected on Linux by port 27017, on Windows by the service *MongoDB*.

### Web servers (Apache, nginx)

![Web server tab](../images/en/webserver.png)

The modules **Apache** and **nginx** (Linux) read the web server's log files and split each access log line into
fields: `method`, `path` (without query string), `status`, `bytes`, `referer` (without query string), `user_agent`,
`client_ip` and – for Apache's `other_vhosts_access.log` – `vhost`. The Combined and Common Log Format are understood,
as Apache and nginx write them by default. Lines with status 5xx get the severity *error*, 4xx *warning*; lines of the
error logs keep their severity. They feed the **Web server** tab with the access statistics on the detail page (see
[Using Ironwatch](using.md#web-server)).

If the agent finds `/var/log/apache2`, `/var/log/httpd` or `/var/log/nginx`, one click on **Monitor** is enough
(profile *Auto: Apache (tenant)* or *Auto: nginx (tenant)*). If the logs were collected as *log files* in the auto
profile of the same name so far, the click replaces that module – the files are still read only once.

**Apache status (mod_status):** the agent also reads the status page `http://127.0.0.1/server-status?auto` –
requests per second, busy and idle workers, connections, data sent, uptime and version. On Debian and Ubuntu
`mod_status` is enabled already and only reachable locally. Otherwise (e.g. RHEL, `/etc/httpd/conf.d/status.conf`):

```apache
<Location "/server-status">
    SetHandler server-status
    Require ip 127.0.0.1 ::1
</Location>
```

Then `systemctl reload apache2` or `systemctl reload httpd`. Allow the page for `127.0.0.1` only – it shows the
requests in progress including client addresses. If it lives elsewhere, enter its address in the profile under
**Status page** (e.g. `http://127.0.0.1:8080/server-status`).

**nginx status (stub_status):** nginx does not offer its metrics in Prometheus format. To see connections and
requests per second, enable `stub_status` locally and let the
[nginx-prometheus-exporter](https://github.com/nginx/nginx-prometheus-exporter) turn it into metrics:

```nginx
server {
    listen 127.0.0.1:8080;
    location = /stub_status {
        stub_status;
        allow 127.0.0.1;
        deny all;
    }
}
```

```bash
nginx-prometheus-exporter --nginx.scrape-uri=http://127.0.0.1:8080/stub_status --web.listen-address=127.0.0.1:9113
```

In the profile, enter `http://127.0.0.1:9113/metrics` under **Exporter metrics** of the nginx module. The access
statistics do not need this – they come from the access logs alone.

**Privacy:** client addresses, referrers and user agents are personal data. A rule under *Settings → Log processing*
with **IPv4** or **IPv6** in mode **pseudonym** replaces the address in the line before it leaves the server; the
field `client_ip` then only holds the pseudonym (e.g. `<ip:1a2b3c4d5e6f>`), and top clients can still be counted.
Query strings are not copied into fields but remain in the log line itself – remove them with a mask rule of your own
if needed.

The alert rule **Web server: many server errors** reports when more than 10 % of the requests of the last 10 minutes
(from 20 requests on) were answered with 5xx; threshold and duration under *Settings → Alert rules*.

### Reverse proxies (HAProxy, Traefik, Caddy)

The modules **HAProxy**, **Traefik** and **Caddy** read the Prometheus metrics the proxy exposes itself – no extra
exporter is needed. The agent fetches them on the server every minute. They fill the **Web server** tab of the system
(see [Using Ironwatch](using.md#web-server)): state, uptime and (HAProxy) version, requests per second, server errors
(5xx) per second, open connections and the list of servers behind the proxy with their health; the overview of the
system shows requests, the share of server errors, open connections and how many servers are available.

| Module | Default address | Requests | Connections | Servers |
|---|---|---|---|---|
| HAProxy (2.4 or newer) | `http://127.0.0.1:8405/metrics` | responses of all frontends | current sessions of the frontends | servers per backend (UP, DOWN, MAINT, DRAIN, NOLB) |
| Traefik (v2, v3) | `http://127.0.0.1:8080/metrics` | requests of all entry points | open connections | servers per service (health check) |
| Caddy (2.x) | `http://127.0.0.1:2019/metrics` | requests per server | requests in flight | reverse proxy upstreams (health) |

If the endpoint lives elsewhere, enter its address in the profile under **Metrics address** (credentials as
`https://user:password@host:port/metrics` become basic auth and are stored encrypted). The metrics endpoints contain
no request data, but they reveal the structure of the setup (backend and server names, addresses): bind them to
`127.0.0.1` or an internal network and never publish them on the internet.

Alerts (*Settings → Alert rules*):

- **Reverse proxy: backend without servers** (critical, after 2 minutes) – an HAProxy backend is DOWN, or a Traefik
  service has no healthy server left.
- **Reverse proxy: server down** (warning, after 5 minutes) – a server behind HAProxy or Traefik, or a Caddy upstream,
  fails its health check. Servers of a backend that is down as a whole are covered by the alert above; HAProxy servers
  in maintenance (MAINT) do not count. Traefik and Caddy report server health only for services with a health check.
- **Web server: many server errors** – also counts the proxies: more than 10 % of the responses of the last 10 minutes
  with 5xx (from 20 responses on). The alert names the module (e.g. `haproxy`) as its subject.

If the agent finds `/etc/haproxy/haproxy.cfg`, `/etc/traefik`, `/etc/caddy/Caddyfile`, the `haproxy`, `traefik` or
`caddy` program or a running process of that name (also in a Docker container), it offers the module under **Detected –
monitor it?** (agents installed before these modules existed – for proxies in containers before Ironwatch 0.1.30 –: run
the install command again). The endpoint itself must be switched on once:

**Proxy in a container:** the agent reads the endpoint on the host. Publish the endpoint's port on the host's loopback
interface only, e.g. `- "127.0.0.1:8405:8405"` in Docker Compose, and let it listen on all interfaces of the container
(`bind :8405`). Ironwatch's own gateway (also Caddy) is not offered.

**HAProxy:** HAProxy 2.4 or newer with the built-in Prometheus exporter (the official Docker image and most distribution packages
include it; check with `haproxy -vv | grep -i prometheus`). Add a frontend of its own to
`/etc/haproxy/haproxy.cfg`:

```haproxy
frontend prometheus
    bind 127.0.0.1:8405
    mode http
    http-request use-service prometheus-exporter if { path /metrics }
    no log
```

Check with `haproxy -c -f /etc/haproxy/haproxy.cfg`, then `systemctl reload haproxy`. The servers' state needs health
checks (`check` on the `server` lines); without them HAProxy reports every server as UP. Requests to this frontend
(one per minute) are counted like any other.

**Traefik:** switch on the Prometheus metrics. By default Traefik serves them on its entry point `traefik` (port 8080,
the same as the API/dashboard) – bind it to the loopback interface:

```bash
--metrics.prometheus=true
--entryPoints.traefik.address=127.0.0.1:8080
```

or in `traefik.yml`:

```yaml
entryPoints:
  traefik:
    address: "127.0.0.1:8080"
metrics:
  prometheus: {}
```

A separate entry point is possible as well (`--entryPoints.metrics.address=127.0.0.1:8082`,
`--metrics.prometheus.entryPoint=metrics`); then enter `http://127.0.0.1:8082/metrics` in the profile. If Traefik runs
in Docker, publish the port to the host's loopback only (`-p 127.0.0.1:8080:8080`). Server health (`up`/`down`) needs a
health check on the service (`loadBalancer.healthCheck`).

**Caddy:** the metrics are served on the admin endpoint (`localhost:2019`, only reachable locally by default). The
per-request HTTP metrics must be switched on with the global option `metrics` at the top of the Caddyfile (before
Caddy 2.9: `servers { metrics }` inside the global options):

```caddyfile
{
	metrics
}
```

Then `systemctl reload caddy`. Do not make the admin endpoint reachable from the network – it can change the
configuration. If it is switched off (`admin off`), serve the metrics on a local site of their own and enter its
address in the profile:

```caddyfile
http://127.0.0.1:9180 {
	metrics
}
```

Caddy counts a request once per handler it passes (e.g. `subroute` and `reverse_proxy`); Ironwatch takes the handler
with the most requests per server, so requests are not counted twice. Upstream health needs active or passive health
checks in `reverse_proxy`.

### Disks and RAID

The module **Disks and RAID** watches the health of a server's hard disks and SSDs and of its RAID arrays:

| System | Source | Values |
|---|---|---|
| Linux | `smartctl` (smartmontools 7.0 or newer, JSON output) | SMART overall health, pre-failure attributes, reallocated, pending and uncorrectable sectors, NVMe wear and media errors, temperature, power-on hours |
| Linux | `/proc/mdstat` | software RAID (mdadm): state, missing or failed disks, rebuild with progress |
| Linux | `zpool status` | ZFS pools: state (ONLINE, DEGRADED, FAULTED …), resilver with progress |
| Windows | `Get-PhysicalDisk`, reliability counters | health of the physical disks (Healthy/Warning/Unhealthy), temperature, wear, uncorrected read/write errors, power-on hours |
| Windows | Storage Spaces | storage pools and virtual disks: health, repair with progress |

The agent suggests the module under **Detected – monitor it?** as soon as `smartctl` is installed, a software RAID
array or a ZFS pool exists (Linux), or a storage pool or a physical disk that is not virtual (Windows). It is not
suggested in containers (LXC …): they do not see the host's disks – set the module up on the host itself.

**Rights:** the agent (user `alloy`) runs without root rights and gets **no** access to the disks – reading SMART
needs raw access to the devices, and whoever has it can also read data or wipe disks. Instead, the installer sets up
a small service that runs as root and passes on only the values:

- `ironwatch-disk-health.timer` starts `/usr/local/lib/ironwatch/disk-health` every 5 minutes (systemd service
  `ironwatch-disk-health.service`, without network access, system and home directories read-only).
- The service runs `smartctl --json=g -a -n standby` for every disk listed by `smartctl --scan`, reads `/proc/mdstat`
  and `zpool status`, and writes only the values to `/var/lib/ironwatch/textfile/disk-health.prom` (group `alloy`,
  read-only).
- The agent reads this file with its textfile collector – it runs nothing with root rights itself, and there is no
  sudo rule.
- The service only reads the disks while the module is assigned to the server (it sees that in the agent's
  configuration); otherwise it does nothing.
- Disks in standby are **not** woken up (`-n standby`). Ironwatch then keeps reporting their last values (for up
  to 7 days, marked with `ironwatch_disk_standby 1`; stored in `/var/lib/ironwatch/disk-health-state`, readable by
  root only) – open alerts stay open instead of ending when the disk falls asleep and firing again when it wakes.
- Besides its device name (`/dev/sda`), every disk carries its serial number (without one: its WWN) as the label
  `serial`. When the kernel names the disks differently after a reboot, Ironwatch still compares the sectors with
  the values of the same disk.

On Windows, the scheduled task **Ironwatch disk health** does this (as SYSTEM, every 5 minutes); it writes to
`C:\ProgramData\Ironwatch\textfile`, which only SYSTEM and administrators may read.

**Setting it up on Linux:**

```bash
sudo apt install smartmontools
```

After about a minute the module appears under *Detected – monitor it?*. Nothing needs to be installed for mdadm and
ZFS. Depending on the controller, `smartctl --scan` lists disks behind a hardware RAID controller one by one (e.g.
MegaRAID as `/dev/bus/0:megaraid,2`); what the controller hides, Ironwatch does not see either – monitor the
controller itself with its own tool or SNMP.

> Agents installed before this module do not have the service yet: run the install command once more. The system
> keeps its identity and data.

**Alert rules** (adjustable under *Settings → Alert rules*):

| Rule | Default | When |
|---|---|---|
| **Disk: SMART failure** | critical, at once | SMART overall health “failed” or a pre-failure attribute reached its threshold; NVMe: critical warning (e.g. spare below threshold); Windows: health *Warning* or *Unhealthy* |
| **Disk: new bad sectors** | warning, at once | reallocated or pending sectors (NVMe/Windows: uncorrected media errors) grew within the last 24 hours; ends when they stay the same for 24 hours. Compared per serial number, not per device name; the old values of a newly connected disk do not count |
| **SSD worn** | warning, from 90 % | used share of the rated write endurance (NVMe *percentage used*, Windows *Wear*) |
| **Disk too hot** | warning, from 60 °C for 10 minutes | temperature of the disk |
| **RAID/pool degraded** | critical, after 2 minutes | mdadm array with a missing or failed disk or not started, ZFS pool not ONLINE, storage pool or virtual disk not *Healthy*. The metadata container of a firmware RAID (Intel RST/IMSM, DDF) is always *inactive* and does not count, only the arrays inside it |
| **RAID rebuilding** | info | mdadm recovery/resync/reshape, ZFS resilver, repair of a virtual disk; a check (mdadm check, ZFS scrub) does not count |

While it is rebuilt, an array is *degraded* at the same time – both alerts end up in the same incident.

**Checking it yourself** (on the server):

```bash
sudo systemctl start ironwatch-disk-health.service
sudo cat /var/lib/ironwatch/textfile/disk-health.prom
```

### Container image scanning (Trivy)

The module **Container image scanning** checks the local Docker images of a Linux server for known vulnerabilities
with [Trivy](https://trivy.dev) and keeps a software bill of materials (SBOM, CycloneDX) of each image. The findings
look like those of the security module – severity, CVSS, KEV and EPSS (with threat intelligence), fixed version –
plus the image, its tags and digest and the containers using it. It works without the security module (Wazuh).

**Ironwatch does not install Trivy** and downloads nothing onto the server: install it yourself from the Trivy
package repository (see the [Trivy installation guide](https://trivy.dev/latest/getting-started/installation/)),
for example on Debian and Ubuntu:

```bash
sudo apt-get install -y wget gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install -y trivy
```

With Docker and `trivy` on the server, the module appears under *Detected – monitor it?*; it can also be added to a
profile by hand (Linux only). Without Trivy the images are still listed and the page shows **Trivy not installed** –
there are no error messages in the agent's log.

**How it works:**

- `ironwatch-image-scan.timer` starts `/usr/local/lib/ironwatch/image-scan` every hour (systemd service
  `ironwatch-image-scan.service`, as root – Trivy reads the images through the Docker socket – with low CPU and I/O
  priority, at most 2 GB of memory before throttling and at most 4 hours per run). It does nothing while the module
  is not assigned to the server.
- It reports the local images (image ID, tags, digests) and the containers created from them to Ironwatch, which
  answers which images to scan: new or changed images (another image ID) at once, the others again after the
  **rescan interval** (default 24 hours, 1–168, set in the module) so that newly published vulnerabilities show up.
  Images of running containers come first; at most 10 images per run.
- The images are scanned **one after another**, each at most 15 minutes:
  `trivy image --image-src docker --scanners vuln --list-all-pkgs --format json`. Only local images are read –
  nothing is pulled from a registry. The SBOM is converted from the same report (`trivy convert --format cyclonedx`),
  without a second scan. Trivy keeps its vulnerability database in `/var/cache/ironwatch/trivy` and updates it
  itself (from its usual mirrors; the server needs internet access or a configured mirror, see Trivy's
  documentation on air-gapped environments).
- The reports go to Ironwatch with the agent's token and agent key (`POST /agent/images…`). A scan that times out
  or fails keeps the previous findings and is shown as such; an upload Ironwatch refuses is logged in the journal
  of `ironwatch-image-scan.service`. An image is asked for again 6 hours later at the earliest. After each run the
  scan cache is emptied (`trivy clean --scan-cache`, Trivy 0.53 and newer); the vulnerability database stays.
- Images without a tag and without a container (dangling layers of earlier builds) are left out.

On the page **Security**, the card **Container images** lists the systems with their scanner state, the images with
their vulnerability counts, the fixable share, the SBOM download (CycloneDX JSON) and the findings – by default those
of running containers, critical and high, ordered by priority like the security module's (actively exploited first,
then EPSS, severity, CVSS). A system's detail page shows its images as well.

**Alert rule** **Vulnerable container image** (critical, at once): a running container uses an image with an actively
exploited vulnerability (CISA KEV, needs threat intelligence) or a critical one that a newer version fixes. Critical
findings without a fix do not alert – nothing can be done about them but wait. One alert per image; the notification
lists the CVEs and the containers. It ends 30 minutes after the image was rebuilt, updated or removed.

When the module is removed from the server or the agent is deleted, its images, findings and alerts go too
(within 5 minutes). Ironwatch only accepts reports for images it asked the server to scan, keeps at most 20,000
findings per image and SBOMs up to 32 MB.

> Agents installed before this module do not have the service yet: run the install command once more.

**Checking it yourself** (on the server):

```bash
sudo /usr/local/lib/ironwatch/image-scan inventory
sudo systemctl start ironwatch-image-scan.service && journalctl -u ironwatch-image-scan.service -n 20
```

### Windows server roles (Active Directory, DNS, DHCP, Hyper-V)

Windows servers with these roles get one module each. The agent suggests each under **Detected – monitor it?** as soon
as the role is installed (recognised by the role's service: `NTDS`, `DNS`, `DHCPServer`, `vmms`):

| Module | Values |
|---|---|
| **Active Directory** | replication with every partner domain controller per naming context (failures in a row, last error code, from `repadmin /showrepl /csv`), time offset to the PDC emulator (`w32tm /stripchart`), SYSVOL and NETLOGON shared (`SysvolReady`) |
| **DNS server** | does the server answer for its forward zones (SOA query to 127.0.0.1, at most 20 zones); queries, responses and errors from its performance counters (the agent's `dns` collector) |
| **DHCP server** | per IPv4 scope: active, addresses in use and free, use in percent; per failover relationship: partner, mode, state; performance counters (`dhcp` collector) |
| **Hyper-V** | VMs by state; per VM: running, heartbeat, Hyper-V Replica (mode, state, health), number and age of the oldest checkpoint |

Ironwatch already watches the roles' services (NTDS, DNS, Netlogon, KDC, DFSR, DHCPServer, vmms …): a service set to
start automatically that is not running triggers the rule **Service not running**.

**How it is collected:** the scheduled task **Ironwatch server roles** (as SYSTEM, every 5 minutes) queries only the
roles assigned to the server in Ironwatch and writes the values to `C:\ProgramData\Ironwatch\roles` (SYSTEM and
administrators only), where the agent reads them with its textfile collector.

- **Read-only:** the task only runs queries (`repadmin /showrepl`, `w32tm /stripchart`, CIM, `Get-DhcpServerv4Scope`,
  `Get-VM` …) and changes nothing in AD, DNS, DHCP or the VMs.
- **Time-limited:** every query has its own time limit (15–60 seconds); if one hangs, the other roles still deliver
  their values, and the task ends after 4 minutes at the latest.
- **No credentials:** it runs on the server itself as SYSTEM – on a domain controller that account has the read
  rights needed, the other roles only need local rights.
- If a query fails (module missing, time limit), the role reports `ironwatch_server_role_query_ok 0` instead of
  values. Missing values raise none of the role's alerts, but after 30 minutes the warning **Server role cannot be
  queried**.

**Requirements:** a domain controller comes with `repadmin` and `w32tm`. For DHCP and Hyper-V the task uses the roles'
PowerShell modules, which Server Manager installs along with the role. If they are missing (role added with
`Install-WindowsFeature` without `-IncludeManagementTools`):

```powershell
Install-WindowsFeature RSAT-DHCP          # DHCP server
Install-WindowsFeature Hyper-V-PowerShell # Hyper-V
```

> Agents installed before these modules do not have the task yet: run the install command once more. The system
> keeps its identity and its data.

**Alert rules** (adjustable under *Settings → Alert rules*):

| Rule | Default | When |
|---|---|---|
| **Active Directory: replication failing** | critical, from 1 for 15 minutes | replication from a partner DC failed more times in a row than the threshold (failures): by default from the second in a row, a single one while a partner restarts does not trigger; 0 reports the first one |
| **Active Directory: SYSVOL not shared** | warning, after 30 minutes | SYSVOL or NETLOGON not shared, or SYSVOL not ready (`SysvolReady`) |
| **DHCP scope almost full** | warning, from 90 % for 10 minutes | an active scope has handed out more than this share of its addresses |
| **DHCP failover impaired** | warning, after 15 minutes | a failover relationship is not in the state *Normal* (e.g. *CommunicationInterrupted*, *PartnerDown*) |
| **Hyper-V replication critical** | critical, after 10 minutes | Hyper-V Replica reports a VM's health as *critical* (*warning* does not trigger) |
| **VM heartbeat lost** | warning, after 5 minutes | a running VM no longer sends its heartbeat after it had one (*LostCommunication*). VMs without integration services (*NoContact*) and VMs that are off are not rated |
| **Old Hyper-V checkpoint** | info, from 7 days | oldest checkpoint of a VM; Hyper-V Replica recovery points do not count, checkpoints left behind by backup software do |
| **Server role cannot be queried** | warning, after 30 minutes | the query of an assigned role fails (`ironwatch_server_role_query_ok 0`: PowerShell module missing, time limit …) – meanwhile its other alerts cannot fire |

**Check it yourself** (PowerShell as administrator on the server):

```powershell
Start-ScheduledTask -TaskName "Ironwatch server roles"
Get-Content C:\ProgramData\Ironwatch\roles\server-roles.prom
```

## 4. Network devices (SNMP)

*Settings → Devices & checks → Network devices*

| Field | Meaning |
|---|---|
| Name | shown in Ironwatch (letters, digits, `. _ -`) |
| Address | IP address or host name |
| Polled by | **Central collector** (device reachable from the Ironwatch host) or a **site collector** |
| Collected data | `system` (name, uptime), `if_mib` (interfaces/traffic), `apcups`, `printer_mib`, `synology`, `mikrotik`, `ubiquiti_unifi`, `paloalto_fw`, `cisco_wlc` |
| SNMP version | v2c (community) or v3 (user, authentication and encryption) |

Every device gets its own detail page (traffic per interface, response time, interface status) and an
alert when it stops answering. Every 30 minutes its LLDP and CDP neighbour tables are read as well (read-only, with
the same credentials) for the [topology map](using.md#topology-map); devices without LLDP/CDP simply have no
neighbours.

### Syslog

Send the devices' syslog to the collector that polls them (UDP or TCP port 514; RFC 3164 or 5424). Ironwatch
assigns messages to the device by its IP address, so they appear in the log explorer under the device name
and tenant. The same applies to devices added through an [extension package](extensions.md) of type network device
whose address is an IP address; the package can bring rules that turn the messages into fields.

#### Unknown senders

Messages from senders that are not (yet) set up as a device are stored anyway, under the host name from the
message:

- **Site collector:** always with the collector's tenant. The gateway sets the tenant of its token on everything a
  site collector sends; a collector cannot choose another one.
- **Central collector:** with the tenant chosen under *Settings → Devices & checks → Syslog from unknown senders*.
  Without one, the messages stay without tenant and are only visible to users without tenant restriction. The
  setting applies to new messages once the collector has fetched its configuration (≤ 1 minute); configured
  devices keep their own tenant.

Below it is the list of unknown senders (IP address, host name, collector, tenant, first/last seen, count, last
message) of the last 24 hours, 7 or 30 days. **Add as device** opens the device form with name, address, collector
and tenant filled in; once saved, new messages get the device's name and tenant. Messages already stored keep
their tenant.

The list is also in the log explorer (*Logs → Syslog from unknown senders*). Users with a tenant restriction only
see senders of their tenants there, and no senders without tenant.

## 5. Website, port and ping checks

*Settings → Devices & checks → Website and port checks*

| Type | Target | Measures |
|---|---|---|
| Website (HTTP/HTTPS) | `https://www.example.com` | success (2xx), response time, HTTP status, **days until the TLS certificate expires** |
| Port (TCP) | `mail.example.com:25` | port reachable, response time |
| Ping | host or IP address | reachable, response time |

Choose **Central collector** for targets on the internet or reachable from Ironwatch, or a site collector
for internal targets of a customer.

## 6. Site collectors for remote networks

For customer networks Ironwatch cannot reach, install one collector per site on any Linux machine with
Docker in that network. It needs an agent token of the type **Site collectors**; the command is shown after
creating one:

```bash
curl -fsSL https://monitoring.example.com/install/collector.sh | sudo IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=branch1 bash
```

Optional: `IRONWATCH_COLLECTOR_NAME` (default `collector-<hostname>`), `IRONWATCH_SYSLOG_PORT` (default 514).
The collector then appears in the *Polled by* lists for devices, checks and extension devices.

The install command starts three containers: `ironwatch-collector` (Grafana Alloy: SNMP, syslog, checks), `ironwatch-collector-config`
(fetches the configuration every minute; the collector keeps running with it while Ironwatch is unreachable) and
`ironwatch-runner` (polls the devices of [extensions](extensions.md) in this network; host network, so local names
like `fritz.box` work; supports x86-64 and ARM64, e.g. a Raspberry Pi). Running the command again updates both.
Logs: `docker logs ironwatch-runner`. The script carries the SHA-256 of the runner Ironwatch serves and installs
it only if the downloaded file matches.

### Network discovery

A site collector can sweep its network on a schedule and list the devices it finds, so new devices in a customer
network do not go unnoticed. Configure it under *Settings → Network discovery*: choose the collector and enter

- **Ranges**: IPv4 ranges in CIDR notation, one per line – private networks only (10/8, 172.16/12, 192.168/16),
  at most a /22 (1024 addresses) per range and 16 ranges per collector. Public ranges are refused, and so is
  100.64.0.0/10 (carrier-grade NAT and overlay VPNs, whose addresses belong to others).
- **Excluded**: addresses or ranges that are never probed (e.g. sensitive controllers).
- **TCP ports**: a short list probed on every address (default 22, 23, 80, 443, 445, 502, 631, 3389, 3493, 8006,
  8007, 8080, 8443, 9100, 9419, 49000; at most 32).
- **Probes per second** (default 100) and the **schedule** (default daily; *Run now* starts a run within a minute).
  A run may take at most 3 hours; a configuration whose probes alone would take more than 2 hours (addresses ×
  ports ÷ rate) is refused.
- **SNMP read credentials** (v1/v2c communities, v3 users), tried in order on every host found. They are stored
  encrypted and only sent to the collector with the run; adding a range asks for them again.

A run, all in Ironwatch's own Go code (no external scanner): ICMP echo to every address, TCP connection attempts on
the port list (an open port or a reset shows a host), then the collector's ARP table – in directly attached
networks this also finds hosts whose firewall drops everything – and finally reverse DNS and the SNMP system group
(`sysName`, `sysDescr`, `sysObjectID`) of each host found. If at least half of a range's addresses answer only with
a reset, a firewall in between rejects for them; resets then do not count in that range (the runner logs it), only
echo replies, open ports and ARP entries. Ironwatch adds the vendor of the MAC address (IEEE
registry, bundled), guesses the device type and the matching extension package (by sysObjectID, vendor and open
ports) and marks devices that are already monitored (as a device, extension device, check or agent with that
address or name). A device is identified by its MAC address, so a new address from DHCP keeps its entry. MAC
addresses are only visible in the collector's own networks: behind a router a device is identified by its address.
So is a device with a randomised (locally administered) MAC address, such as phones with private Wi-Fi addresses –
the list marks it *randomised MAC*, and a changed MAC address does not create a new entry.

The list under *Discovered devices* shows per device the first and last time seen, address, MAC and vendor, DNS
name, open ports and SNMP identity, filtered by collector and status. Actions: **Monitor** opens the form of the
matching package (or of an SNMP device) with name, address and collector filled in; **Known** and **Ignore** take the
device off the review list; **Mark all as known** does that for every new device of a collector, e.g. after the
first run. Users restricted to tenants see only the devices of their tenants (API); operators may change the
status, only administrators the configuration.

The alert rule **Unknown device in network** (warning) fires for devices that are neither monitored nor known or
ignored and were seen within two intervals of their collector (plus an hour) – once per device, named by its MAC
address (else its address), not on every run. A device that misses one run, or a run cut short by the time limit,
keeps its alert. It is off per collector until *Alert on unknown devices* is switched on; review the first run
before. The alert resolves when the device is reviewed or monitored, or has not been seen for two intervals.

> **Only scan networks you operate or that the customer has permitted you to scan, preferably in writing.** A sweep
> sends connection attempts to every address of the ranges; intrusion detection systems and firewalls may report it
> as a port scan or block the collector. Tell the network's operators beforehand, allow the collector's address in
> the IDS, keep the probe rate low in sensitive networks (e.g. industrial controllers) and exclude devices that
> must not be touched.

The runner needs Ironwatch 0.1.36 or later (run the collector's install command again). ICMP uses a raw socket,
which the runner container has by default; without it the run continues with TCP and ARP. The runner retries
delivering a report for about half an hour; a run without a report after 4 hours is shown as lost and handed out
again. Logs: `docker logs ironwatch-runner`.

### Network vulnerability scans (Greenbone / OpenVAS)

If you run a **Greenbone Community Edition** or **OpenVAS** installation, Ironwatch imports the results of its scans
and shows them next to the other vulnerabilities. Ironwatch does not install, bundle or control Greenbone and does
not start scans: schedule the scan tasks in Greenbone as usual. Ironwatch reads the **last finished report of each
scan task** over the Greenbone Management Protocol (GMP) – read-only commands only (`get_version`, `authenticate`,
`get_tasks`, `get_reports`).

**Setup**

1. **A read-only Greenbone user.** In Greenbone create a user for Ironwatch (*Administration → Users*) with the role
   *Observer* and add it as an observer to the scan tasks Ironwatch should import (*Scans → Tasks → Edit →
   Observers*). Ironwatch never needs write permissions.
2. **Make GMP reachable.** gvmd listens on a unix socket by default. Either
   - let gvmd also listen on TCP with TLS (`gvmd --listen=<address> --port=9390`, certificates e.g. from
     `gvm-manage-certs -a`; restrict access to the port with a firewall), or
   - read the socket from a site collector on the Greenbone host: give its `ironwatch-runner` container access to
     the socket (mount it, e.g. `-v /run/gvmd/gvmd.sock:/run/gvmd/gvmd.sock`) and enter the socket path as address.
3. **Add the connection** under *Settings → Greenbone*:
   - **Tenant**: the tenant whose systems the scans cover. *All tenants* (administrators only) matches across
     tenants; results whose address or name matches systems of several tenants then stay visible to administrators
     only.
   - **Read by**: the Ironwatch server, or the runner of a site collector of that tenant when gvmd is in a remote
     network (the collector needs Ironwatch 0.1.37 or later: run its install command again).
   - **gvmd address**: `host:port` (usually port 9390) or the socket path (collector only).
   - **GMP user and password** of step 1. They are stored encrypted, sent only to the reader of the connection and
     never returned by the API or written to logs. Changing the address or switching TLS verification off asks for
     the password again.
   - **TLS verification** is on by default. For a certificate of your own CA paste the CA certificate (PEM). Switch
     verification off only in a trusted network.
   - **Task filter** (optional): a GMP filter selecting the tasks, e.g. `tag=ironwatch` or `name~prod`.
   - **Minimum QoD** (quality of detection, default 70 as in Greenbone): results Greenbone is less sure about – e.g. a
     version read from a banner that backports fixes – are left out to limit false positives.
   - **Import** interval (default hourly; *Import now* fetches within a minute).

The server reaches gvmd through the same network guard as extensions: loopback and the stack's own network are
blocked unless an administrator allows them under *Settings → Extensions*.

**What is imported.** Results with a CVSS score above 0 (log messages and results marked as false positive in
Greenbone are left out; Greenbone's overrides are applied), with address, host name, port, NVT (OID and name),
severity and CVSS score, QoD, CVEs and the suggested solution. A result that is no longer in the next report is
removed; a failed import keeps the previous results and shows the error under *Settings → Greenbone*. At most 50,000
results per connection are imported, the most severe first (all reports are read most severe first and the least
severe results beyond the limit are left out). An import cut short this way – also with more than 500 matching
tasks – is marked *too many results*, and it removes no previous results, since the ones left out may still be
there; narrow the task filter or raise the QoD threshold.

**Matching to systems.** Ironwatch assigns each scanned address to a monitored system of the connection's tenant –
an agent system, an SNMP device or an extension instance: first by address (of devices and extension instances), then
by the full host name Greenbone reports, then – for agent systems named without a domain, such as `web01` – by the
first part of that name (`web01.example.org`). Short names of device or extension addresses are never used. If
several systems match, those at the site of the reading collector win; otherwise the result stays without a system
and is marked *several systems match*. Results without a system are listed separately (*Security → Network
vulnerability scans → No monitored system*), so unmanaged hosts do not go unnoticed. The assignment is updated every
few minutes when systems are added or removed.

> **Overlapping private networks.** Different tenants often use the same private addresses (e.g. 192.168.1.10). A
> connection for *all tenants* therefore assigns a private, CGNAT or link-local address to a system only when the
> host name Greenbone reports names the same system; the address alone could belong to an unmonitored host in
> another tenant's network. Such results stay without a system and visible only to administrators of all tenants.
> Give each tenant with overlapping networks its own connection (a tenant-scoped connection trusts addresses
> within its tenant).

The findings appear under *Security* with KEV and EPSS like the other vulnerabilities (see
[Using → Security](using.md#security)). The alert rule **Network vulnerability** fires once per system and
scanned address with high or critical findings or findings with an actively exploited CVE (CISA KEV). Findings on
agent systems also count in the [security score](using.md#security-score-and-compliance) like the security module's
vulnerabilities (each CVE once per system).

## 7. Other devices and tools

Anything with an HTTP API – routers like the FRITZ!Box, Elasticsearch, Kibana, storage systems, applications –
is connected with an **extension package**: *Settings → Extensions*. See [Extensions](extensions.md).

## Removing systems

To stop monitoring a server, first uninstall the agent on the server, then remove the system in Ironwatch.
If the server is still running, enter a [maintenance window](using.md#maintenance-windows) for it beforehand –
otherwise uninstalling raises a "not reachable" alert.

### Uninstalling the agent on Windows

In an elevated **Windows PowerShell** (as administrator; `Uninstall-Package` is not available in PowerShell 7):

```powershell
# Grafana Alloy (the uninstaller also removes the "Alloy" service)
Start-Process "C:\Program Files\GrafanaLabs\Alloy\uninstall.exe" -ArgumentList "/S" -Wait
# Wazuh agent, if installed
Get-Package "Wazuh Agent" -ErrorAction SilentlyContinue | Uninstall-Package -Force
# task that fetches the configuration
Unregister-ScheduledTask -TaskName "Ironwatch agent configuration" -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "Ironwatch disk health" -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "Ironwatch server roles" -Confirm:$false -ErrorAction SilentlyContinue
# token, configuration and leftover data
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue `
  "C:\ProgramData\Ironwatch", "C:\ProgramData\GrafanaLabs\Alloy", "C:\Program Files (x86)\ossec-agent"
```

Alternatively uninstall **Alloy** and **Wazuh Agent** under *Settings → Apps* and delete the three folders.

### Uninstalling the agent on Linux (Debian, Ubuntu)

```bash
sudo systemctl disable --now alloy ironwatch-module.timer ironwatch-disk-health.timer ironwatch-image-scan.timer wazuh-agent 2>/dev/null
sudo apt-mark unhold alloy wazuh-agent 2>/dev/null
sudo apt-get purge -y alloy wazuh-agent
sudo rm -rf /etc/alloy /var/lib/alloy /var/lib/ironwatch /var/ossec
sudo rm -rf /etc/systemd/system/alloy.service.d /usr/local/lib/ironwatch
sudo rm -f /etc/systemd/system/ironwatch-module.service /etc/systemd/system/ironwatch-module.timer \
  /etc/systemd/system/ironwatch-disk-health.service /etc/systemd/system/ironwatch-disk-health.timer \
  /etc/systemd/system/ironwatch-image-scan.service /etc/systemd/system/ironwatch-image-scan.timer
sudo rm -rf /var/cache/ironwatch
sudo rm -f /etc/systemd/system/containerd.service.d/ironwatch.conf && sudo systemctl daemon-reload
sudo rm -f /etc/apt/sources.list.d/grafana.list /etc/apt/sources.list.d/wazuh.list \
  /etc/apt/keyrings/grafana.gpg /etc/apt/keyrings/wazuh.gpg
sudo apt-get update -q
```

`wazuh-agent` is only present if the security agent was installed; apt reports it as not installed otherwise.

### Removing a site collector

On the Docker host of the site:

```bash
sudo docker rm -f ironwatch-collector ironwatch-collector-config ironwatch-runner
sudo docker volume rm ironwatch-collector-data
sudo rm -rf /opt/ironwatch-collector
```

### Removing the system in Ironwatch

- A decommissioned server keeps raising "not reachable" until you remove it: overview → system list →
  **Remove** (shown for offline systems, administrators only). It stays removed until it sends data again.
- *Settings → Agents*: remove the agent entry (this also releases its name and agent key). Revoke the token if
  it is no longer used by other servers (*Used by* in the token list).
- With the security module, the agent also stays registered in Wazuh (shown as *disconnected*). Remove it in
  the Wazuh dashboard (*Agents management → Summary*) or in `deploy/`:

```bash
docker compose exec wazuh.manager /var/ossec/bin/manage_agents -l         # list: ID and name
docker compose exec wazuh.manager /var/ossec/bin/manage_agents -r 001     # remove by ID
```

### Assigning older Wazuh agents to a tenant

Wazuh agents enrolled before Ironwatch 0.1.17 are in no tenant group. Ironwatch still assigns them by host name –
but only if exactly one tenant has a system with that name. Otherwise only administrators see their findings. To
fix this, run the installer again or assign the agent to the group (in `deploy/`; Ironwatch creates the group the
first time an installer of the tenant asks for it, otherwise run `-a -g ironwatch-example -q` first):

```bash
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i 001 -g ironwatch-example -q
```

## Next

[Using Ironwatch →](using.md)
