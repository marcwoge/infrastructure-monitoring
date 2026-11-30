# Using Ironwatch

[Documentation index](README.md) · [Deutsch](../de/using.md)

The main menu has the areas **Overview**, **Alerts**, **Logs**, **Checks & devices**, **Dashboards** and – for administrators – **Settings**. Language (English/German) and light/dark mode can be switched in the header;
the choice is remembered per browser.

Users restricted to certain tenants (see [Administration](administration.md#tenant-visibility)) see only
the data of those tenants everywhere.

## Time ranges

Most pages offer **1 h, 6 h, 24 h, 7 days, 30 days**. All charts of a page share the time axis; hovering
shows the values of all series at that moment. Drag across a chart to zoom in; double-click to reset.

## Overview

![Overview](../images/en/overview.png)

| Area | Shows |
|---|---|
| Tiles | active alerts (and how many are critical), systems online, network devices reachable, checks passing, **errors in logs** in the selected range (plus warnings), **alerts fired** in the range, platform components, connected Wazuh agents |
| System status | one traffic light per system, grouped by tenant and site (sites with problems first): **red** = unreachable or a critical alert, **amber** = a warning, **blue** = in a maintenance window, **green** = OK. The number on a system counts its open alerts; hover for their text, click for the detail page. *Problems only* hides the green and blue ones |
| Utilisation across all systems | CPU, memory and disks *right now* as **median** (the typical system), **average** and **maximum** (the busiest system), and the history of median and maximum |
| Alerts fired | number of alerts that started per time slot, stacked by severity |
| Errors and warnings in logs | log lines classified as error/warning per time slot. Select a range in the chart to open exactly those log lines in the log explorer |
| Highest utilisation (top 5) | busiest systems for CPU, memory and disk – click to open the system |
| Disks filling up | volumes that will be full within 30 days at the growth rate of the last 6 hours |
| Platform status | health of Ironwatch's own components |
| Monitored systems | all systems with status, CPU/memory/disk bars, OS, tenant, site, last contact. Filter field from 6 systems on. Click a name for the detail page |

Bars and values turn amber from 80 % and red from 90 %.

## System detail page

![System detail page](../images/en/host-detail.png)

Click a system name anywhere (system list, top 5, forecast, alerts).

- **Facts:** operating system, version/kernel, uptime, CPU cores, memory, load (Linux).
- **Open alerts** of this system.
- **Charts:** CPU, memory, disks (one line per volume) and network (received/sent).
- **Disks:** used, free, size and "full in" (forecast).
- **Services:** Linux – failed systemd services; Windows – services set to *Automatic* that are not running.
- **Databases** from profiles with their availability.
- For **network devices**: inbound/outbound traffic per interface (the 8 busiest), SNMP response time and
  an interface table (status, description, traffic, speed).
- Tab **Web server** (only systems with the Apache, nginx, HAProxy, Traefik or Caddy module): see [Web server](#web-server).
- Tab **Logs:** the log explorer, already filtered to this system.

### Web server

![Web server tab](../images/en/webserver.png)

For systems with the [Apache or nginx](connecting.md#web-servers-apache-nginx) module, in the selected range (the
*Overview* tab shows a summary card – state, requests, 5xx/4xx share, clients – with a link to this view):

- **Web server status** (Apache via mod_status, nginx via the exporter): reachable, version, MPM, uptime and charts
  of requests per second, busy/idle workers, connections and data sent.
- **Reverse proxies** ([HAProxy, Traefik, Caddy](connecting.md#reverse-proxies-haproxy-traefik-caddy), from their own
  metrics): reachable, uptime, version (HAProxy); charts of requests and server errors (5xx) per second and open
  connections; the **servers behind the proxy** with their state (down first). The overview card shows requests, the
  share of server errors, open connections and available servers. There are no access statistics for the proxies.
- **Access statistics** from the access logs: total requests and per second, share of server (5xx) and client (4xx)
  errors, data sent, distinct clients; requests by status class and data sent over time.
- **Status codes** and rankings: most requested paths, most frequent 404 and 5xx paths, top clients, referrers,
  user agents and – if present – virtual hosts. Clicking an entry opens the matching lines in the log explorer.

In the log explorer the fields can be searched directly, e.g. `status:5*`, `path:"/login"` or `bytes:>1000000`.

## Log explorer

![Log explorer](../images/en/logs.png)

*Logs* searches all collected logs: Windows event logs, systemd journal, log files, syslog of devices and
the containers of Ironwatch itself.

**Search field** (case-insensitive, all terms must match):

| Input | Finds |
|---|---|
| `timeout` | lines containing the word |
| `"disk full"` | the exact phrase |
| `conn*` | words starting with `conn` |
| `duration_ms:>500` | numeric field greater than 500, likewise `>=`, `<`, `<=` (fields from JSON lines or [log processing](administration.md#log-processing)) |
| `unit:ssh*` | field `unit` starting with `ssh` (any field name) |
| `-cron` | excludes lines containing `cron` |

**Filters** on the left: tenant, system, source (`eventlog`, `journal`, `syslog`, `file`, `container`) and
severity. Severity is unified across sources into **Error** (emerg, alert, crit, err, error, fatal …),
**Warning** (warn, warning) and **Info** (everything else). The numbers show hits in the current range.

- **Histogram:** hits over time by severity. Select a range to zoom in; *×* next to the range resets it.
- **Live:** reloads every 5 seconds.
- **Details:** click a line to see all fields; **Show context** lists the lines before and after it from the
  same source (same file, same event log …).
- **Load older:** results are loaded in pages of 200, newest first.
- **Saved searches:** *Save search* stores search text, filters and range under a name (per user).
- **As alert rule** (administrators) turns the search into a [log rule](administration.md#log-rules) that alerts
  as soon as the search finds too many matches.
- **Show query** displays the generated LogsQL query (for experts).

The URL contains the current search – bookmark it or send it to a colleague.

## Services

*Services* lists the services of all systems – systemd units on Linux, Windows services – with their state; a
system's detail page shows the same list for that system. By default only the **problems** are shown, *Running* and
*All* show the rest; search by service or system.

- **Down** is a failed Linux service, or a Windows service set to start automatically that normally runs (at least
  half of the last 7 days) and is stopped now. Windows services that only start on demand (e.g. RemoteRegistry) do
  not count.
- **Not started** is normal: one-off tasks, timer services, services started manually or disabled.
- **Ignore** (operators and administrators): a service that may be down on a system – typically
  `networking.service` in a Proxmox container whose network Proxmox sets up. It stays visible but no longer counts
  as a problem and raises no alert.
- Ironwatch itself ignores units that only wait for the network at boot (`systemd-networkd-wait-online.service`,
  `NetworkManager-wait-online.service`): they fail in containers whose network they do not manage, without
  anything being broken.
- The alert rule **Service not running** reports services that are down after 5 minutes.

If a Linux system shows no services at all, `dbus` is usually not installed there (e.g. in minimal container
templates); the agent reads the services via dbus.

## Checks & devices

![Checks and devices](../images/en/checks.png)

- **Website and port checks:** status, response time, trend, availability in the range, HTTP status and
  days until the certificate expires (amber below 21, red below 7 days).
- **Network devices:** reachability, SNMP response time, inbound/outbound traffic, trend, active ports and
  availability. Click a device for its detail page.

## Security

With the security module (Wazuh) the menu shows **Security**. You see only the systems of your tenants; a Wazuh
agent belongs to the Ironwatch system with the same host name.

- **Key figures:** actively exploited vulnerabilities (with threat intelligence), security events in the range
  (and how many are high or critical), critical and high vulnerabilities, connected security agents.
- **Events by level** and **most frequent events.** Wazuh rates every event from 0 to 15: 0–6 low, 7–11
  medium (e.g. failed logins, hardening findings), 12–14 high (e.g. attacks, rootkits), 15 critical.
- **Systems:** Wazuh agent status and version, vulnerabilities (critical · high · medium · low) and events per
  system. Click the vulnerability counts to filter the list below.
- **Vulnerabilities:** CVEs of the installed packages with CVSS score, packages and affected systems; filter by
  severity, system, CVE or package. The CVE links to its advisory. After updates the numbers drop once the agent
  reports its package inventory again (hourly).
- **Priority (threat intelligence):** of hundreds of CVEs only a few are actually attacked. Ironwatch marks
  vulnerabilities from CISA's catalogue of known exploited vulnerabilities as **KEV** (and **Ransomware** when they
  are used in ransomware campaigns) and shows the **EPSS** score – the probability of exploitation in the next 30
  days. Sort *by priority* (default): KEV first, then EPSS, then severity; *by severity* keeps the Wazuh order. The
  filter **actively exploited only** shows what to update first, whatever the CVSS severity.
- **Fix:** whether a fixed version exists – **fix available** (with the version to update to; reboot after a
  kernel update), **no fix** (updating does not help for now) or **unclear**. For Debian systems it comes from the
  Debian security tracker, with a reason (e.g. *postponed*) and the state **not affected** (probably a false
  positive). For all other systems – Ubuntu, the RHEL family, SUSE, Alpine, Windows and programs on Windows – it
  comes from Wazuh's vulnerability data (vendor data or the NVD); hovering the state shows it per package.
- **End of support:** operating systems and programs that no longer get security updates or will not within the
  next 180 days (data from [endoflife.date](https://endoflife.date)) – e.g. Debian 11, Windows 10, .NET 6. Detected
  are the operating system of every system (Linux distributions, Windows with version and edition, Windows Server,
  macOS), Windows software (.NET, Python, Node.js, PostgreSQL, SQL Server, Office, …) and vendor packages on Linux
  (Docker, Proxmox VE/Backup Server, Elastic, MongoDB, Grafana, GitLab, Zabbix, …). Packages of the Linux
  distribution itself belong to the operating system: the distribution maintains them as long as it is supported.
  By default only entries that need action are shown; **show all** lists the supported ones too. The tile **Out of
  vendor support** counts the affected systems.
- **Security events:** Wazuh's alerts about vulnerable packages are not included – they are listed in more detail
  under *Vulnerabilities* and would otherwise flood the list with one line per CVE and package. Newest first, from a minimum level, per system or by text; click a row for the rule, the
  source and the original log line. MITRE ATT&CK techniques link to their description.

A system's detail page shows its agent, vulnerabilities, end of support of its operating system and software,
actively exploited CVEs and recent events as well. The alert rules **Security event** (from level 12), **Exploited
vulnerability** and **Out of vendor support** notify through your channels. The full detail – configuration assessment, file
integrity, inventory – stays in the Wazuh dashboard.

**Container images:** with the agent module *Container image scanning* (Trivy on the servers, see
[Connecting → Container image scanning](connecting.md#container-image-scanning-trivy)) the card **Container images**
lists the scanned images with their vulnerabilities, the containers using them and an SBOM download – findings with
the same severity, KEV/EPSS and priority as above, plus image, tag, digest and fixed version. The card and the
*Security* menu appear as soon as a system reports images, also without the security module. The alert rule
**Vulnerable container image** fires for running containers with exploited or fixable critical vulnerabilities.

**Device firmware:** extension packages report vendor, product, model and firmware version of the devices they
monitor (see [Extensions → Inventory](extensions.md#inventory)) – FRITZ!Box, Synology, TrueNAS, OPNsense, pfSense,
Proxmox VE/Backup Server, UniFi (console and managed devices), server BMCs and BIOS via Redfish, UPS, PDUs and
cooling units. The card **Device firmware** lists them with the date of the last firmware change and the
vulnerabilities the [NVD](https://nvd.nist.gov) lists for the product and version – same severities, KEV/EPSS and
priority as above, plus the first fixed version where the NVD names one; filter by vendor and type. Ironwatch maps the
devices to NVD products (CPE) with a curated list (FRITZ!OS, DSM, TrueNAS CORE, OPNsense, pfSense CE/Plus, Proxmox,
UniFi Network, Dell iDRAC 8/9/10, HPE iLO 4/5/6) or the CPE a package names itself, and compares the version with the
affected version ranges. Everything else is shown as **not assessed** (no NVD product known, the NVD lists no CVE at
all for the product name, version not comparable, data not loaded yet) – never as free of vulnerabilities;
**incomplete** marks items where some NVD entries could not be compared, **outdated data** items whose NVD data is
older than 3 days because downloads keep failing. Matching by CPE is less reliable than a vendor advisory. Where the NVD
lists a vulnerability only for certain hardware models (e.g. a FRITZ!OS version on one FRITZ!Box model), the device's
model decides: a model of the same family that is not listed (e.g. a FRITZ!Box 7590 for a 7490-only CVE) is not
affected; if the model is unknown or named differently, the finding is shown as **possibly affected** – not counted,
no alert. The device's detail page shows its inventory, firmware changes and findings. The
alert rule **Vulnerable device firmware** fires for actively exploited (KEV) or critical vulnerabilities with a fix,
only for components the device currently reports (a component missing from three polls in a row that report an inventory stops
alerting and is removed after 7 days; disabled instances and packages keep their inventory and firmware history but
do not alert). Matching can be switched
off under *Settings → Integrations* (see [Administration](administration.md)).

**Network vulnerability scans:** with a Greenbone / OpenVAS connection (see
[Connecting → Network vulnerability scans](connecting.md#network-vulnerability-scans-greenbone--openvas)) the card
**Network vulnerability scans** lists the results of the last Greenbone reports – finding, severity, CVSS, KEV/EPSS,
address and port, the monitored system it belongs to and Greenbone's quality of detection; click a finding for the
solution, NVT and task. *Systems* filters for findings on monitored systems or on addresses without one. The alert
rule **Network vulnerability** fires for high, critical or actively exploited findings on monitored systems.

### Security score and compliance

**Security → Security score** rates each tenant and each of its systems from 0 to 100 – only from data Ironwatch
already has: vulnerabilities (with KEV and EPSS, from the security module and Greenbone network scans), container images, end of support, Wazuh configuration audits (SCA,
e.g. the CIS benchmarks the Wazuh agent checks by default), security events, unacknowledged security alerts and
missing or silent security agents. You see only your own tenants; the API filters on the server.

**How it is computed.** Every system starts at 100 points. Each kind of finding deducts a fixed number of points per
finding, up to a cap per system; the score is 100 minus all deductions, at least 0. A tenant's score is the mean of
its systems. Network devices and services polled by extensions are not scored – except devices with assessed
firmware (see *Device firmware* above), which are scored on their firmware findings. The same findings always give the same
score. Each CVE of a system counts once, in the first category that applies: exploited (KEV), likely exploited (EPSS),
critical, high. A CVE found both in the system's packages and in one of its container images counts in both: they are
fixed separately.

| Finding | Points per finding | Cap |
|---|---|---|
| No security agent (only with the security module) | 25 | 25 |
| Security agent not reporting | 10 | 10 |
| Vulnerability exploited in the wild (CISA KEV) | 15 | 45 |
| CVE with EPSS ≥ 10 % (any severity), not in KEV | 3 | 15 |
| Other critical CVE | 4 | 20 |
| Other high CVE | 1 | 10 |
| Exploited CVE in an image of a running container | 10 | 30 |
| Critical CVE in an image of a running container | 2 | 10 |
| Exploited CVE in device firmware (not "possibly affected") | 10 | 30 |
| Critical CVE in device firmware (not "possibly affected") | 2 | 10 |
| Operating system out of vendor support | 20 | 20 |
| Software release out of vendor support | 5 | 15 |
| Support ends within 180 days | 2 | 4 |
| Configuration audit: per percentage point the average SCA score is below 100 | 0.3 | 30 |
| Rule with critical security events (level 15) in the last 24 h | 8 | 16 |
| Rule with high security events (level 12–14) in the last 24 h | 3 | 9 |
| Unacknowledged security alert (event, exploited vulnerability, end of support, container image) | 2 | 10 |

**Why is my score 62?** Next to the score each line names what one kind of finding takes off the tenant's mean, with
the number of findings and a link to them. The lines are shown in tenths of a point and apportioned so that they add
up to exactly 100 minus the score; a system whose deductions exceed 100 points has them scaled down to 100. Every kind
of finding is listed, even when its share rounds to 0. Under *Systems* every system shows its own deductions with
examples (CVE IDs, products, rules), its configuration audit results and its trend. The score is recomputed in the
background at most every 5 minutes; until then the previous one is shown. If a source answers only in part (e.g. the
configuration audit of some agents cannot be read) or a query hits its size limit, the page says so.

**Trend.** Once a day (UTC day) Ironwatch stores the score of every tenant and system (kept two years); the chart
appears from the second day on. A score computed from partial data is not stored: Ironwatch tries again every hour.

**Compliance view.** For the **CIS Controls v8** and a selection of **ISO/IEC 27001:2022 Annex A** the view lists
which Ironwatch data relates to each control and its state: **OK** (data there, no findings), **Findings**, **No
data** (Ironwatch could contribute, but the data source – e.g. the security module or image scanning – is not set up,
or no system of the tenant has an active security agent), **Partly** (some of the mapped data shows no findings, the
rest is missing) or **Not covered** (Ironwatch has no data about it, e.g. backups, accounts, awareness training). OK only means that
the mapped data shows no findings; it is no statement that the control is met. The mapping is the file
`backend/internal/posture/controls.yaml`.

Without the security module the page says so: the score then only reflects container images and alerts.

## Dashboards

![Own dashboard with a chart per system, a number and a table](../images/en/custom-dashboard.png)

Under **Dashboards** you find your own dashboards, those shared with you and those of installed extensions (e.g. all
FRITZ!Box routers with their internet status – see [Extensions](extensions.md)).

### Building dashboards

Operators and administrators build dashboards with **New dashboard**; viewers only look at the dashboards shared with
them. A dashboard consists of panels:

- **Chart** – values over the chosen time range,
- **Number** – one value (e.g. the highest memory usage),
- **Table** – one row per system or series.

![Dashboard editor](../images/en/dashboard-editor.png)

Each panel is edited either **guided** or as a **query**:

- **Guided:** pick a metric (CPU, memory, fullest volume, disk activity, load, network in/out, uptime), optionally
  the systems (none = all systems you may see) and how the systems are combined – one line/row per system, or their
  average, maximum, minimum or sum. The query is built by Ironwatch.
- **Query:** MetricsQL/PromQL as in [extension packages](extensions.md#dashboards), with unit, several series and
  table columns. `$window` is replaced by a lookback that suits the time range (for `rate()`). Switching a guided
  panel to *Query* keeps the query Ironwatch built, as a starting point.

**Show preview** evaluates the panels before saving. Panels can be moved up and down and shown half or full width.

### Sharing and tenants

A new dashboard is **private**: only you see it. With **Share** it is visible to others:

- **with a tenant** selected under *Tenant*: to all users who may see that tenant; the dashboard shows only that
  tenant's data,
- **without a tenant**: to all users (only users who are not restricted to tenants can share like this).

Whoever looks at a dashboard always sees only the data of their own tenants – Ironwatch restricts every query when it
runs, whatever the panel asks for. Users restricted to tenants see the data of a dashboard someone else built, but
not its queries and chosen systems (they could name systems of other tenants), and cannot export it. A shared
dashboard can be changed by its owner and by administrators; others see it read-only. When a user is deleted, their
private dashboards are deleted too, shared ones stay; the first administrator who edits such a dashboard takes it
over.

### Export and import

**Export** downloads a dashboard as an extension package (YAML, same format as the
[dashboards of packages](extensions.md#dashboards)). **Import** on the overview page creates private copies of the
dashboards of such a package – e.g. to move a dashboard to another Ironwatch or to start from a package's dashboard.
A device described in the package is not installed by the import; install such packages under *Settings →
Extensions*.

## Alerts

![Alerts](../images/en/alerts.png)

*Alerts* lists open alerts (checking and active) and the latest resolved ones.

- **Checking:** the problem was detected but has not yet lasted for the rule's *duration*.
- **Active:** notifications have been sent; unacknowledged critical alerts are repeated at the configured interval
  (warnings and hints are sent once). Changing a rule's severity also changes its open alerts.
- **Resolved:** the problem is gone; channels with *also notify when resolved* get an all-clear message.

For web servers there is the rule **Web server: many server errors** – more than 10 % of the requests of the last
10 minutes with status 5xx (threshold under *Settings → Alert rules*).

Operators and administrators can **acknowledge** an alert – this stops the reminders and further
[escalation steps](administration.md#notifications); the alert stays open until the problem is gone.
Administrators see below the state which channels were notified.

### Incidents

One cause often trips several rules – the disk is full, a service stops, its check fails, the log error rate rises.
Ironwatch groups such alerts into one **incident**:

- alerts of **the same system** that fire within the window (default 5 minutes) after the last alert of the
  incident;
- alerts of **other systems at the same site** within that window (it then is an incident of the site);
- [follow-on faults](#follow-on-faults) belong to the incident of their cause, also when they come later.

**Notifications:** each incident is sent as **one** message with all its alerts; its title names the alert that
fired first (of alerts firing at once the most severe), its severity is that of the most severe alert. Alerts that
join later are sent as **one bundled update** at most every *window* minutes ("Incident srv-01: 2 more alerts")
instead of single messages – an alert more severe than anything the channel was told about the incident does not
wait. When all alerts that concern a channel are resolved, it gets **one all-clear** – so a *critical only* channel
gets it even while a warning of the incident is still open. An incident
of a single alert is notified as before. Reminders, escalation steps, minimum severity and tenant of the channels
still apply per alert – a *critical only* channel does not see the warnings of an incident.

The list of open alerts shows incidents with several alerts as one row **Incident: …**; a click expands its alerts.
**Acknowledge incident** acknowledges all its alerts. Switch it off or change the window under
[*Settings → Notifications*](administration.md#notifications).

### Public messages for customers

Operators and administrators write a **public message** for an open incident (button next to *Acknowledge*), e.g.
"We are restoring the order service and expect it back within the hour". Customers see it in the
[customer portal](administration.md#customer-portal), visitors on every [status page](administration.md#status-pages)
with an affected service; without a message the status pages show a neutral standard text. The message is the only
text of an incident that leaves Ironwatch this way – write it for the public. Changes are in the audit log.

### Follow-on faults

When a system fails, the systems that depend on it usually fail too – the containers of a Proxmox node, the VMs of
an ESXi host, the devices a site collector polls. Ironwatch notifies only the **cause**; the other alerts are listed
with the badge **follow-on fault of …** and are neither notified nor repeated. If one of them is still there when
the cause is fixed, it is notified then. The daily summary lists follow-on faults with their cause.

![Follow-on fault](../images/en/follow-on.png)

What a system depends on is found automatically:

- **Proxmox VE** package: containers and VMs depend on their node – the system with the node's name if it runs an
  Ironwatch agent, otherwise the Proxmox system itself. Guests are matched to systems by name (also short name or
  FQDN), in the same tenant first.
- **VMware vSphere** package: VMs depend on their ESXi host, or the vCenter system.
- **Site collectors:** network devices and package devices polled by a site collector depend on it.

The detail page of a system shows below its name what it depends on and which systems depend on it. Administrators
can **change** the dependency – e.g. a server behind a switch, or an application on a database server; a system set
there replaces what was found automatically, *detect automatically* restores it. The
[topology map](#topology-map) suggests dependencies on switches from LLDP/CDP neighbours.

## Topology map

*Topology* in the main menu draws the systems and devices of the tenants you may see and how they are connected.
Nodes have the colour of their state (OK, warning, critical, down, maintenance; grey = not monitored); network
devices are squares. A click on a system opens its detail page.

The links come from data Ironwatch already has – nothing is changed on any device:

| Line | Source |
|---|---|
| solid blue | **LLDP/CDP neighbours** of SNMP devices: every 30 minutes Ironwatch (devices of the central collector) or the site collector (its devices) reads the neighbour tables `LLDP-MIB` and `CISCO-CDP-MIB` with the device's own read credentials. Neighbours are matched to systems by name (also short name or FQDN), management address or chassis MAC address (via [network discovery](connecting.md#network-discovery)) – only within the device's tenant. Neighbours that are not monitored are shown as hollow nodes. The ports of both ends are shown when zoomed in. |
| dashed with arrow | **dependencies** used for [follow-on faults](#follow-on-faults): guest → Proxmox node or ESXi host, device → site collector, and those set by an administrator |
| dotted green | **drawn by hand** (with an optional label) |

The table *Neighbour walks* below the map lists when each device was last read and any error (e.g. a device that
does not answer the walk).

**Filters** limit the map to a tenant, a site or a type of node. Zoom with the mouse wheel or the buttons, drag the
background to move; *Fit* shows everything. The layout is calculated the same way on every load, so the map looks the
same after a reload.

**Editing** (operators and administrators, *Edit*): drag a node to **pin** it – positions are saved for everyone;
*Pin all shown positions* freezes the current layout; select a node and *Unpin* to let it move again. Select a
system, choose *Link from here* and click a second system to **draw a link**; click a drawn link to delete it.

**Suggested dependencies** (administrators): when LLDP/CDP shows a system connected to a network device of its
tenant and the system does not depend on anything yet, the map suggests the switch as its parent. Nothing changes
until you click *Set dependency* (the same as choosing it on the system's detail page); *Dismiss* hides the
suggestion for good. Links between two switches are not suggested – the direction is unknown.

**Tenants:** links to systems of tenants you may not see end at an anonymous node *other tenant* – without name,
state, port or label. Pinning, drawing links and dismissing suggestions are limited to your tenants.

## Maintenance windows

![Maintenance windows](../images/en/maintenance.png)

Planned work (updates, reboots, moving hardware) would otherwise flood the channels with alerts. Under
**Alerts › Maintenance**, operators and administrators enter a maintenance window:

- **Scope:** a single system, a site, a whole tenant or *everything* (including the platform itself).
  Users restricted to certain tenants can only plan maintenance for their tenants.
- **Start and end:** immediately or at a later time; for a fixed duration or until a chosen end (max. 31 days).
- **Reason:** shown in the list, the banner and the audit log.

During the window, alerts in its scope are **recorded but not notified** and marked *in maintenance*. The
overview and the detail page of an affected system show a banner, the system list a *maintenance* badge.
If a problem still exists when the window ends, it is notified then; problems that disappear during the
window are not reported at all (the resolved list shows them as *not notified*). An active window can be
ended early, a planned one deleted; ended windows stay visible for 7 days. A window for *everything* also
silences the external [watchdog](operations.md#watchdog) – useful when Ironwatch itself is updated.

## Reports & SLA

Under **Reports** Ironwatch computes for every tenant the **availability** of its systems, network devices and
checks, compares it with the tenant's **SLA target** and lists all **incidents** with start, end and duration.
Everybody only sees the tenants they are allowed to see; users without a tenant restriction can pick a single tenant
or all of them at the top.

- **Period:** *Last month* (default), *This month* (until now) or *Custom period* (from/to, both inclusive, at most
  366 days). Months and days are taken in the time zone of the notification settings (default Europe/Berlin).
- **Tiles:** availability of the tenant (green = SLA met, red = missed), SLA target, incidents, counted downtime,
  maintenance time.
- **Availability per day:** one bar per day, red below the SLA target; the dashed line is the target.
- **Systems, network devices, checks:** availability, downtime, maintenance, incidents and *met/missed* per object.
- **Incidents:** start, end (or *ongoing*), total duration and the part counted within the period. An incident that
  began before the period or ends after it is shown in full, but only the part inside the period is counted.
- **Maintenance:** the tenant's maintenance windows in the period.

**Download PDF** renders the same report as PDF (A4) in the language of the UI, with logo, product and company name
and colours from [appearance](administration.md). PNG and WebP logos are embedded; an SVG logo cannot be embedded in
the PDF, the product name is shown instead. **Print** prints the page without the navigation.

### How it is calculated

The source is the **alert history** in PostgreSQL, not the metrics: it is kept without a time limit and records the
start and end of every outage, whereas metrics expire after the retention period (default 90 days) and have no
values at all while something is down.

| Object | counts as outage |
|---|---|
| System (server with agent) | alert *system unreachable* (`host_down`), from the last sign of life – i.e. including the rule's waiting time |
| Network device (SNMP) | alert *device not responding* (`device_down`) |
| Check (website, port, ping …) | alert *check failed* (`check_failed`) |

```
availability = (monitored time − maintenance − downtime) / (monitored time − maintenance)
```

- Only alerts that actually fired count. Other alerts (disk full, service stopped …) are not outages in terms of the
  report.
- **Monitored time** starts with a system's first sign of life or when a device or check was created; in the running
  month it ends now. An object without monitored time has *no data*.
- **Maintenance:** windows for the whole tenant, the site or the system are taken out of the calculation; an outage
  during maintenance does **not** count against the SLA and is shown separately. Checks belong to no site, so only
  windows for the whole tenant apply to them.
- **Tenant:** time-weighted mean over all objects with data. **SLA met** means availability ≥ target; values are
  truncated to three decimals (99.9996 % is not shown as 100 %).
- Disabled devices and checks and removed systems do not count; their incidents are still listed.

### SLA target and monthly e-mail

Administrators configure per tenant under **Settings → Reports & SLA**:

- **SLA target** in percent (default 99.9 %).
- **Send monthly:** on the 1st of every month the report of the previous month is e-mailed as PDF attachment. The
  first report covers the first **full** month after switching it on (switched on on 25 November → report for
  December on 1 January).
- **E-mail channel:** SMTP server and sender of an [e-mail channel](administration.md) are used. **Recipients**
  empty = the channel's recipients, otherwise the addresses entered (at most 20) – so the customer receives the
  report without receiving alerts.
- **Language** of PDF and e-mail (German/English); **Last delivery** shows month and result.
- **Send now** sends the report of the previous month right away (for testing); the monthly e-mail is not affected.

Due reports are checked every 10 minutes. Each month is reserved in the database before sending, so a report goes
out **at most once** – also after a restart or with several core instances; if the core was not running on the 1st,
it catches up during the month. A failed delivery is retried after an hour, at most three times. A delivery
interrupted while sending (crash) is not repeated, to avoid duplicate e-mails; it stays at *sending* – use **Send
now** in that case.

The audit log records `report.settings_updated`, `report.sent` / `report.failed` (monthly e-mail, actor `system`) and
`report.sent_manually` / `report.send_failed` (*Send now*), each with the number of recipients, not their addresses.

**API:** `GET /api/v1/reports/availability?tenant=&period=last-month|this-month|custom&from=YYYY-MM-DD&to=YYYY-MM-DD`
(JSON) and `GET /api/v1/reports/availability/pdf?…&lang=de|en` (PDF) for all roles; a tenant the user may not see is
treated like an unknown one (404). Settings: `GET /api/v1/report-settings`, `PUT /api/v1/report-settings/{tenant id}`,
`POST /api/v1/report-settings/{tenant id}/send` (administrators).

## Next

[Administration →](administration.md)
