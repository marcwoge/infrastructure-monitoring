# Changelog

All notable changes to Ironwatch. Versions follow [Semantic Versioning](https://semver.org): until 1.0,
a new minor version (0.**x**.0) may change configuration or behaviour – always read its **Upgrade notes**.
How to update: [Operations → Updating](docs/en/operations.md#updating) ·
[Betrieb → Aktualisieren](docs/de/operations.md#aktualisieren).

Each release has the sections *Added*, *Changed*, *Fixed*, *Security* (as needed) and, when something has to be
done before or after updating, **Upgrade notes**. New entries go under *Unreleased*;
`scripts/release/prepare.sh` turns them into the next version.

## [Unreleased]

### Security

- Go 1.27.5 and Vite 8.4.4 (build only).

## [0.1.40] - 2026-12-01

### Fixed

- Renaming or deleting an SNMP device left the system under its old name behind, which then reported
  "unreachable". That system is now removed, unless an agent, an extension instance or another device still
  reports under the name.
- Self-monitoring: Alloy logged "could not transfer logs … unexpected EOF" for every stack container that wrote
  nothing for ten minutes, because the Docker socket proxy closed idle log streams. Followed log streams now stay
  open. The proxy's configuration template is now part of the deployment files
  (`docker-socket-proxy/haproxy.cfg.template`); update it together with `docker-compose.yml`.

## [0.1.39] - 2026-12-01

### Fixed

- Renaming an extension instance (or moving it to another tenant, or deleting it) left the system under its old
  name behind, which then reported "unreachable". That system is now removed, unless an agent, a device or another
  instance still reports under the name.
- Network discovery: *Monitor* led to the SNMP device form for every device without a matching package. It now
  leads there only when the device answered SNMP; servers (SSH, RDP, WinRM, or recognised as Linux/Windows) lead
  to installing the agent, and other devices to a pre-filled check – web check for a web port, port check for
  another open port, else ping.

## [0.1.38] - 2026-12-01

### Fixed

- Network discovery and Greenbone: the central collector was offered as reader, but it has no runner, and saving
  failed without a visible message. It is no longer offered (network discovery needs a site collector in the
  network; for Greenbone the core connects), and the settings forms now show every error of the server, also for
  fields without an input of their own.

## [0.1.37] - 2026-11-30

### Added

- **Device firmware and its vulnerabilities** (#64): extension packages can name vendor, product, model and firmware
  version of their devices in the new optional section `device.inventory`; 15 packages fill it (FRITZ!Box, Synology,
  TrueNAS, OPNsense, pfSense, Proxmox VE/Backup Server, UniFi console and devices, Redfish BMC and BIOS, APC/Eaton
  PDUs, UPS via APC, UPS-MIB and NUT, BACnet cooling units). Ironwatch matches them against the NVD – by a curated
  product mapping (FRITZ!OS, DSM, TrueNAS CORE, OPNsense, pfSense CE/Plus, Proxmox, UniFi Network, Dell iDRAC 8/9/10,
  HPE iLO 4/5/6) or the CPE a package names, with version-range comparison per vendor format – and shows the findings
  with KEV/EPSS priority and fixed version in the new card *Device firmware* on the *Security* page and on the device's
  detail page, with the firmware change history. What cannot be matched or compared is *not assessed*, never "no
  vulnerabilities"; NVD entries that apply only to certain hardware models are checked against the device's model
  (another model of the same family: not affected; unknown or differently named model: *possibly affected*, no alert), and data older than 3 days is marked as outdated.
  Devices with assessed firmware count in the security score (new categories for exploited and critical firmware
  vulnerabilities). Only product names are sent to the NVD (no versions, no device names); answers are cached in the
  database and refreshed daily, rate-limited, no API key needed. New alert rule **Vulnerable device firmware**
  (actively exploited or critical with a fix). See
  [Using → Security](docs/en/using.md#security) · [Bedienung → Sicherheit](docs/de/using.md#sicherheit) and
  [Extensions → Inventory](docs/en/extensions.md#inventory) · [Erweiterungen → Inventar](docs/de/extensions.md#inventar).
- **Network vulnerability scans from Greenbone / OpenVAS** (#28): connect an existing Greenbone Community Edition or
  OpenVAS installation under *Settings → Greenbone*. The core – or the runner of a site collector when gvmd is in a
  remote network – reads the last report of each scan task over GMP (TLS with certificate verification by default, or
  gvmd's unix socket from a collector; read-only commands, scans stay scheduled in Greenbone). Results above the
  quality of detection threshold (default 70) are matched to the monitored systems by address and host name, tenant
  and site aware, and listed under *Security → Network vulnerability scans* with KEV/EPSS; results without a monitored
  system are listed separately; results missing from the next report are removed (except after an import cut short
  at 50,000 results, which keeps the most severe). A connection for all tenants assigns private addresses only when
  the host name agrees (overlapping customer networks). GMP credentials are stored encrypted and never returned. New
  alert rule **Network vulnerability** (high, critical or actively exploited findings on monitored systems); findings
  on agent systems count in the security score. See
  [Connecting → Network vulnerability scans](docs/en/connecting.md#network-vulnerability-scans-greenbone--openvas) ·
  [Anbinden → Netzwerk-Schwachstellenscans](docs/de/connecting.md#netzwerk-schwachstellenscans-greenbone--openvas).
- **Topology map** (#35): *Topology* in the main menu draws systems and devices with their live state, linked by
  the LLDP/CDP neighbours of SNMP devices, the dependencies used for follow-on faults (guest → Proxmox node or ESXi
  host, device → site collector, set by an administrator) and links drawn by hand. Neighbours are read every
  30 minutes with read-only SNMP walks of `LLDP-MIB` and `CISCO-CDP-MIB` – by Ironwatch for devices of the central
  collector, by the runner for those of a site collector – and matched to systems by name, management address or
  chassis MAC (network discovery), within the device's tenant only. Filters by tenant, site and type, zoom and pan,
  a click opens the system; the layout is deterministic, operators can pin positions and draw links. From the
  neighbours the map **suggests dependencies** on switches; nothing changes until an administrator confirms one.
  Links to tenants a user may not see end at an anonymous node (no name, state, port or label). Plain SVG, no new
  library. See [Using → Topology map](docs/en/using.md#topology-map) ·
  [Bedienung → Topologiekarte](docs/de/using.md#topologiekarte).
- **Power supply: UPS and generator packages** (#63):
  - *Eaton UPS (XUPS-MIB)*: power source (mains, battery, bypass, high-efficiency mode), charge, runtime, battery
    failure, aged and test result, serial number, date of the last battery replacement, load, voltage, current and
    power per phase, ambient temperature and the alarm table (battery bad, test failed, temperature, charger,
    internal and inverter failure). Every OID is checked against XUPS-MIB 2019-09-27.
  - *Generator controller Deep Sea Electronics (Modbus)*: DSE controllers over Modbus TCP, read-only, after the
    GenComm standard – control mode, shutdown, electrical trip and warning alarms, fuel, starter battery, engine
    speed, coolant temperature, oil pressure, generator and mains voltage and frequency, power, run hours, starts and
    maintenance. Alerts *Generator not in AUTO* (critical; *test on load* does not count), *Generator shutdown
    alarm* (critical, also controlled shutdown), *Mains failure at the generator* (critical), *Generator running*
    (not in the manual test modes), *Generator warning alarm*, *Generator fuel low* (below 30 %),
    *Generator starter battery low*, *Generator maintenance due* and *Generator test run overdue* (no engine run for
    30 days). Registers a controller does not implement (GenComm sentinel values) never raise an alarm. Named alarms,
    the date of the last test run and "generator on load" are not in the public standard and are left out.
  - *Power supply dashboard*: all UPS devices with power source, runtime and charge, all generators with control
    mode, fuel level and the days since the last engine run.

  Tested against recorded responses built from the MIBs and the register standard, not against real devices. See
  [Extensions → Setting up a generator controller](docs/en/extensions.md#setting-up-a-generator-controller-deep-sea-electronics) ·
  [Erweiterungen → Generator-Steuerung einrichten](docs/de/extensions.md#generator-steuerung-deep-sea-electronics-einrichten).
- SNMP walks of extension packages: a metric with `optional: true` no longer reports an empty table as a warning
  (alarm tables without an active alarm).

### Changed

- *UPS (standard UPS-MIB)* 1.1.0: self-test result, bypass, the well-known alarms *battery bad*, *temperature bad*,
  *overload*, *charger failed* and *diagnostic test failed*, battery temperature in the facts; new alerts *UPS on
  bypass*, *UPS overloaded* (critical, above 90 %), *Short UPS runtime*, *Replace UPS battery*, *UPS self-test
  failed* and *High UPS battery temperature*.
- *APC UPS* 1.1.0: bypass, self-test schedule, date of the last self-test and of the last battery replacement;
  new alerts *UPS on bypass*, *UPS overloaded*, *Short UPS runtime*, *High UPS battery temperature* (a missing sensor,
  reported as 255, gives no alarm) and *UPS self-test disabled*.
- *UPS (Network UPS Tools)* 1.1.0: alerts *UPS on bypass* and *High UPS battery temperature*.
- The new rule *Short UPS runtime* (ups-mib, apc-ups; below 600 s for 2 minutes, warning) also fires on mains when
  an aged battery or a high load leaves less than 10 minutes. Change the threshold or switch the rule off under
  *Settings → Alert rules* if your UPS is sized for shorter runtimes.
- *Power & room dashboard* 1.0.1: Eaton UPS devices count in *UPS on battery*.

### Fixed

- A dependency set on a system's detail page can no longer close a cycle – also not through dependencies found
  automatically (e.g. a site collector made to depend on a switch it polls). In a cycle every outage counted as a
  follow-on fault and none was notified.
- *APC UPS*: the fact *Output* named the states 6 to 11 wrongly (6 is software bypass, 7 off, 8 rebooting – after
  PowerNet-MIB `upsBasicOutputStatus`).

### Upgrade notes

- Greenbone connections read by a site collector need the collector's runner from this version: run the
  collector's install command again.
- Site collectors read the neighbours of their devices only with an updated runner: run the collector's install
  command again. Database migration `0041` adds the tables for neighbours, drawn links, pinned positions and
  dismissed suggestions.
- Migration 0042 adds the tables of the device firmware check and the alert rule `firmware_vuln`. The updated
  catalog packages with an inventory section need this Ironwatch version; update the installed packages under
  *Settings → Extensions* to collect the inventory. Without internet access set `IRONWATCH_NVD_URL` to a mirror or
  switch the matching off under *Settings → Integrations*.

## [0.1.36] - 2026-11-30

### Added

- **Customer portal** (#30): the new role *Customer* is a read-only role for customer staff, always restricted to
  at least one tenant. Customers see only the portal of their tenants – state of systems, devices and checks, open
  problems with the incident's public message (outages by name, other alerts only as "problem on <system>"),
  maintenance windows – and their availability reports (without device addresses, check targets, operating systems
  and maintenance reasons). Settings, other tenants, logs, metrics, alert details, credentials and extension
  configuration stay hidden; the server answers every other endpoint with *forbidden* (tested over all routes).
  Single sign-on and LDAP mappings can grant the role. See
  [Administration → Customer portal](docs/en/administration.md#customer-portal) ·
  [Verwaltung → Kundenportal](docs/de/administration.md#kundenportal).
- **Public status pages** per tenant (#30), off by default: administrators pick services with public names (one or
  more systems, devices or checks each) under *Settings → Status pages*. The page at `/status/<address>` shows the
  overall state, open incidents with their public message, current and planned maintenance and the availability per
  day of up to 90 days, with an optional text and logo – only public names and states, never host names, addresses,
  check targets or alert texts. Random unguessable address (or a readable one), served by the gateway without
  sign-in, cached for 30 seconds and limited to 120 requests per minute and client (IPv6 per /64). Only
  availability-relevant alerts (outages, services, containers, databases, proxy backends, VM heartbeat, web errors)
  change the state. See
  [Administration → Status pages](docs/en/administration.md#status-pages) ·
  [Verwaltung → Statusseiten](docs/de/administration.md#statusseiten).
- **Public messages for incidents** (#30): operators write the text customers and status page visitors see about an
  incident, next to *Acknowledge* in the alert list. See
  [Using → Public messages](docs/en/using.md#public-messages-for-customers) ·
  [Bedienung → Öffentliche Meldungen](docs/de/using.md#öffentliche-meldungen-für-kunden).
- **Network discovery** (#26): site collectors sweep the configured ranges of their network on a schedule and list
  the devices they find – ICMP echo, TCP connection attempts on a short port list, the collector's ARP table, reverse
  DNS and the SNMP system group with the configured read credentials (v1/v2c/v3), all in Ironwatch's own Go code (no
  external scanner). Per collector under *Settings → Network discovery*: ranges (private IPv4 per RFC 1918 only, at most /22 each),
  excluded addresses, ports, probe rate and schedule (default daily, *Run now*). Ironwatch adds the vendor of the MAC
  address from the bundled IEEE OUI registry, guesses the device type and the matching extension package (by
  sysObjectID, vendor and open ports) and recognises devices that are already monitored. The device list shows first
  and last seen, address, MAC, vendor, DNS name, open ports and SNMP identity, scoped to the user's tenants, with the
  actions *Monitor* (opens the package's or the SNMP device form pre-filled), *Known* and *Ignore*. New alert rule
  *Unknown device in network* (warning), off per collector until switched on; one alert per device, not per run. Only
  scan networks you are permitted to – see [Connecting → Network discovery](docs/en/connecting.md#network-discovery)
  · [Anbinden → Netzwerk-Erkennung](docs/de/connecting.md#netzwerk-erkennung).
- **Security score and compliance view** (#29): *Security → Security score* rates each tenant and system from 0 to
  100 from data Ironwatch already has – vulnerabilities with KEV/EPSS, container images, end of support, Wazuh
  configuration audits (SCA), security events, unacknowledged security alerts, missing or silent security agents.
  Transparent formula with documented weights: every deduction is listed with its reason, examples and a link to the
  findings ("why is my score 62?"), per tenant and per system. A daily snapshot per tenant and system feeds the trend
  chart. The compliance view maps the data to the CIS Controls v8 and a selection of ISO/IEC 27001 Annex A and shows
  per control OK, findings, no data or not covered – no compliance claims. Users see only their own tenants. See
  [Using → Security score](docs/en/using.md#security-score-and-compliance) ·
  [Bedienung → Sicherheitsbewertung](docs/de/using.md#sicherheitsbewertung-und-compliance).
- Extension packages: **BACnet/IP requests** (#69). A request with a `bacnet` block reads properties of analog,
  binary and multi-state objects and of the device object – present value, status flags, event state,
  out-of-service, units, names and more – with *ReadPropertyMultiple*, falling back to *ReadProperty* for devices
  without it. Read-only by construction: the client can only encode ReadProperty, ReadPropertyMultiple and Who-Is.
  Objects can be settings (an empty one skips the read), devices behind a BACnet router are reached with network
  number and MS/TP address, and `discover` finds the device by Who-Is/I-Am – on site collectors also by broadcast on
  the local subnet. *Test connection* lists every read with object, property, data type and value. See
  [Extensions → BACnet requests](docs/en/extensions.md#bacnet-requests).
- Extension packages: **MQTT requests** (#69). A request with an `mqtt` block subscribes to topics on an existing
  broker (TLS, user and password, client certificate optional) and keeps the last message per topic; JSON paths or
  the plain payload become metrics, `$topic`, `$age` and `$stale` tell which sensor sent what and when. Topics
  without a message for the `stale` time give no values any more; retained messages repeated after a reconnect keep
  their age. The connection stays open between polls, on the server and on site collectors, is re-established after
  a loss, and ends when the instance is deleted, changed or moved and after a connection test. Subscribe-only by construction: the client
  cannot encode a PUBLISH. See [Extensions → MQTT requests](docs/en/extensions.md#mqtt-requests).
- Extension package **Cooling unit (BACnet/IP)**: supply and return air temperature, setpoints, humidity,
  compressor, common alarm and filter state of a precision cooling unit, with the BACnet objects as settings per
  unit. Alerts for a unit alarm, supply air above 27 °C or 3 K above its setpoint, a supply sensor fault, a
  controller that is not operational and a filter change. See
  [Extensions → Cooling unit](docs/en/extensions.md#setting-up-a-cooling-unit-bacnet).
- Extension package **MQTT temperature and humidity sensors**: temperature, humidity, air pressure, battery and
  link quality of sensors that publish JSON over MQTT (e.g. Zigbee2MQTT), one series per topic. Alerts for stale
  sensors (judged from the stored history, so also for sensors that went quiet before a restart), high temperature,
  high and low humidity and a low battery. See
  [Extensions → MQTT sensors](docs/en/extensions.md#setting-up-mqtt-sensors).

### Changed

- Single sign-on and LDAP: when several group mappings match, only the tenants of the mappings with the winning
  (highest) role apply. Before, the tenants of all matching mappings were combined, so a viewer mapping for one
  tenant and an operator mapping for another made an operator of both.

### Upgrade notes

- Network discovery runs in the runner of site collectors: run the collector's install command again to update the
  runner. Database migration `0038` adds the tables for discovery configurations and discovered devices.
- Site collectors need version 0.1.36 or later for packages with BACnet or MQTT requests.

## [0.1.35] - 2026-11-29

### Added

- **Own dashboards in the web UI** (#17): operators and administrators build dashboards with charts, numbers and
  tables under *Dashboards* – guided (metric, systems, how the systems are combined) or with a MetricsQL/PromQL query,
  with a preview before saving. Dashboards are private or shared with one tenant or all users; whoever looks at one
  sees only the data of their own tenants, enforced on every query by the server. Shared dashboards are edited by
  their owner and administrators, viewers only look. A dashboard can be exported as an extension package (YAML) and
  the dashboards of a package imported. See [Using → Dashboards](docs/en/using.md#dashboards) ·
  [Bedienung → Dashboards](docs/de/using.md#dashboards).
- Extension packages for **room sensors** (#65): *Sensors (standard ENTITY-SENSOR-MIB)* reads every sensor of a
  device with the ENTITY-SENSOR-MIB (RFC 3433) – sensor boxes, gateways, also switches and PDUs – with its name, and
  converts the fixed-point values with the scale and precision the device reports. *APC environment sensors* reads
  the temperature/humidity probes and dry contacts on the universal I/O ports of APC network management cards.
  Alerts: room temperature above 30 °C (warning) and 35 °C (critical), humidity above 80 % or below 20 %, water and
  smoke (critical, at once), door open for 10 minutes, contact in alarm, sensor not answering. Water, smoke and door
  contacts are recognised by their names. See [Extensions → Room sensors](docs/en/extensions.md#setting-up-room-sensors).
- Extension packages for **rack PDUs** (#66), strictly read-only: *APC rack PDU* (PowerNet-MIB rPDU2, also
  daisy-chained units) and *Eaton ePDU* (EATON-EPDU-MIB). Power, energy, current, voltage and load per phase, bank or
  breaker group and – where the model meters it – per outlet, rated currents, outlet states, inventory; APC also the
  probes and door, smoke and leak sensors on the PDU. Alerts: phase, bank or breaker above 80 % of its rated current,
  overload and breaker off, unbalanced phases, an outlet switched off that was on during the last 7 days, PDU unit
  lost. Raritan PDUs are not covered yet. See [Extensions → Rack PDUs](docs/en/extensions.md#setting-up-rack-pdus).
- Extension package **Power & room dashboard**: the dashboard *Power & room* over the sensor, PDU and UPS packages –
  sensors above 30 °C, contacts in alarm, UPS devices on battery, breakers off, temperature per site, contact states,
  phase load per PDU, power per site and PDU energy of the last 30 days per tenant and site. See
  [Extensions → Power & room](docs/en/extensions.md#the-dashboard-power--room).
- Extensions: **publisher signatures** for catalogs (#14). A catalog publisher signs `index.json` with Ed25519
  (detached `index.json.sig`, which also covers the packages through their checksums); administrators enter trusted
  publisher keys under *Catalog and network access*. The catalog and packages installed from it are labelled
  *Built into this release*, *Verified publisher*, *Unsigned* or *Signature invalid*. An invalid signature always
  blocks installing and updating from the catalog; unsigned catalogs stay allowed unless *Require a valid
  signature* is switched on. Rollback protection: the catalog never installs an older version over a newer one,
  and a signed index with a lower `serial` than seen before counts as invalid. New tool `ironwatch-catalog-sign`
  (`keygen`, `sign`, `verify`). See
  [Extensions → Signed catalogs](docs/en/extensions.md#signed-catalogs) ·
  [Erweiterungen → Signierte Kataloge](docs/de/extensions.md#signierte-kataloge).
- Extensions: **update notifications** (#14). Installed packages are compared with the catalog hourly; a newer
  version shows the badge *Update to … available* and the new alert rule *Extension update available* (warning)
  notifies the administrators' channels once per new version – no repeats on later checks or while the catalog is
  unreachable or blocked. The check result is shared through the database, so several core instances agree.
- Agent module **Container image scanning** (#21): Linux servers with Docker scan their local images with the
  [Trivy](https://trivy.dev) installed on the system – Ironwatch never installs or downloads it. A root service
  (`ironwatch-image-scan.timer`, hourly) reports the images and the containers using them; Ironwatch asks for new or
  changed images (another image ID) at once and for unchanged ones again after the rescan interval (default 24 hours,
  set in the module). Scans run one after another, at most 15 minutes each and 10 per run, only on local images
  (`--image-src docker`), with low priority; the CycloneDX SBOM is converted from the same report. Without Trivy the
  images are still listed and the UI says *Trivy not installed*, without errors in the log. Findings look like those
  of the security module – severity, CVSS, KEV/EPSS priority, fixed version – plus image, tags, digest and containers:
  in the new card **Container images** on the security page (also without Wazuh, with SBOM download) and on the
  system page. New alert rule **Vulnerable container image**: a running container uses an image with an actively
  exploited (CISA KEV) or a critical, fixable vulnerability. Threat intelligence now also loads EPSS scores for the
  CVEs found in images. See [Connecting → Container image scanning](docs/en/connecting.md#container-image-scanning-trivy).

### Changed

- The *Dashboards* menu is always shown (own dashboards); the dashboards of extensions are listed there as before.

### Upgrade notes

- The image scan service comes with the agent installer: to use the module on servers installed earlier, run the
  install command once more. Database migration `0037` adds the tables for images and their findings.

## [0.1.34] - 2026-11-28

### Added

- Extension packages: **Modbus TCP requests** (#62). A request with a `modbus` block reads coils, discrete inputs,
  holding and input registers of a Modbus TCP device or gateway – read-only by construction, the client only knows
  the function codes 1 to 4. Types `uint16`, `int16`, `uint32`, `int32`, `uint64`, `int64`, `float32`, `float64`,
  `string`, `bits` and `bool`, byte and word order (`abcd`, `cdab`, `badc`, `dcba`), `scale` and `offset`, address
  base 0 or 1. Adjacent reads are merged into few requests, with an optional pause for slow gateways; exception
  answers, timeouts and answers with the wrong transaction ID are reported as errors. *Test connection* lists every
  read with raw registers and decoded value. The settings *Modbus device* and *Unit ID* are added automatically.
  See [Extensions → Modbus requests](docs/en/extensions.md#modbus-requests).
- Extension package **Energy meter Eastron SDM630 (Modbus)**: voltage, current, power and power factor per phase,
  total power, frequency and energy of an SDM630 behind a Modbus TCP gateway, with alerts for a missing phase,
  voltage out of range and mains frequency. See
  [Extensions → Eastron SDM630](docs/en/extensions.md#setting-up-an-eastron-sdm630-energy-meter).
- Extension package **Nextcloud** (#44): reads `status.php` and the serverinfo API (serverinfo token, or the app
  password of an administrator). It covers maintenance mode, a pending database upgrade, version and available
  Nextcloud and app updates, free space, files, active users (5 minutes, 1 hour, 24 hours), database size and the fill
  levels of PHP OPcache and APCu. Alerts fire for maintenance mode, a needed database upgrade, low free space, a nearly
  full OPcache and refused server information. Nextcloud reports the last cron run over no API; a disabled alert on a
  stale update check serves as a hint. See [Extensions → Nextcloud](docs/en/extensions.md#setting-up-nextcloud).
- Extension package **Server hardware (Redfish)** (#67): reads the BMC of servers (Dell iDRAC, HPE iLO, Lenovo
  XClarity Controller, Supermicro, Fujitsu iRMC, OpenBMC) over the DMTF Redfish API with a read-only BMC user. It
  covers health and power state, power supplies and their redundancy, power consumption, temperatures with the
  BMC's thresholds, fans, RAID/NVMe controllers, drives (predicted failure, SSD life) and volumes, memory and
  processor health, and BIOS and BMC firmware as inventory. Alerts fire for a failed power supply, lost redundancy,
  a failed fan, a critical temperature, a failed or degraded drive, a degraded volume and critical system health.
  The resource paths of the vendors need no setting: the package follows the Redfish links. Tested against the DMTF
  Redfish mockups. See [Extensions → Server hardware](docs/en/extensions.md#setting-up-server-hardware-redfish).
- Extension packages: `follow` reads the documents an answer links to (OData `@odata.id`, as in Redfish) – only
  paths on the same instance, each document once per poll, at most 6 steps and 200 documents per request. Site
  collectors need 0.1.34 for packages that use it. See [Extensions → Following links](docs/en/extensions.md#following-links).

- Notification channel **Ticket system** (#23): opens one ticket per incident in **Zammad** (REST, access token;
  group, customer, priority from the severity) or **GLPI** (REST API with user token and optional app token; entity,
  category, urgency from the severity). Alerts joining the incident are added as notes (articles, follow-ups); on the
  all-clear the ticket is closed or gets a note (configurable), and a later alert of the still open incident reopens
  it. The ticket number is shown at the incident under *Alerts*. Several instances open only one ticket per
  incident; if the helpdesk cannot be reached, the error is shown at the channel and the ticket is opened again after
  5 minutes, after looking for the ticket of the earlier attempt by its reference (Zammad tag, GLPI external ID).
  Notes and the all-clear wait while the ticket is being opened and are retried when the helpdesk refuses them. A
  ticket is only touched on the helpdesk it was opened on. The test button opens a test ticket and closes it again. Jira, Freshdesk and Redmine are not built in:
  the webhook channel has no templates, so it cannot produce their request formats. See
  [Administration → Ticket systems](docs/en/administration.md#ticket-systems).

### Upgrade notes

- Site collectors need version 0.1.34 or later for packages with Modbus requests.

## [0.1.33] - 2026-11-28

### Added

- Extension package **RabbitMQ** (#55): watches a RabbitMQ cluster over the management API with a user that has only
  the tag `monitoring` and empty permissions. It covers memory and disk alarms, nodes not running, network partitions,
  file descriptors, memory against the watermark, and ready and unacknowledged messages per queue. Alerts fire for a
  queue backlog, a queue that keeps growing, queues without consumers and queues that are not available (including
  quorum queues without majority). See [Extensions → RabbitMQ](docs/en/extensions.md#setting-up-rabbitmq).
- Extension package **Apache Kafka** (#55): reads [kafka_exporter](https://github.com/danielqsj/kafka_exporter)
  (Prometheus). It covers brokers, under-replicated and offline partitions (partitions without a leader), and the
  consumer lag per group and topic. Alerts fire for a lag that is high or keeps growing, consumer groups with lag but
  without members, and a broker missing from the cluster. The exporter needs only `Describe` ACLs. The active
  controller is not covered, because kafka_exporter does not report it. See
  [Extensions → Apache Kafka](docs/en/extensions.md#setting-up-apache-kafka).
- Extension packages: the JSON path `list.#` gives the number of elements of a list or keys of an object.
- Agent modules for **Windows server roles** (#52): **Active Directory** (replication with every partner domain
  controller from `repadmin /showrepl`, time offset to the PDC emulator, SYSVOL/NETLOGON shared), **DNS server**
  (does it answer for its zones, the exporter's DNS counters), **DHCP server** (use of every IPv4 scope, failover
  state, DHCP counters) and **Hyper-V** (VMs by state, heartbeat, Hyper-V Replica health, age of checkpoints). Each is
  suggested under *Detected – monitor it?* only where the role is installed. A SYSTEM task (*Ironwatch server roles*,
  every 5 minutes) queries only the assigned roles – strictly read-only, every query with a time limit, no
  credentials – and hands the values to the agent. New alert rules *Active Directory: replication failing*
  (critical, from the second failure in a row), *Active Directory: SYSVOL not shared*, *DHCP scope almost full*
  (90 %), *DHCP failover impaired*, *Hyper-V replication critical*, *VM heartbeat lost*, *Old Hyper-V checkpoint*
  (info, 7 days) and *Server role cannot be queried* (a role's query fails for 30 minutes, e.g. its PowerShell module
  is missing). Existing Windows agents need the install command run once more. See
  [Connecting systems → Windows server roles](docs/en/connecting.md#windows-server-roles-active-directory-dns-dhcp-hyper-v).
- Extension package **UPS (Network UPS Tools)** (#57): reads a UPS from a NUT server (upsd), also UPS devices on USB
  without a network card – on battery, low battery, replace battery, overload, charge, runtime, load, input and
  output voltage, with alerts. For this the request engine gets a new request type `nut`: read-only (`LIST VAR`
  only, no login), TCP 3493, through the same network guard as HTTP and SNMP. Site collectors need 0.1.33 for it.
  See [Extensions → UPS with Network UPS Tools](docs/en/extensions.md#setting-up-a-ups-with-network-ups-tools).
- Extension packages **step-ca** (health, version, provisioners) and **Apache Guacamole** (availability, active
  connections per user and connection) (#57). For Guacamole a login can now send its token in a header of its own
  (`login.header`) and end the session with `DELETE` (`login.logoutMethod`).
- Extension packages for developer platforms (#56):
  - **GitLab**: readiness of database, Redis and Gitaly (`/-/readiness`, needs the Ironwatch address in the monitoring
    allowlist), the installed version compared with the releases on gitlab.com (alert when a newer patch release of the
    installed minor version exists, or when the version is no longer maintained), offline runners and Sidekiq queue
    latency, processes and dead jobs. A personal access token with `read_api` is enough; runners need an auditor or
    administrator, Sidekiq an administrator.
  - **Gitea / Forgejo**: health check (database, cache), version, offline and busy Actions runners (Gitea 1.24,
    Forgejo 15, token with `read:admin`) and users and repositories from the optional metrics endpoint.
  - **Keycloak** (25 and later): readiness on the management port, failed logins per realm from the user event
    metrics (26.2), brute-force protection switched off, waiting database connections and the version, read with a
    service account that has only `view-realm`.

  See [Extensions → GitLab](docs/en/extensions.md#setting-up-gitlab),
  [Gitea and Forgejo](docs/en/extensions.md#setting-up-gitea-and-forgejo) and
  [Keycloak](docs/en/extensions.md#setting-up-keycloak).

## [0.1.32] - 2026-11-28

### Added

- Extension package **UniFi Network** (#47): watches one site of a UniFi OS console (UDM, UCG, UX, Cloud Key, UniFi
  OS Server) over the official Network API with an API key – devices offline, disconnected or stuck in an update,
  firmware updates per device, clients (total, wireless, wired), devices pending adoption and uptime, CPU, memory
  and throughput of the gateway; WAN and internet status, provider and internet latency come from the classic
  site health, which Ubiquiti does not document. Login with user and password is not supported. See
  [Extensions → UniFi Network](docs/en/extensions.md#setting-up-unifi-network).
- Agent module **Disks and RAID** (#68): SMART health, pre-failure attributes, reallocated and pending sectors, NVMe
  wear, temperature, Linux software RAID (mdadm) and ZFS pools on Linux; physical disks with their reliability
  counters and Storage Spaces on Windows. Suggested under *Detected – monitor it?* when smartctl, an mdadm array or a
  ZFS pool (Linux) or a storage pool or physical disk (Windows) is found. The agent itself gets no access to the disks:
  a root service (`ironwatch-disk-health.timer`) or a SYSTEM task (*Ironwatch disk health*) reads them every
  5 minutes, without waking disks in standby (their last values stay), and hands only the values to the agent.
  Sector growth is compared per serial number, so renamed disks after a reboot are not mixed up. New alert rules
  *Disk: SMART failure*, *Disk: new bad sectors*, *SSD worn* (90 %), *Disk too hot* (60 °C), *RAID/pool degraded*
  (firmware RAID containers such as Intel RST do not count) and *RAID rebuilding* (info).
  See [Connecting systems → Disks and RAID](docs/en/connecting.md#disks-and-raid).
- Extension package **Veeam Backup & Replication**: reads the REST API of a Veeam backup server (12 and 13) with
  user and password – failed jobs and jobs with warnings, age of the last successful run per job, repository usage,
  offline repositories and a forecast of when a repository is full, backup proxies (13), license and support
  expiry. See [Extensions → Veeam Backup & Replication](docs/en/extensions.md#setting-up-veeam-backup--replication).
- Extension packages can sign in with a **session token** (`collect.login`, e.g. an OAuth2 password grant): the
  login runs once per poll, requests with `auth: {type: login}` send the token, an optional `logout` ends the
  session. Login, logout and token stay bound to the instance's own address. See
  [Login with a session token](docs/en/extensions.md#login-with-a-session-token).
- Extension package metrics can be marked `optional: true`: a missing field then gives no value and no warning
  (APIs that leave out empty fields, fields only newer versions have).

### Changed

- Extension packages **Synology DSM** 1.1.0 and **TrueNAS** 1.1.0 (#49): forecast of when a volume or pool is full
  (growth of the last 3 days) with the alert *full soon* (less than 14 days). Synology: new bad sectors, remaining
  life of SSDs (DSM 7), system temperature, running data scrubbing. TrueNAS: last scrub or resilver with its error
  count and the alerts *scrub found errors* and *no scrub for a long time* (45 days), failed periodic snapshot,
  replication and cloud sync tasks, and critical TrueNAS messages as a separate critical alert (the existing
  *TrueNAS alert* now covers warning and error). Update the packages under *Settings → Extensions*. See
  [Extensions → Synology](docs/en/extensions.md#setting-up-a-synology-nas) and
  [TrueNAS](docs/en/extensions.md#setting-up-truenas).

### Upgrade notes

- The module **Disks and RAID** needs the updated agent installer: run the install command once more on servers that
  should use it (they keep their identity and data). On Linux, install `smartmontools` for SMART values.

## [0.1.31] - 2026-11-27

### Added

- Extension package **Proxmox Backup Server**: watches the operation of a PBS via an API token with the role
  *Audit* – datastore usage, PBS' forecast of when a datastore is full, datastores that cannot be opened, failed
  backups, age of the last backup per group, failed or overdue garbage collection, verify, sync and prune jobs,
  certificate expiry. See [Extensions → Proxmox Backup Server](docs/en/extensions.md#setting-up-proxmox-backup-server).
- Incidents: alerts with the same cause are grouped into **one incident** instead of a flood of messages – alerts
  of the same system that fire within 5 minutes after the last alert of the incident, alerts of several systems at
  the same site within that window, and follow-on faults of a failed system. Every channel (e-mail, Telegram, ntfy,
  webhook) gets one message with all alerts of the incident, alerts joining later as one bundled update at most once
  per window (a more severe alert does not wait), and one all-clear once all alerts that concern the channel are
  resolved; an incident of a single alert is notified as before.
  The alert list shows incidents as one expandable row; *Acknowledge incident* acknowledges all its alerts. On by
  default; switch it off or change the window (1–60 minutes) under *Settings → Notifications*. See
  [Incidents](docs/en/using.md#incidents).
- Extension packages **OPNsense** and **pfSense** (#48). *OPNsense* reads the REST API with an API key of a user
  with few privileges: gateways (down, latency, packet loss), stopped services, available updates, CPU, memory
  (without the ZFS cache), disk, state table, CARP (failover, demotion), IPsec, WireGuard and OpenVPN tunnels and
  interface links and errors, with alerts for each. *pfSense* uses the built-in SNMP daemon (packet filter, state
  table, CPU, file systems, uptime, interfaces); gateways, VPN and updates are not available over SNMP. Setup and
  the required OPNsense privileges: [Extensions → OPNsense](docs/en/extensions.md#setting-up-opnsense).

## [0.1.30] - 2026-11-27

### Added

- Agents also detect HAProxy, Traefik and Caddy running in a Docker container (by the process name) and offer them under
  *Detected – monitor it?*. Ironwatch's own gateway is not offered. Existing agents need the install command run once
  more; see [Reverse proxies](docs/en/connecting.md#reverse-proxies-haproxy-traefik-caddy) for publishing the metrics
  port of a container on the host's loopback interface.

## [0.1.29] - 2026-11-27

### Added

- Baseline alerts: values that are unusual **for this system at this time of day** – compared with the median of
  the same hour on the last 7 days and with the same weekday last week. New rules *Unusually high CPU*,
  *Unusually high memory use*, *Disks unusually busy*, *Unusually high network traffic* and *Check unusually
  slow* (warnings; threshold = factor over the usual value plus a fixed minimum distance, e.g. CPU twice the usual
  and at least 20 percentage points more, for 15 minutes). Systems with less than a week of history are not
  judged. Messages name both values ("CPU 85 %, usually 20 % at this time"). See
  [Administration → Baselines](docs/en/administration.md#baselines-unusual-for-this-system).

## [0.1.28] - 2026-11-27

### Fixed

- Settings → Extensions: installing or updating a package from the catalog scrolls to the package review (and to
  error messages) at the top of the page. Before, the review opened out of sight and the package was not
  installed until it was confirmed there.

## [0.1.27] - 2026-11-27

### Changed

- Mantis Bug Tracker package 2.0.0 watches operation instead of content: the web interface must show its login
  form (an error page served with HTTP 200, e.g. without database, counts as a failure), the REST API must accept
  the token, and response times are compared with their 24-hour median. New alerts *Mantis fails
  intermittently*, *Mantis unusually slow* and *Mantis slow*; the issue counts, the issue alerts and the
  settings *Project ID*, *Filter ID* and *Max. issues per poll* are gone. Polled every minute instead of every
  two.

## [0.1.26] - 2026-11-27

### Fixed

- Extension devices polled less often than every few minutes (Snipe-IT: every 5 minutes) fired *System
  unreachable* and showed as offline shortly before each poll, then resolved again. A device now counts as seen
  until its next poll is due; each poll additionally writes `ironwatch_extension_interval_seconds`.

## [0.1.25] - 2026-11-26

### Changed

- The default extension catalog is built into Ironwatch instead of being downloaded from GitHub. It now also
  works when the repository is not reachable (private repository, installations without internet access). Own
  catalogs are still downloaded from their server.

## [0.1.24] - 2026-11-26

### Fixed

- Snipe-IT package (1.0.1): with Snipe-IT before 6.4 every asset was reported as overdue for an audit and the alert
  *Audits overdue* fired. These versions have no audit API routes and answer with the plain asset list; the audit
  values are now only used when Snipe-IT reports version 6.4 or later. Everything else works with 5.x too (tested
  with 5.1.5).

## [0.1.23] - 2026-11-26

### Added

- **Redis and MongoDB modules** (#51): two new profile modules, with the connection stored encrypted like the other
  databases. **Redis / Valkey** (`prometheus.exporter.redis`) shows per instance on the system's detail page the
  state, version, memory against `maxmemory` with the eviction policy, clients, keys, evicted keys per second,
  replication role and replicas, the persistence state (last RDB snapshot and AOF write) and uptime, plus charts for
  memory, clients and commands per second. New alert rules **Redis memory almost full** (above 90 % of `maxmemory`
  for 5 minutes) and **Redis persistence failed** (RDB/AOF write failed); an unreachable instance raises **Database
  unreachable**. The agent reads only `INFO` and never calls `CONFIG`, so an ACL user with
  `-@all +@connection +info +latency` is enough. **MongoDB** (`prometheus.exporter.mongodb`, user with the role
  `clusterMonitor`) reports availability in the list of databases and through **Database unreachable**. Agents detect
  both (Linux: ports 6379 and 27017; Windows: services *Redis*/*Memurai* and *MongoDB*) and offer them under
  **Detected – monitor it?** with the command for the monitoring user (agents installed earlier detect them after
  the install command has been run again; adding the modules to a profile works without that). Setup:
  [Connecting → Redis](docs/en/connecting.md#redis), [MongoDB](docs/en/connecting.md#mongodb).
- **Extension package "Mantis Bug Tracker"** (#54): reads MantisBT 2.x through the REST API with the API token of a
  dedicated viewer account (sent in the `Authorization` header). Facts and charts: open issues per project and per
  severity, unassigned open issues, the age of the oldest open issue; alerts: *Mantis unreachable* (also for a
  refused token), *new crash/block issue* (reported within the last 24 hours and not resolved), *open crash/block
  issue* (switched off by default) and *issue limit reached*. The REST API has no totals, so the package reads the
  issue list (only the needed fields, up to a configurable limit, optionally through a saved filter that hides
  closed issues) and counts with PromQL. Setup: [Extensions → Setting up Mantis Bug
  Tracker](docs/en/extensions.md#setting-up-mantis-bug-tracker) ·
  [Mantis Bug Tracker einrichten](docs/de/extensions.md#mantis-bug-tracker-einrichten).
- **New package Snipe-IT** (#53): reads the asset management Snipe-IT through its REST API with a personal access
  token – assets in total, deployed, ready to deploy, pending, undeployable and archived, audits due and overdue,
  licenses with their seats and expiry dates (also expired ones, Snipe-IT 8.3.2 and later lists them separately) and
  assets whose warranty ends within 30 days. Alert rules *License expiring*, *License expired*, *Audits overdue*,
  *Snipe-IT unreachable* and *Warranty expiring* (switched off), a dashboard with the licenses and warranties ending
  within 90 days. The setup guide shows a dedicated user that may only view assets, licenses and status labels
  ([Extensions → Setting up Snipe-IT](docs/en/extensions.md#setting-up-snipe-it)).
- Extension packages: metrics with `timestamp: true` read a date (`2026-12-31`, `2026-12-31 14:00:00`, RFC 3339) and
  store it as Unix time, so that queries can compare it with `time()` (expiry dates, certificates, contracts). A
  JSON `null` on the way to a value (e.g. `expires.date` when `expires` is `null`) now counts as "no value" without a
  warning, like a `null` value itself.
- **Reverse proxies: HAProxy, Traefik and Caddy** (#50): three new agent modules read the Prometheus metrics the
  proxies expose themselves (HAProxy 2.4+ built-in exporter on a stats frontend, Traefik v2/v3 `--metrics.prometheus`,
  Caddy's admin endpoint with the global option `metrics`); the address is optional and defaults to the endpoint set up
  as in the manual. The **Web server** tab shows state, uptime and (HAProxy) version, requests and server errors per
  second, open connections and the servers behind the proxy with their health; the overview card shows requests, 5xx
  share, open connections and available servers. New alert rules **Reverse proxy: backend without servers** (HAProxy
  backend DOWN, Traefik service without a healthy server; critical) and **Reverse proxy: server down** (HAProxy server
  DOWN, Traefik server down, Caddy upstream unhealthy; warning); **Web server: many server errors** now also counts the
  5xx responses of the proxies. The agent detects HAProxy, Traefik and Caddy for one-click monitoring (Linux; agents
  installed with this version or later). Setup steps in
  [Connecting → Reverse proxies](docs/en/connecting.md#reverse-proxies-haproxy-traefik-caddy) ·
  [Anbinden → Reverse Proxys](docs/de/connecting.md#reverse-proxys-haproxy-traefik-caddy).

### Fixed

- Charts no longer fail with a `RangeError` when the browser reports a locale tag that `Intl` rejects (e.g.
  `en-US@posix` or `de_DE.UTF-8`): such tags are replaced by a valid one (`en-US`, `de-DE`) before uPlot and the
  date and number formatting use them.

## [0.1.22] - 2026-11-25

### Fixed

- Linux installer: running it again (e.g. to move an agent to Alloy 1.22.0) could stop right after
  `apt-get update` with exit code 141 and no error message. The version lookup ended its pipe early, and under
  `pipefail` the resulting SIGPIPE of `apt-cache` aborted the script; it depended on timing, so it hit some
  systems and not others. The service detection (`postgres`, `mysql` …) had the same pattern and could report a
  listening service as missing.

## [0.1.21] - 2026-11-25

### Added

- **Availability reports and SLA** (#22): the new page *Reports* shows per tenant the availability of every system,
  network device and check for last month, this month or a custom period, the tenant's availability against its SLA
  target (met/missed), availability per day, all incidents with start, end and duration, and the maintenance windows.
  Availability is computed from the outage alerts (`host_down`, `device_down`, `check_failed`) of the alert history;
  maintenance windows are taken out and outages during maintenance are shown separately. Users restricted to tenants
  only ever see their own tenants. The report can be printed and downloaded as PDF with the white-label branding
  (logo, names, colours). Under *Settings → Reports & SLA* administrators set the SLA target per tenant (default
  99.9 %) and a monthly e-mail: on the 1st the report of the previous month is sent as PDF through an e-mail
  channel's SMTP settings to the channel's or its own recipients, in German or English – at most once per month, also
  after restarts, and recorded in the audit log. See [Using → Reports & SLA](docs/en/using.md#reports--sla).

- **Review before installing an extension** (#71): uploading a package or installing one from the catalog first
  shows what it contacts – the address entered per device, further hosts the package names itself – and whether it
  switches off TLS certificate checks (always, or optionally per device). The package is installed only after
  confirming. A catalog package that changes between review and installation is refused. Installed packages show
  their fixed hosts and an always-disabled TLS check on their card.
- **Syslog from unknown senders** (#42): the central collector can assign syslog from senders that are not set up
  as a device to a tenant (*Settings → Devices & checks → Syslog from unknown senders*); until now such messages
  had no tenant and were only visible to unrestricted users. Site collectors keep assigning them to their own
  tenant, enforced by the gateway. A list of unknown senders (address, host name, collector, tenant, first/last
  seen, message count, last message) is shown there and in the log explorer – to restricted users only for their
  tenants – with **Add as device**, which opens the device form pre-filled. Site collectors now label their syslog
  lines with their name (`collector`) so the list can tell them apart.

### Changed

- **Web UI loads faster** (#43): the JavaScript bundle is split. Pages (dashboard, logs, security, settings
  sections, …), the chart library and the translations are loaded when first needed; React and i18next are
  separate chunks that stay cached across updates. The JavaScript loaded before the login page shrinks from
  711 kB (211 kB gzip) to 377 kB (121 kB gzip), including the catalog of the active language only. The gateway
  now caches the hashed files under `assets/` for a year and has browsers revalidate `index.html` on each load;
  a page still open from before an update reloads once when it requests a part of the UI that no longer exists.
- Grafana Alloy 1.20.1 → **1.22.0** everywhere: `alloy` and `collector` in `docker-compose.yml`, site collectors
  (`collector.sh`), Linux agents (apt package `alloy` 1.22.0) and Windows agents (installer zip and exe with new
  pinned SHA-256 sums, Authenticode signature Grafana Labs). The breaking changes of Alloy 1.21/1.22
  (`loki.write` WAL only with `--stability.level=experimental`, `loki.enrich` arguments, `otelcol` connectors,
  removed `prometheus.exporter.catchpoint`) do not affect the configurations Ironwatch uses; all static and
  generated configurations validate with 1.22.0. A new test fails when the Alloy image in `docker-compose.yml`
  and the agents' `AlloyVersion` differ.

### Fixed

- **Stack log noise from the Docker socket proxy**: the proxy no longer logs every Docker API call (about 1,400
  lines per 10 minutes in VictoriaLogs); only warnings and errors remain (`LOG_LEVEL: warning`).
- **Stack container logs under another compose project name**: `stack.alloy` filtered on the project name
  `ironwatch`; a stack started with `docker compose -p <name>` collected the containers of another Ironwatch stack
  on the same host instead of its own. The project name now comes from the compose file.

### Security

- **Extension packages can send passwords only to the device they monitor** (#71). Values of `password` settings
  may only be used in `auth`, `headers` and `body` (SNMP: community and v3 passwords), never in a URL, and only
  towards the instance's own address (`{{url}}`, `{{address}}` or `{{host}}`). Packages breaking this rule are
  rejected on installation; the core and site collectors also check the target before each request, so a package
  can no longer send device credentials to a host of its choosing. Finding H4 of the security review is now fully
  addressed.
- **Checksums for runner and watchdog** (#74, finding M6): `collector.sh` and `watchdog.sh` now carry the SHA-256
  of the runner and watchdog binaries Ironwatch serves (computed by the core and cached) and install a downloaded
  binary only if it matches; on a mismatch the script aborts. Without a sum for the architecture the collector
  skips the runner and the watchdog installer stops.
- **Pinned installers on Windows** (#74, finding M7): `windows.ps1` verifies the Alloy installer zip, the
  extracted installer and the Wazuh MSI against SHA-256 sums pinned for the pinned versions (`Get-FileHash`)
  before running them and aborts on a mismatch; a missing or unexpected Authenticode signature (Grafana Labs,
  Wazuh, Inc) is reported as a warning.
- **Warning for plain HTTP on a public address** (#74, finding M6): the install commands in the web UI
  (agents, collectors, watchdog) and the installers warn when Ironwatch is reached via `http://` on an address
  that is not private – install scripts, agent tokens and the watchdog configuration with the channel
  credentials would travel unencrypted.
- **Extension catalog integrity** (#74, #14, finding N9): the catalog URL must use `https://` (redirects too),
  package files must lie on the catalog's own host, and every entry needs a `sha256` that the downloaded file must
  match. The default catalog now follows the release tag of the running version (e.g. `v0.1.21`) instead of the
  `main` branch; `extensions/index.json` carries the sums, and the backend tests check them.
- **Signed images with build provenance** (#77): the release workflow signs `ironwatch-core` and
  `ironwatch-gateway` keylessly with cosign (Sigstore, GitHub OIDC identity of `release.yml`) and adds a SLSA
  build provenance attestation, both by digest. How to check an image before updating (`cosign verify`,
  `gh attestation verify`): [Operations → Verifying images](docs/en/operations.md#verifying-images).
  Findings N6/M11 of the security review.
- **GitHub Actions pinned to commit SHAs** (#77): every action in the CI and release workflows is referenced by
  its full commit SHA (tag in a comment), so a moved or compromised tag can no longer run in the release job.
  Dependabot proposes updates weekly for the actions, the images in `docker-compose.yml` and the base images.
- **Third-party images updated** (#77): PostgreSQL 18.7 (`18.7-alpine3.24`), VictoriaMetrics v1.157.0,
  VictoriaLogs v1.54.0, ntfy v2.38.2. This removes most known fixable HIGH/CRITICAL vulnerabilities in these
  images (Trivy). A new weekly workflow (*Image scan*) scans all third-party images of `docker-compose.yml`
  and opens or updates an issue (label `security`) instead of failing a build.
- **Stored secrets cannot be redirected** (#76, finding N7). When the destination of a stored password or token
  changes and the field is left empty, saving and *Test* fail with `400 secret_required` and the UI asks to enter
  it again: SMTP host, port or encryption; ntfy server; webhook URL; LDAP URL, StartTLS or CA certificate; OIDC
  issuer; address, collector or tenant of a network device; tenant of an agent profile with connection strings;
  settings used in request URLs or SNMP targets, the TLS check switch, collector or tenant of an extension
  instance. *Test* of a saved instance (`id`) only uses its secrets for the same extension
  (`400 instance_mismatch`) and returns 404 for an unknown `id`.
- **Vault values bound to their record, key rotation** (#76, finding N10). New ciphertexts (format v2) carry the
  table and row ID (or settings key) as associated data, so a value copied into another row with database write
  access no longer decrypts. Values of older versions are still read and re-sealed on the next save. New command
  `ironwatch-core rotate-settings-key` re-encrypts all stored values with a new key in one transaction
  ([Operations → Rotating the settings key](docs/en/operations.md#rotating-the-settings-key)).
- **Webhook URLs are secrets** (#76, finding N11). Slack, Teams and Discord carry the token in the URL: it is now
  sealed with the other channel secrets, shown only as `https://host/…` and kept when the field is left empty.
- **No credentials in the audit log** (#76, finding N11). User info (`user:pass@`), query string and fragment are
  stripped from every URL written to the audit log (e.g. targets of HTTP checks); migration 0025 cleans up
  existing entries.
- **Grafana Alloy 1.22.0** (finding M11): the `grafana/alloy:v1.20.1` image had 11 fixable HIGH
  vulnerabilities (Trivy); v1.22.0 has none. Stack (`alloy`, `collector`) and agent installers move together.
- **Linux installer pins the repository signing keys**: the keys of the Grafana and Wazuh apt repositories are
  trusted only if their primary key fingerprint matches the one pinned in `linux.sh` (Grafana
  `B53AE77BADB630A683046005963FA27710458545`, Wazuh `0DCFCA5547B19D2A6099506096B3EE5F29111145`); a different key
  from the download location aborts the installation instead of being trusted.

### Upgrade notes

- **Own extension packages** that put a password setting into the URL (e.g. `?apikey={{token}}`) or send
  credentials to a fixed host no longer load: *Settings → Extensions* shows the problem on the package card and
  its devices are no longer polled. Move the token into a header and point the request at `{{url}}`,
  `http(s)://{{address}}` or `http(s)://{{host}}`, then upload the package again. The bundled packages already
  comply. Site collectors enforce the rule after updating their runner (run the collector install command again).
- A catalog saved with the old default (`…/main/extensions/index.json`) switches to the release tag
  automatically. An **own catalog** must be served via `https://`, keep its files on the same host and list a
  `sha256` for every entry (`sha256sum <file>`); otherwise *Install* refuses its packages. A catalog stored with
  `http://` shows an error until it is changed under *Catalog and network access*.
- Collectors and watchdogs that are already installed keep running. Installers downloaded from a core older than
  this version have no checksums; run the install command again from the web UI to get verified binaries.
- On the first start the core moves the URLs of existing webhook channels into the encrypted secret (log line
  `webhook URLs encrypted`). Channels keep working unchanged; if a channel cannot be converted, the core logs it and
  leaves it as it was.
- API clients: the webhook URL now belongs in `secret.url` (validation errors use the field `secret.url`);
  `config.url` is still accepted and moved there. Channel responses contain `config.urlHint` instead of the URL.
- **Alloy 1.22.0 on agents**: the stack's `alloy` and `collector` containers get the new image with the update.
  Installed agents and site collectors keep their Alloy (Linux: the package is held with `apt-mark hold`) and keep
  working with 1.20.1; their configuration comes from Ironwatch as before. To move them to 1.22.0, run the install
  command from the web UI again (Linux, Windows, site collector) – this is safe, the system keeps its identity
  and agent key. Linux servers then also get the pinned repository keys checked.
- After the update, values saved by the new version cannot be read by 0.1.20 or older. Going back requires the
  database backup from before the update.

## [0.1.20] - 2026-11-25

### Security

- **Self-monitoring without the Docker socket:** the stack's self-monitoring Alloy container no longer mounts
  `/var/run/docker.sock` (a `:ro` bind does not restrict the Docker API, so this was equal to root on the host).
  A new `docker-socket-proxy` service holds the socket and exposes only the read-only container and info endpoints
  Alloy needs, on an internal network reachable solely by Alloy. Finding M5 of the security review (#75).
- **Least-privilege Wazuh access** (#73). The core no longer uses the indexer `admin` superuser for its
  read-only queries: `init` generates a separate account, and the indexer provisions the user `ironwatch`
  with the role `ironwatch_ro` on start – read-only on exactly the indices the core reads (`wazuh-alerts-*`,
  `wazuh-states-vulnerabilities-*` and the OS/package inventory). A compromised core can no longer alter or
  delete Wazuh data. The `admin` password is now used only for the dashboard credential reveal.
- **Wazuh manager API certificate verified** (#73). `init` issues a stack-CA-signed server certificate for the
  manager API (CN/SAN `wazuh.manager`); the core verifies it against the stack CA instead of skipping the
  check – both for the security data and for the Wazuh status/agent queries. `IRONWATCH_WAZUH_INSECURE_TLS` is
  dropped from the default compose file but still works as an opt-out for debugging.
- **Wazuh dashboard bound to localhost** (#73). The dashboard port (login is the indexer `admin` account) is
  published on `127.0.0.1` by default (`WAZUH_DASHBOARD_BIND`) instead of all interfaces. A reverse proxy on
  another host sets `WAZUH_DASHBOARD_BIND` to a reachable address.
- **Login throttle with forged X-Forwarded-For** (#82): with the default trusted proxies (all private ranges) a
  client in a private network could send a new `X-Forwarded-For` per request and so get unlimited password
  guesses across user names. Failed logins are now also limited per proxy (100 in 15 minutes) whenever the
  client address came from `X-Forwarded-For`; the core logs a hint when that limit is hit. The docs now mark
  `IRONWATCH_TRUSTED_PROXIES` as security-relevant – set it to your reverse proxy's address.
- **Agent bindings in the audit log** (#83): agent IDs are bound on first contact, so a leaked tenant token
  could take a name before the real system is installed. Every new binding (`agent.bound`) and every refusal
  for a foreign key, the wrong type or a missing key (`agent.refused`, once an hour per agent and reason) is now
  written to the audit log, so pre-registrations and lock-outs are noticed. The docs recommend *Require agent
  keys* as the main hardening step.

### Upgrade notes

- The new credentials and certificate are created automatically on the next `docker compose up -d`: the `init`
  service generates them, the indexer provisions the read-only user, and the manager serves the new API
  certificate. No manual step is needed: the Wazuh indexer and manager are recreated by this update (their
  entrypoint revision changed), and the read-only user is (re)applied on every indexer start, so it also reaches
  installations whose security index already exists. Until the indexer has finished starting (about a minute),
  the core logs `HTTP 401` for the security rules; that stops by itself.
- If you run the **Wazuh dashboard behind a reverse proxy on another host**, set `WAZUH_DASHBOARD_BIND` (e.g. to
  the VM's LAN IP or `0.0.0.0`) in `deploy/.env`, otherwise the dashboard is only reachable from the host
  itself. A proxy on the same host needs no change.
- Should the manager API certificate cause trouble in your environment, set `IRONWATCH_WAZUH_INSECURE_TLS=true`
  temporarily and report it.

## [0.1.19] - 2026-11-25

### Added

- **Follow-on faults:** when a system fails, alerts of the systems that depend on it are marked *follow-on fault of …*
  and not notified (nor repeated); only the cause is. If they outlast the cause, they are notified then. Dependencies
  are found automatically – guests of a Proxmox node or ESXi host (Proxmox and vSphere packages), devices and package
  devices of a site collector – and can be set or changed by administrators on the system's detail page, which also
  lists the dependent systems.
- **Web server card on the system overview:** state and version of Apache/nginx and the requests, 5xx/4xx share and
  clients of the selected range, with a link to the *Web server* tab.

### Fixed

- The alert list showed an ended vendor support as "ends – 0 days left"; it now reads "has ended" (as the
  notifications since 0.1.18).
- Web server statistics and the alert *many server errors* no longer count Ironwatch's own requests for the status
  page (`/server-status` every minute).

## [0.1.18] - 2026-11-25

### Added

- **Web servers: status and access statistics** (#50). New agent modules **Apache** and **nginx** (Linux), offered
  with one click when the agent finds `/var/log/apache2`, `/var/log/httpd` or `/var/log/nginx`:
  - Apache's status page (mod_status, `http://127.0.0.1/server-status?auto` by default, enabled on Debian/Ubuntu) via
    Alloy's Apache exporter: requests per second, busy and idle workers, connections, data sent, uptime, version.
    nginx: optionally the metrics of a local nginx-prometheus-exporter (stub_status).
  - Access log lines (Combined/Common Log Format, also Apache's `vhost_combined`) are split into the fields `method`,
    `path`, `status`, `bytes`, `referer`, `user_agent`, `client_ip` and `vhost` after the log processing rules – a
    pseudonymizing IPv4/IPv6 mask rule turns `client_ip` into a pseudonym. Query strings are not copied into fields.
    Lines with 5xx get the severity *error*, 4xx *warning*.
  - New tab **Web server** on the system page: status charts, requests by status class over time, share of 5xx/4xx,
    data sent, distinct clients, status codes, most requested paths, most frequent 404 and 5xx paths, top clients,
    referrers, user agents and virtual hosts – each entry opens the matching lines in the log explorer.
  - New alert rule **Web server: many server errors** (warning): more than 10 % of the requests of the last
    10 minutes answered with 5xx (from 20 requests on), for 5 minutes.
- **SNMP in extension packages** (#13). A request with an `snmp` block queries an SNMP agent (v1, v2c, v3 with
  MD5/SHA/SHA-2 and DES/AES) instead of an HTTP server: `oid` reads a single value, `walk` a table column with one
  series per row, labels come from further OIDs, columns of the same table or the row index. The standard settings
  (address, version, community, v3 user, protocols, passwords, context) are added to the form automatically; the
  form shows only the fields of the chosen version (new setting option `showIf`). Requests from the core go through
  the network guard like HTTP requests.
- **Syslog rules in extension packages** (#13). `device.syslog` turns syslog lines of a package's devices into
  fields: `match` filters lines, named groups of `pattern` become fields, `fields` adds fixed values such as
  `event: on_battery`, `level` replaces the severity. The central and the site collectors apply them to lines from
  the package's instances – by name and, for network devices with an IP address, by sender address. Syslog from
  such instances now appears under the instance name, like SNMP devices.
- **New packages UPS (standard UPS-MIB) and APC UPS**: battery state and charge, runtime, voltages, load per phase,
  alarms, battery replacement and self-test, with alert rules (on battery, battery low, low charge, high load,
  replace battery, self-test failed), dashboards and – for APC – syslog rules for battery operation, power
  restored, self-test, battery replacement and logins.
- The package list shows whether a package uses SNMP and how many syslog rules it brings.
- **New packages Synology DSM and TrueNAS** (#49). *Synology DSM* (SNMP, DSM 6 and 7): system, power supply, fans,
  temperature, disks (state, health, temperature, bad sectors), storage pools and volumes (state, usage), CPU,
  memory, network, DSM updates. *TrueNAS* (REST API with an API key, SCALE and CORE): pools (state, health, usage),
  disks and temperatures, active TrueNAS alerts, memory, load, updates. Both with alert rules (volume/pool degraded
  or almost full, disk failed or hot, system/power/fan failure, TrueNAS alerts, updates) and a dashboard.

- **Daily summary** per notification channel: once a day (default 08:00) one message with all open alerts of the
  channel – critical alerts, warnings and hints, also those below the channel's minimum severity. Hints such as
  ended vendor support no longer need single messages.

### Changed

- **Fewer repeated notifications:** reminders for unacknowledged alerts are sent for **critical alerts only** by
  default (new setting *Reminders for*). Warnings and hints arrive once; open ones are listed in the daily summary.
- **End of vendor support** is a hint (*info*) instead of a warning, and the message reads correctly once support has
  ended ("vendor support for Debian 10 (Buster) has ended" instead of "ends – 0 days left").
- Changing a rule's severity now also changes its open alerts.
- Units that only wait for the network at boot (`systemd-networkd-wait-online.service`,
  `NetworkManager-wait-online.service`) are ignored by the rule *Service not running*: they fail in containers
  whose network they do not manage, without anything being broken.
- The one-click monitoring of nginx and Apache now creates the web server modules instead of plain log files. An
  existing profile *Auto: Apache (tenant)* / *Auto: nginx (tenant)* is switched to the new module when *Monitor* is
  clicked again on the system page; paths of a web server module are read only once.

### Fixed

- A system removed under *Overview → Remove* came back within a minute – and raised "not reachable" again – when
  its last data was less than 24 hours old (the system list is rebuilt from the metrics of the last 24 hours). It
  now stays removed until it sends new data.
- Extension packages: a JSON `null` value (e.g. the temperature of a disk without a sensor) no longer produces a
  warning on every poll; it is skipped.

### Upgrade notes

- **Site collectors** poll SNMP packages only with the runner of this version: run the site collector's install
  command again (*Settings → Agents*) before assigning SNMP package devices to it. Packages polled centrally need
  nothing.
- **Notifications:** warnings are no longer repeated every 4 hours. To keep the old behaviour, set *Settings →
  Notifications → Reminders for* to *warnings and critical alerts*. The rule *End of support* changes from
  *warning* to *info* (only if it still had the old default) – channels from *warning* no longer get these
  messages; enable the **daily summary** on a channel to see them once a day.

## [0.1.17] - 2026-11-24

### Security

Further results of the security review (report: `docs/security-review.md`, German).

- **Wazuh agents need an enrollment password, and their findings belong to their tenant** (#70). Until now anyone
  who reached port 1515 could enroll agents and plant fake security events and vulnerabilities on any system, and
  two tenants with a system of the same name saw each other's Wazuh findings.
  - The Wazuh manager accepts new agents only with a password, generated by `init`. It is not part of the public
    install scripts: admins insert it into the install commands in the web UI (recorded in the audit log), the
    installers take it as `IRONWATCH_WAZUH_PASSWORD` (Linux) or `-WazuhPassword` (Windows).
  - Each tenant has a Wazuh agent group `ironwatch-<tenant>`; the installers enroll the agent into the group of
    their token's tenant. Findings are queried by Wazuh agent ID and assigned to tenants by this group instead of
    by host name – in the security views, on the system pages and in alerts.
- **A compromised host can no longer fetch the configuration of other hosts of its tenant** (#72). Agent tokens
  are shared by all systems of a tenant, and agents name themselves; any host could ask for another host's
  database connections, a site collector's SNMP credentials or its extension values. Now each system gets its own
  **agent key** on first contact (trust on first use): the name is bound to that installation and to its type
  (server or site collector), and requests for it without the key are refused. *Settings → Agents* shows the
  binding of each agent and can **reset** it (after reinstalling a system); the token list shows which agents use
  a token.
- **Separate token types for servers and site collectors**: a server token can no longer fetch site collector
  configurations, and vice versa.
- **Extension packages and notification channels can no longer reach the stack's internal services** (#71). Requests
  made by the core (centrally polled packages, *Test connection*, webhook/ntfy/e-mail channels) are checked when the
  connection is made: loopback, link-local addresses including the cloud metadata service `169.254.169.254`, the
  stack network `IRONWATCH_SUBNET` and the stack services' addresses are refused, also after DNS rebinding. Device
  networks (RFC 1918) stay reachable; exceptions are set under *Settings → Extensions → Catalog and network access →
  Allowed internal targets* (default: `vsphere-exporter:9752`).
- **VictoriaMetrics and VictoriaLogs require authentication** (#71). `init` generates their passwords (user
  `ironwatch`) and a separate key for deleting series in VictoriaMetrics. Core, central collector and the stack's
  self-monitoring use them; the gateway receives them per agent push from the core and needs no secrets itself.
- Failed ntfy channel tests no longer show the response body of the server (#71).

### Upgrade notes

- **Agent keys (#72):** existing agents keep working, but without key they are only bound by their type and stay
  open to impersonation within their tenant. **Run the installers again** on all servers and site collectors
  (Linux, Windows, collector – the same commands as before; it is safe); each system then gets its key within a
  minute. Then switch on **Require agent keys** in *Settings → Agents* (new installations have it on). The list
  there names the agents still without key.
- **Agent tokens** created before this version are valid for servers and site collectors (*old*). Create separate
  tokens of the types *Servers* and *Site collectors*, reinstall with them and revoke the old token. New tokens
  created through the API without `kind` are server tokens.
- A system that was reinstalled from scratch has lost its agent key and is refused (HTTP 403): click
  **Reset binding** for it in *Settings → Agents*.
- Use the new `docker-compose.yml` and `alloy/stack.alloy` of this release (VictoriaMetrics/VictoriaLogs start with
  authentication; `init` creates the missing passwords on the next start). Own scripts or tools that query
  VictoriaMetrics/VictoriaLogs directly need the user `ironwatch` and the password from the secrets volume
  ([Operations → VictoriaMetrics and VictoriaLogs](docs/en/operations.md#victoriametrics-and-victorialogs)).
- Centrally polled extension devices or notification channels that address the Ironwatch host itself (`127.0.0.1`)
  or a container of the stack stop working: add the target under *Settings → Extensions → Catalog and network
  access → Allowed internal targets*, or poll it with a site collector.
- **Security module (Wazuh):** `docker compose up -d` generates the enrollment password and restarts the manager
  with it. Agents that are already enrolled keep working and need no change. **New** agents need the password:
  copy the install commands again from the web UI (*Insert enrollment password*); old commands and saved GPO
  startup scripts fail with a clear message until `IRONWATCH_WAZUH_PASSWORD` / `-WazuhPassword` is added.
- Existing Wazuh agents are in no tenant group. Ironwatch still assigns them by host name, but only if exactly one
  tenant has a system with that name; otherwise only administrators see their findings. Run the installer again
  or assign them to the group – see [Connecting systems](docs/en/connecting.md#assigning-older-wazuh-agents-to-a-tenant).
- Restrict port `1515` to the networks of your servers (or close it once all are enrolled).

## [0.1.16] - 2026-11-24

### Added

- **Services overview:** a new page *Services* lists the services of all systems (systemd units, Windows
  services) with their state – problems first, filter and search; the system detail page shows the full list
  instead of only the failed ones, with a clear summary (running · down · not started). Services that may be down
  on a system (e.g. `networking.service` in a Proxmox container) can be **ignored**. New alert rule **Service not
  running** (warning, after 5 minutes).

### Fixed

- Windows services that start on demand ("trigger start", e.g. RemoteRegistry) are no longer reported as stopped:
  an automatic service counts as down only if it normally runs.

## [0.1.15] - 2026-11-24

### Security

Results of an independent security review (report: `docs/security-review.md`, German).

- **Site collectors can no longer write metrics into other tenants.** Metric and label names in extension results
  are now validated; a compromised collector could inject series with any `tenant` label.
- **Login throttling can no longer be bypassed with `X-Forwarded-For`.** The gateway determines the client address
  from trusted proxies only (right-most untrusted entry) and passes it to the core, which no longer reads
  `X-Forwarded-For`. Failed logins are additionally limited per user name across all addresses (50 in 15 minutes).
  New setting `IRONWATCH_TRUSTED_PROXIES` restricts trust to the reverse proxy's address.
- **Windows installer:** the folder with the agent token is now protected on non-English Windows too (`icacls`
  failed with localized group names, leaving the token readable by local users), and downloads no longer go to a
  shared temp folder.
- Agent profiles limited to host names now require a tenant: host names are reported by the agents and are only
  unique within a tenant.
- Installers refuse request host names that a shell or PowerShell would interpret.
- Extension errors no longer contain the request URL (query strings may hold API keys).
- Cookies are `Secure` automatically when the browser uses HTTPS (`X-Forwarded-Proto`), even without
  `IRONWATCH_COOKIE_SECURE`.
- Gateway: Content-Security-Policy and Permissions-Policy; VictoriaLogs control headers from agents are dropped.
- Containers run with `no-new-privileges`; core and gateway drop all capabilities.
- Go 1.27.4 (GO-2026-6859, GO-2026-6809) and Caddy 2.11.9.
- CI checks for known vulnerabilities: govulncheck, npm audit, Trivy.

### Upgrade notes

- **Windows servers:** run the installer again so the token folder gets the corrected permissions; renew the agent
  token of tenants whose Windows servers have other interactive users.
- Check *Settings → Agents* for profiles **without tenant but with host names**; they keep working, but must get a
  tenant before they can be saved again.
- Behind a reverse proxy: set `IRONWATCH_TRUSTED_PROXIES` to its address (recommended).

## [0.1.14] - 2026-11-24

### Added

- **Agents keep running when Ironwatch is unreachable** (#10): the configuration is fetched every minute by a
  systemd timer (Linux), a scheduled task (Windows) or a side container (site collector) and kept on disk, so
  agents and collectors start and run with the last configuration during maintenance or outages. Metrics are
  buffered on disk for up to 8 hours, logs for up to 3 days (journal, files and event logs continue from their
  position), and are delivered afterwards.

- **Detected – monitor with one click:** agents report the services on their system (Docker, PostgreSQL,
  MySQL/MariaDB, SQL Server, IIS, nginx/Apache logs). *Settings → Agents* and the system's detail page offer to
  monitor them with one click; for databases Ironwatch shows the one command that grants read access (PostgreSQL on
  Linux without a password).

### Fixed

- Security events no longer include Wazuh's alerts about vulnerable packages: they flooded the list, the counts and
  the *Security event* alarm with one entry per CVE and package, although they are shown under *Vulnerabilities*
  and covered by the *Exploited vulnerability* rule.

### Upgrade notes

- Agents and site collectors installed before 0.1.14 still need Ironwatch at start. Run their install command once
  more to switch them over; the system keeps its identity and data. Agents that are not reinstalled keep working
  as before.

## [0.1.13] - 2026-11-24

### Added

- **Log processing** (#9): rules under *Settings → Log processing* that agents and collectors apply before
  sending a log line – **masking** of e-mail addresses, IPv4/IPv6 addresses, IBANs, passwords/tokens or a custom
  pattern (placeholder or pseudonym, GDPR) and **field extraction** (regular expression with named groups or
  key=value) for searching and filtering in the log explorer. Scope by tenant, system and source; *Test* shows
  before/after on sample lines or the latest lines in scope. Delivered with the central agent configuration within
  a minute; no reinstallation.

### Fixed

- Security events no longer send an all-clear ten minutes after they happened: the alert closes silently once the
  event leaves its window. Exploited vulnerabilities and end of support resolve only after 30 minutes without
  them, so a short gap in Wazuh's scan results no longer sends "resolved" and a new alert a minute later.

## [0.1.12] - 2026-11-23

### Added

- **Escalation** of unacknowledged alerts (#7): a notification channel can be notified only after an alert has
  been active and unacknowledged for N minutes (e.g. on-call phone after 15 minutes, team lead after an hour);
  acknowledging stops further steps. Optional **on-call hours** per channel (weekdays, from–to, also across
  midnight). *Alerts* shows administrators which channels were notified.
- **Log rules** (#8): alerts from log content – a log search (search text, systems, sources, tenants, levels) with
  at least N matches within a window raises an alert per system; the notification contains the latest matching
  lines. *Test with current logs* shows the matches per system before saving; the log explorer turns a search
  into a rule with *As alert rule*.

### Changed

- Reminders for unacknowledged alerts are counted per channel, and the all-clear only goes to channels that were
  notified about the alert.

## [0.1.11] - 2026-11-23

### Added

- **End of support** (security module, threat intelligence): operating systems and software that no longer get
  security updates or will not within 180 days, from the system inventory and the lifecycle data of
  endoflife.date – Linux distributions, Windows by version and edition, Windows Server, macOS, Windows software
  (.NET, Python, Node.js, SQL Server, Office, …) and vendor packages on Linux (Docker, Proxmox, Elastic, …).
  Security page: card *End of support* and tile *Out of vendor support*; a system's detail page lists its
  releases. Downloaded daily as one complete file; mirror via `IRONWATCH_EOL_URL`.
- Alert rule **Out of vendor support**: warning when less than 30 days (adjustable) are left or support has ended.

### Changed

- Vulnerability list: the column *Fix (Debian)* is now **Fix** and covers all platforms – Ubuntu, the RHEL family,
  SUSE, Alpine, Windows and Windows programs show the version to update to (or *no fix* / *unclear*) from the
  condition in Wazuh's vulnerability data; Debian keeps the more detailed state of the Debian security tracker.
- Vulnerability list: long package lists are shortened to the first package with *+N more* to expand.

## [0.1.10] - 2026-11-23

### Added

- Vulnerability list: column **Fix (Debian)** – for Debian systems, whether the Debian security tracker lists a
  fixed version for the system's release (*fix available* with version, *no fix* with Debian's reason such as
  *postponed*, *not affected*, *unclear*). Part of threat intelligence: the complete tracker data is downloaded
  daily; mirror via `IRONWATCH_DEBIAN_TRACKER_URL`.

## [0.1.9] - 2026-11-23

### Added

- **Threat intelligence** for the security module: vulnerabilities from CISA's catalogue of known exploited
  vulnerabilities are marked **KEV** (and **Ransomware**), every CVE shows its **EPSS** exploit probability, and
  the list is sorted by priority (KEV, then EPSS, then severity) with a filter *actively exploited only*. The
  Security page has a tile with exploited CVEs and affected systems, a system's detail page lists its exploited
  CVEs. Downloaded daily as complete public lists (no data about your systems leaves Ironwatch); can be switched
  off under *Settings → Integrations*; mirrors via `IRONWATCH_KEV_URL` / `IRONWATCH_EPSS_URL`.
- Alert rule **Exploited vulnerability**: a system has a CVE from the KEV catalogue.

## [0.1.8] - 2026-11-23

### Added

- **Security** page (security module): security events by level with the most frequent rules, Wazuh agents with
  vulnerabilities and events per system, vulnerabilities by CVE (severity, CVSS, packages, systems, advisory
  link) and the event list with log line and MITRE ATT&CK – limited to the user's tenants. The detail page of a
  system shows its agent, vulnerabilities and recent events.
- Alert rule **Security event**: Wazuh events from level 12 on (adjustable 7–16) through the notification
  channels.

## [0.1.7] - 2026-11-23

### Added

- Overview: **system status** as traffic lights – one light per system, grouped by tenant and site, red for
  unreachable systems and critical alerts, amber for warnings, blue for maintenance; filter *Problems only*.

## [0.1.6] - 2026-11-23

### Fixed

- Security module: the Wazuh manager could not write vulnerabilities and inventory (packages, ports,
  processes, services, users …) to the indexer – the certificate paths in its configuration did not exist, so
  the vulnerability and inventory views of the Wazuh dashboard stayed empty. Alerts were not affected.

## [0.1.5] - 2026-11-23

### Changed

- Wazuh 4.14.10 (manager, indexer, dashboard and the agents installed by Ironwatch). Existing agents keep
  working; running the installer again updates them.

### Fixed

- CPU usage of Linux servers in containers (LXC, e.g. on Proxmox) showed the host's usage. The installer now
  detects containers and Ironwatch measures the container's own CPU time (root cgroup). Run the installer again
  on containers installed before.

## [0.1.4] - 2026-11-23

### Added

- Extension package **MediaWiki**: availability, response time, version, articles, edits, active users and the
  job queue via the action API (no wiki login needed), with alerts for an unreachable API, read-only mode and a
  growing job queue.
- The Wazuh dashboard can run under a path of a reverse proxy, e.g. `https://example.com/wazuh/`
  (`WAZUH_DASHBOARD_BASE_PATH`).

### Fixed

- Log severity: a level word inside a name or path (`libgpg-error-l10n`, `error_log`, `/error-page`) is no
  longer taken as the line's severity – dpkg logs, for example, showed up as errors.
- Agents read log files that appear for the first time from their end; before, the whole existing content of a
  file was imported with the current date (old errors looked new right after installing an agent).
- Docker module on the Ironwatch host itself: the logs of Ironwatch's own containers were stored twice.
- Extensions: optional basic-auth credentials that are left empty are no longer sent as an empty login.
- Linux agent: when Ironwatch was not reachable while the server booted (e.g. Ironwatch on the same host),
  Alloy gave up after five attempts and stayed stopped. It now keeps retrying every 15 seconds
  (systemd drop-in `/etc/systemd/system/alloy.service.d/ironwatch.conf`; run the installer again on existing
  servers).

## [0.1.3] - 2026-11-23

### Fixed

- Linux installer: Alloy could not be installed because the Grafana repository names its packages
  `1.20.1-1`; the installer now picks the package revision of the pinned version.
- Linux installer on Debian 13: the Wazuh agent was not installed because apt could not read the repository
  key (created with a restrictive umask).

### Added

- Extension package **VMware vSphere**: ESXi hosts, VMs and datastores of a vCenter or a standalone ESXi host –
  connection and power state, CPU, memory, datastore usage – with alerts (host disconnected, VM powered off that
  was on, datastore almost full or inaccessible, exporter cannot log in) and a dashboard of all VMs. It reads the
  Prometheus exporter [govc_exporter](https://github.com/Intrinsec/govc_exporter) 1.2.0, which runs with a
  read-only vCenter user as the optional compose profile `vsphere` or next to a site collector.

## [0.1.2] - 2026-11-23

### Added

- Agent module **Docker containers** (Linux): state, CPU, memory, network and logs of all containers on the
  server's detail page, and the alert rule "Container no longer running". The agent needs access to Docker
  (`IRONWATCH_DOCKER=1` when installing).
- Extension package **Proxmox VE**: nodes, VMs, LXC containers and storage of a host or cluster via an API
  token, with alerts (node offline, guest stopped, storage full) and a dashboard of all guests.

## [0.1.1] - 2026-11-21

### Added

- Ironwatch can run under a path of a reverse proxy, e.g. `https://example.com/ironwatch/`
  (`IRONWATCH_BASE_PATH`); install commands, single sign-on and cookies follow the path.

## [0.1.0] - 2026-11-20

First published release. Container images: `ghcr.io/marcwoge/ironwatch-core` and
`ghcr.io/marcwoge/ironwatch-gateway` (linux/amd64, linux/arm64).

### Added

- Servers (Windows Server, Debian/Ubuntu) via Grafana Alloy with one-line install commands and central,
  profile-based configuration; IIS, SQL Server, MySQL/MariaDB, PostgreSQL and log files.
- Network devices via SNMP v2c/v3 and syslog; HTTP(S), TCP and ping checks with TLS certificate expiry;
  site collectors for networks that the platform cannot reach directly.
- Overview, system detail pages, log explorer, checks view and disk-full forecast.
- Alerting by e-mail, Telegram, push (bundled ntfy) and webhook with thresholds, delays, reminders,
  acknowledgement and maintenance windows; external watchdog for the platform itself.
- Extensions: devices and services described in one YAML file (FRITZ!Box, Elasticsearch, Kibana,
  Prometheus endpoints, …) with forms, charts, dashboards and alert rules.
- Optional Wazuh security module.
- Sign-in with local accounts and two-factor authentication (TOTP, recovery codes, optional policy),
  single sign-on via OpenID Connect and LDAP / Active Directory with group-to-role/tenant mapping.
- Multi-tenancy, white-label branding, English and German UI, audit log.
- Versioned releases: published multi-arch images, deploy bundle, this changelog; the version is shown in
  the footer of the web UI.

### Fixed (since 0.1.0-rc.1)

- Container logs of the stack were stored two to four times (one copy per published port of a container).
- JSON log lines (gateway, core, Wazuh dashboard, Windows event log) were stored with the placeholder
  "missing _msg field" instead of their message; entries stored before the update are shown with their message too.
- After a restart of the existing container (host reboot, `docker restart`), the Wazuh manager's start script
  stopped early with "Error executing command: 'cp -ar …/multigroups…'" and did not apply its configuration.

### Upgrade notes

- **Installations from a git checkout before 0.1.0** built their images locally. `deploy/docker-compose.yml`
  now runs the published images of its release: `git fetch --tags && git checkout v0.1.0`, then
  `docker compose pull && docker compose up -d` – all data volumes are kept. If your `.env` sets
  `IRONWATCH_VERSION` (formerly only a build label), remove it: it would now select the images. To keep
  building from source, use `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`.

[Unreleased]: https://github.com/marcwoge/infrastructure-monitoring/compare/v0.1.40...HEAD
[0.1.40]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.40
[0.1.39]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.39
[0.1.38]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.38
[0.1.37]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.37
[0.1.36]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.36
[0.1.35]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.35
[0.1.34]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.34
[0.1.33]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.33
[0.1.32]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.32
[0.1.31]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.31
[0.1.30]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.30
[0.1.29]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.29
[0.1.28]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.28
[0.1.27]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.27
[0.1.26]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.26
[0.1.25]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.25
[0.1.24]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.24
[0.1.23]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.23
[0.1.22]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.22
[0.1.21]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.21
[0.1.20]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.20
[0.1.19]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.19
[0.1.18]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.18
[0.1.17]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.17
[0.1.16]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.16
[0.1.15]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.15
[0.1.14]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.14
[0.1.13]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.13
[0.1.12]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.12
[0.1.11]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.11
[0.1.10]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.10
[0.1.9]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.9
[0.1.8]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.8
[0.1.7]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.7
[0.1.6]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.6
[0.1.5]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.5
[0.1.4]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.4
[0.1.3]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.3
[0.1.2]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.2
[0.1.1]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.1
[0.1.0]: https://github.com/marcwoge/infrastructure-monitoring/releases/tag/v0.1.0
