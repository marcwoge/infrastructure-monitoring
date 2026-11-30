# Ironwatch extensions

Ready-made extension packages. Install them in Ironwatch under *Settings → Extensions → Catalog*
or upload the `.yaml` file there.

| Package | Connects | Polls |
|---|---|---|
| [apc-environment.yaml](apc-environment.yaml) | APC / Schneider Electric probes and dry contacts on the universal I/O ports of network management cards | SNMP (PowerNet-MIB): temperature, humidity, contacts (water, door, smoke), sensor connection |
| [apc-rpdu.yaml](apc-rpdu.yaml) | APC / Schneider Electric metered and switched rack PDUs (rPDU2) | SNMP (PowerNet-MIB, read-only): power, energy, current per phase, bank and outlet, breaker headroom, outlet states, temperature, humidity, door, smoke and leak sensors |
| [apc-ups.yaml](apc-ups.yaml) | APC / Schneider Electric UPS with a network management card | SNMP (PowerNet-MIB, read-only) and syslog: on battery, bypass, charge, runtime, battery temperature and replacement, self-test result, date and schedule, load |
| [avm-fritzbox.yaml](avm-fritzbox.yaml) | AVM FRITZ!Box routers | TR-064 (port 49000): model, firmware, internet connection, public IP, DSL sync/noise margin, traffic, Wi-Fi clients, known devices |
| [bacnet-cooling.yaml](bacnet-cooling.yaml) | Precision cooling units (CRAC/CRAH, in-row coolers) with BACnet/IP | BACnet/IP (UDP 47808, read-only): supply/return air temperature, setpoints, humidity, compressor, common alarm, filter change, controller state – objects configurable per unit |
| [dse-genset.yaml](dse-genset.yaml) | Deep Sea Electronics generator controllers (GenComm) over Modbus TCP or a gateway | Modbus TCP (port 502, read-only): control mode (not in AUTO), shutdown/trip/warning alarms, fuel, starter battery, engine speed, coolant, oil pressure, generator and mains voltage, power, run hours, starts, maintenance, test run overdue |
| [eastron-sdm630.yaml](eastron-sdm630.yaml) | Eastron SDM630 three-phase energy meters behind a Modbus TCP gateway | Modbus TCP (port 502, read-only): voltage, current, power and power factor per phase, total power, frequency, imported/exported/total energy |
| [eaton-epdu.yaml](eaton-epdu.yaml) | Eaton ePDU G3/G4 rack PDUs | SNMP (EATON-EPDU-MIB, read-only): voltage, current, rated current and load per phase, power, energy, breaker groups (load, state), outlet states, current, power and energy per outlet |
| [eaton-ups.yaml](eaton-ups.yaml) | Eaton / Powerware UPS with a network card | SNMP (XUPS-MIB, read-only): power source (battery, bypass), charge, runtime, battery failure/aged, battery test, load, phase values, alarms |
| [elasticsearch.yaml](elasticsearch.yaml) | Elasticsearch / OpenSearch clusters | REST API: cluster health, nodes, shards, JVM heap, disk, CPU |
| [entity-sensor.yaml](entity-sensor.yaml) | Room sensor boxes, gateways and other devices with the standard ENTITY-SENSOR-MIB | SNMP (RFC 3433): temperature, humidity, airflow and contact sensors (water, door, smoke), sensor state |
| [gitea.yaml](gitea.yaml) | Gitea and Forgejo | health check (database, cache), version, Actions runners offline/busy (token with read:admin), users and repositories from the metrics endpoint |
| [gitlab.yaml](gitlab.yaml) | GitLab (self-managed) | readiness (database, Redis, Gitaly), version and available patch releases, runners offline, Sidekiq latency and dead jobs (token with read_api) |
| [guacamole.yaml](guacamole.yaml) | Apache Guacamole | REST API with user and password: availability, active connections per user and connection, response time |
| [kafka.yaml](kafka.yaml) | Apache Kafka clusters | via [kafka_exporter](https://github.com/danielqsj/kafka_exporter) (Prometheus): brokers, under-replicated and offline partitions, consumer lag per group and topic, consumer groups without members |
| [keycloak.yaml](keycloak.yaml) | Keycloak 25 and later | readiness on the management port, failed logins per realm, brute-force protection off, waiting database connections, version (service account with view-realm) |
| [kibana.yaml](kibana.yaml) | Kibana | status API: availability, response times, requests, heap |
| [mantisbt.yaml](mantisbt.yaml) | Mantis Bug Tracker | operation: web interface shows its login form, REST API accepts the token, response time and unusual slowdowns |
| [mediawiki.yaml](mediawiki.yaml) | MediaWiki | action API (no login): version, articles, edits, users, job queue, response time |
| [mqtt-sensors.yaml](mqtt-sensors.yaml) | Temperature/humidity sensors publishing JSON over MQTT (e.g. Zigbee2MQTT) | MQTT subscription (subscribe-only, TLS optional): temperature, humidity, pressure, battery, link quality per topic, stale sensors |
| [nextcloud.yaml](nextcloud.yaml) | Nextcloud | status.php and serverinfo API (token or administrator app password): maintenance mode, pending database upgrade, version and app updates, free space, files, active users, PHP OPcache and APCu, database size |
| [nut-ups.yaml](nut-ups.yaml) | UPS devices on a Network UPS Tools server (also USB) | NUT protocol (port 3493, read-only): on battery, low battery, replace battery, charge, runtime, load, input and output voltage |
| [opnsense.yaml](opnsense.yaml) | OPNsense firewalls | REST API with API key and secret: gateways (down, latency, loss), services, updates, CPU, memory, disk, state table, CARP, IPsec/WireGuard/OpenVPN, interface links and errors |
| [pfsense.yaml](pfsense.yaml) | pfSense firewalls | SNMP (built-in daemon): packet filter running, state table, CPU, file systems, uptime, interface links and errors |
| [power-room.yaml](power-room.yaml) | – (dashboard only) | dashboard *Power & room* over the sensor, PDU and UPS packages: temperature per site, contacts, PDU load, power, energy per tenant |
| [power-supply.yaml](power-supply.yaml) | – (dashboard only) | dashboard *Power supply* over the UPS and generator packages: UPS on battery/bypass, runtime, generators not in AUTO, fuel, last engine run |
| [proxmox-backup-server.yaml](proxmox-backup-server.yaml) | Proxmox Backup Server | API token (role Audit): datastore usage and forecast, failed backups, age of the last backup per group, GC/verify/sync/prune jobs, certificate |
| [proxmox-ve.yaml](proxmox-ve.yaml) | Proxmox VE hosts and clusters | API token: nodes, VMs, LXC containers, storage, guests without backup |
| [rabbitmq.yaml](rabbitmq.yaml) | RabbitMQ clusters | management API with a monitoring user: memory and disk alarms, nodes not running, network partitions, file descriptors, ready/unacknowledged messages per queue, queues without consumers |
| [redfish-bmc.yaml](redfish-bmc.yaml) | Server hardware via the BMC (Dell iDRAC, HPE iLO, Lenovo XCC, Supermicro, Fujitsu iRMC, OpenBMC) | Redfish API with a read-only BMC user: health and power state, power supplies and redundancy, fans, temperatures with the BMC's thresholds, RAID controllers, drives, volumes, memory, BIOS and BMC firmware |
| [snipe-it.yaml](snipe-it.yaml) | Snipe-IT asset management | REST API with a personal access token: assets by state, audits due/overdue, licenses with seats and expiry, expiring warranties |
| [step-ca.yaml](step-ca.yaml) | smallstep step-ca | HTTPS API (no login): health, version, provisioners, response time |
| [unifi-network.yaml](unifi-network.yaml) | UniFi Network (UniFi OS consoles) | official Network API with an API key: devices offline/disconnected/stuck, firmware updates, clients, WAN and internet status, ISP, gateway uptime, CPU and memory |
| [ups-mib.yaml](ups-mib.yaml) | UPS devices with the standard UPS-MIB (Riello, Socomec, Generex, Eaton and others) | SNMP (RFC 1628, read-only): on battery, bypass, charge, runtime, battery temperature, phase values, self-test result, alarms (battery bad, overload, …) |
| [veeam-backup.yaml](veeam-backup.yaml) | Veeam Backup & Replication 12/13 | REST API (port 9419) with user and password: failed jobs and jobs with warnings, age of the last successful run per job, repository usage, offline and forecast, proxies, license |
| [vmware-vsphere.yaml](vmware-vsphere.yaml) | VMware vCenter and ESXi | via [govc_exporter](https://github.com/Intrinsec/govc_exporter) (Prometheus): ESXi hosts, VMs, datastores – connection and power state, CPU, memory, datastore usage |

**Write your own:** the format is described in [docs/en/extensions.md](../docs/en/extensions.md)
([Deutsch](../docs/de/extensions.md)). Contributions are welcome – add the file and an entry in
[index.json](index.json) with the file's `sha256`, then run the backend tests (they validate every package and
its checksum; `IRONWATCH_UPDATE_CATALOG=1 go test -count=1 -p 1 ./internal/extensions ./internal/catalog` in
`backend/` updates the sums and the copy built into Ironwatch).

---

**Deutsch:** Fertige Erweiterungspakete. In Ironwatch unter *Einstellungen → Erweiterungen → Katalog*
installieren oder die `.yaml`-Datei dort hochladen. Eigene Pakete: siehe [docs/de/extensions.md](../docs/de/extensions.md).
