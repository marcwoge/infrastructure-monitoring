# Roadmap und Stand

Abgleich von [PLAN.md](PLAN.md) (Konzept und Phasen) mit dem, was umgesetzt ist. Stand: 24.11.2026, Version 0.1.14
(im Einsatz in einer produktiven Testumgebung).

✅ erledigt · 🟡 teilweise · ⬜ offen · Issues in Klammern

## Überblick

| Phase | Ziel laut Plan | Stand |
|---|---|---|
| 0 – PoC | Architektur bestätigt | ✅ abgeschlossen |
| 1 – MVP Monitoring | ersetzt Basis-Monitoring | ✅ Funktionen fertig · ⬜ Feldtest (#5) und Lasttest (#40) offen |
| 2 – Logs & Komfort | ersetzt Log-Tools | 🟡 Kern fertig (Logs, Log-Alarme, Verarbeitung, Eskalation, Offline-Agenten, Pakete mit SNMP/Syslog) · offen: Hersteller-Pakete, Backup, Dashboards, LLM |
| 3 – Software & Schwachstellen | Patch-/Schwachstellenlage auf einen Blick | 🟡 Inventar, Support-Ende, CVE/KEV/EPSS, Wazuh im UI fertig · offen: Trivy, Berichte/SLA, Tickets |
| 4 – Netzwerk-Security | Security-Center komplett | ⬜ nicht begonnen |
| 5 – Ausbau | Produktreife | ⬜ nicht begonnen (Grundlagen wie Mandanten und White-Label sind da) |
| Gebäudetechnik / OT | USV, Netzersatz, Sensoren, Firmware | ⬜ geplant (#61–#69) |

**Kurz gesagt:** Monitoring, Alarmierung, Logs und die Schwachstellen-Sicht sind weit – auf dem Stand eines
einsetzbaren Produkts. Noch dünn sind die Breite der Geräte-/Hersteller-Anbindungen, Berichte, Netzwerk-Security und
alles rund um KI. Für den Produktiveinsatz fehlen vor allem Nachweise: Feldtest, Lasttest, Sicherheitsprüfung.

## Phase 0 und 1 – Basis-Monitoring

| Bereich | Stand |
|---|---|
| Core, mandantenfähiges Datenmodell, Docker Compose, Releases mit Images und Upgrade-Hinweisen | ✅ (#38, #39) |
| Anmeldung: lokal, 2FA, OIDC (Entra ID, Keycloak), LDAP/AD | ✅ (#1, #2, #3) |
| Agenten mit Einzeiler (Linux, Windows, GPO), zentrale Konfiguration, Standort-Collectoren | ✅ |
| Metriken, Dienste, Datenbanken, IIS, Docker, Prometheus-Endpunkte | ✅ |
| Webserver Apache/nginx: Status (mod_status, stub_status über Exporter), Zugriffsstatistik aus Access-Logs, 5xx-Alarm | ✅ (#50) |
| Web-/Port-/Ping-Checks, Zertifikatsablauf, SNMP (generisch und einige Hersteller-Module) | ✅ |
| Alarm-Engine, E-Mail, Telegram, Push (ntfy), Webhook, Wartungsfenster | ✅ (#6) |
| Watchdog auf zweitem Rechner, Plattform-Selbstüberwachung | ✅ (#4) |
| Dashboard mit Ampel je System und Standort | ✅ (#58) |
| DE/EN, White-Label, Audit-Log | ✅ |
| Feldtest auf echten Servern (Debian, Ubuntu, Windows Server) | 🟡 Debian/Proxmox läuft in einer produktiven Testumgebung · Windows/Ubuntu offen (#5) |
| Lasttest mit 100 Systemen, Größenempfehlung | ⬜ (#40) |
| Telegram-Buttons „Bestätigen / Stummschalten“, Bündelung (Digest) | 🟡 Tagesübersicht je Kanal fertig (0.1.18) · Vorfälle: eine Nachricht je Vorfall statt Einzelmeldungen · offen: Telegram-Buttons |
| Domain-Ablauf, DNS-Checks | ⬜ kein Issue |

## Phase 2 – Logs und Komfort

| Bereich | Stand |
|---|---|
| Log-Erfassung (Journal, Dateien, Eventlog, Syslog, Docker) und Log-Explorer | ✅ |
| Log-Alarme | ✅ (#8) |
| Log-Verarbeitung: Maskierung (DSGVO), Felder | ✅ (#9) |
| Eskalation und Bereitschaftszeiten | ✅ (#7) |
| Erweiterungs-Pakete, Katalog, Ausführung auf Collectoren | ✅ (#11) · Pakete: FRITZ!Box, Proxmox, vSphere, Elasticsearch, Kibana, MediaWiki, USV (UPS-MIB), APC-USV, Synology, TrueNAS, OPNsense, pfSense, UniFi Network |
| Agenten/Collectoren laufen ohne Ironwatch weiter, Puffer | ✅ (#10) |
| Erkennung von Diensten, Überwachen mit einem Klick | ✅ (Plan 4.1 „Auto-Discovery“) |
| SNMP-Abfragen und Syslog-Regeln in Paketen | ✅ (#13) – SNMP v1/v2c/v3 mit Tabellen, Syslog-Regeln auf den Collectoren |
| Hersteller-Pakete Firewalls, Switches, NAS | 🟡 NAS und Firewalls fertig (#49: Synology, TrueNAS; #48: OPNsense, pfSense) · UniFi Network (#47) · offen: Switches (#12, #41) |
| Backup-Überwachung (Veeam, Windows Server Backup, restic) | ⬜ (#16, #45, #46) |
| Eigene Dashboards | ⬜ (#17) |
| LLM v1 (Berichte, Zusammenfassungen) | ⬜ (#15) |
| Signaturen und Update-Hinweise für Pakete | ⬜ (#14) |
| Syslog unbekannter Absender einem Mandanten zuordnen | ⬜ (#42) |
| Konfiguration als Code, Vorlagen-Bibliothek („Domain Controller“ anklicken), Runbooks, CMDB light, PWA | ⬜ kein Issue |
| Aufbewahrung je Mandant | ⬜ kein Issue (heute global) |

## Phase 3 – Software und Schwachstellen

| Bereich | Stand |
|---|---|
| Software-Inventar, Support-Ende (endoflife.date) | ✅ (#18) |
| Schwachstellen mit KEV/EPSS, Fix-Status für alle Plattformen | ✅ (#19) |
| Security-Seite: Wazuh-Ereignisse, Agenten, Schwachstellen | ✅ (#20) |
| Container-Images scannen (Trivy) | ⬜ (#21) |
| Berichte und SLA (PDF, E-Mail) | ⬜ (#22) |
| Ticket-Anbindung | ⬜ (#23) |
| Kapazitätsprognosen („voll in X Tagen“) | ⬜ kein Issue |

## Phase 4 – Netzwerk-Security (nicht begonnen)

Heute sieht Ironwatch nur, was auf den Servern passiert (Wazuh) und was Geräte per SNMP/Syslog melden. Was *im Netz*
passiert, ist noch blind.

| Bereich | Stand |
|---|---|
| Netzwerk-IDS: Suricata-Sensoren an Mirror-Port/TAP je Segment | ⬜ (#24) |
| Datenflüsse: NetFlow/sFlow/IPFIX (wer spricht mit wem, wie viel) | ⬜ (#25) |
| Netz-Discovery: neue, unbekannte Geräte im Kundennetz erkennen | ⬜ (#26) |
| Honeypots: OpenCanary mit Fake-Diensten (SMB, RDP, SSH, HTTP, MSSQL) – jeder Zugriff ist ein hochwertiger Alarm | ⬜ (#27) |
| Netzbasierte Schwachstellen-Scans (Greenbone/OpenVAS), Angriffsfläche von außen | ⬜ (#28) |
| Security-Score je System und Mandant, Compliance-Sicht (NIS2, ISO 27001, BSI) | ⬜ (#29) |

Vorhandene Grundlage: Standort-Collectoren laufen schon in den Kundennetzen und können Sensoren wie Suricata oder
OpenCanary mitbringen; die Alarmierung samt Eskalation steht.

## Phase 5 – Ausbau (nicht begonnen)

| Bereich | Stand |
|---|---|
| Kundenportal und öffentliche Statusseite je Mandant | ⬜ (#30) · Grundlage: Mandantentrennung und White-Label sind da |
| Eigene App für Push (als weiterer Benachrichtigungskanal) | ⬜ (#31) · heute: ntfy-App |
| Aktionen/Auto-Remediation (manuell → Freigabe → automatisch) | ⬜ (#32) |
| Interaktives LLM auf GPU-Server (Fragen in natürlicher Sprache) | ⬜ (#33) |
| Cloud: Microsoft 365, Azure, AWS | ⬜ (#34) |
| Topologie-/Abhängigkeitskarte | ⬜ (#35) |
| Weitere Sprachen | ⬜ (#36) |

## Bewertung und Korrelation (Plan 4.2, ohne Phase)

| Bereich | Stand |
|---|---|
| Score je Vorfall, Abhängigkeiten und Folgefehler, Korrelation, Baselines | 🟡 Folgefehler-Unterdrückung fertig (Proxmox, vSphere, Standort-Collector, manuell) · Baselines fertig (CPU, RAM, Platten-I/O, Netzwerk, Check-Antwortzeit je System und Uhrzeit) · Vorfälle fertig (Bündelung gleicher Ursache je System/Standort im Zeitfenster, eine Nachricht je Vorfall, gebündelte Updates, eine Entwarnung) · offen: Score, Baseline für Log-Fehlerrate |

## Gebäudetechnik und Hardware (neu)

Plan in #61: Modbus TCP (#62), USV und Netzersatzanlagen (#63, #57), Firmware-Bestand und -Schwachstellen (#64),
Raumsensoren (#65), PDUs (#66), Server-Hardware per BMC (#67), Festplatten/RAID (#68), BACnet/MQTT (#69).

## Querschnitt

| Bereich | Stand |
|---|---|
| Sicherheitsprüfung und Härtung (Bedrohungsmodell, CI-Scans, Container-Härtung) | 🟡 läuft gerade in eigener Sitzung |
| Dokumentation DE/EN inkl. Komplettaufbau | ✅ |
| CLA juristisch prüfen, Open-Source-Veröffentlichung | ⬜ (#37) |
| Frontend-Bundle aufteilen | ⬜ (#43) |

## Vorschlag für die Reihenfolge

1. **Produktionsreife absichern:** Sicherheitsprüfung abschließen,
   Feldtest Windows/Ubuntu (#5), Lasttest (#40).
2. **Breite bei Geräten:** Auf SNMP/Syslog in Paketen (#13, fertig) aufbauend Firewalls/Switches (#12,
   #47, #48; NAS #49 fertig), weitere USV-Hersteller und Netzersatz (#62, #63; UPS-MIB und APC sind da), Backup (#16). Das ist der größte Hebel für „alles in einem Tool“.
3. **Bedienung im Alltag:** Folgefehler-Unterdrückung und Tagesübersicht sind fertig (0.1.18/0.1.19); Telegram-Buttons, eigene
   Dashboards (#17), Berichte/SLA (#22).
4. **Danach:** LLM v1 (#15), Firmware-Schwachstellen (#64), Phase 4.
