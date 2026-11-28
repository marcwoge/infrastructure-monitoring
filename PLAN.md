# Universelles Monitoring & Security – Konzept und Projektplan

> Arbeitstitel: **Ironwatch** (Platzhalter, wegen White-Label ohnehin austauschbar)
> Stand: 15.10.2026 · Status: Grundsatzentscheidungen getroffen (Kap. 12)

---

## 1. Zielbild in einem Satz

Eine selbst gehostete, containerbasierte Plattform, die **Maschinen, Software, Logs und Sicherheit** von On-Premise-, Hybrid- und Cloud-Systemen (Windows, Debian/Ubuntu) überwacht, Störungen **bewertet**, über **Mail, Telegram und Push** alarmiert, **Softwarestände und Updates** verfolgt, einen **lokalen LLM** für Analyse nutzt und alles in **einer white-label-fähigen, mehrsprachigen Weboberfläche** zusammenführt – plus einem **unabhängigen Watchdog**, der den Totalausfall erkennt.

**Grundsatz:** Wir bauen nicht die Messmaschinen neu, sondern die **Klammer**: Datenmodell, Konfiguration per Web-UI, Bewertung, Alarmierung, Dashboard, White-Label, i18n. Unter der Haube arbeiten bewährte Open-Source-Engines.

---

## 2. Open-Source-Bausteine


| Funktion | Kandidaten | Lizenz | Empfehlung |
|---|---|---|---|
| **Metriken (Speicher/Abfrage)** | Prometheus, **VictoriaMetrics** | Apache 2.0 / Apache 2.0 | **VictoriaMetrics** – sparsam, schnell, PromQL-kompatibel |
| **Agent Metriken + Logs** | **Grafana Alloy** (OpenTelemetry), Telegraf | Apache 2.0 / MIT | **Alloy** – ein Agent für Windows + Linux, Metriken + Logs, OTel-Standard |
| **Logs** | **VictoriaLogs**, Loki, OpenSearch | Apache 2.0 / AGPLv3 / Apache 2.0 | **VictoriaLogs** – leicht, flexible Abfragesprache (LogsQL) |
| **Verfügbarkeit / Synthetik** | Blackbox Exporter, Gatus, Uptime Kuma | Apache 2.0 / Apache 2.0 / MIT | **Blackbox Exporter** (fügt sich in Metrik-Stack) + eigene Check-Definition in der UI |
| **Alarm-Routing** | Alertmanager | Apache 2.0 | **Eigene Alarm-Engine** + vmalert als Regel-Auswerter |
| **Benachrichtigungskanäle** | **Apprise**, ntfy, Gotify | BSD / Apache 2.0+GPLv2 / MIT | **Apprise** (100+ Kanäle inkl. Mail, Telegram) + **ntfy** self-hosted für Push |
| **Host-Security / SIEM / XDR** | **Wazuh**, Security Onion, OSSEC | GPLv2 / div. / GPLv2 | **Wazuh** – FIM, Rootkit-, Konfig- und Schwachstellenprüfung, Inventar, MITRE-Mapping |
| **Netzwerk-IDS** | **Suricata**, Zeek, Snort | GPLv2 / BSD / GPLv2 | **Suricata** (Signaturen, EVE-JSON), Zeek optional |
| **Netzwerkfluss / Traffic** | GoFlow2, ntopng Community, pmacct | BSD / GPLv3 / GPLv2 | **GoFlow2** (NetFlow/sFlow/IPFIX → VictoriaLogs/Metrics) |
| **Netzwerk-Discovery** | naabu, masscan, nmap | MIT / AGPL / **NPSL** | **naabu** + eigene Logik. **nmap nicht einbetten** (NPSL verbietet Einbau in kommerzielle Produkte ohne OEM-Lizenz) |
| **Honeypot** | **OpenCanary**, T-Pot, Cowrie | BSD / GPLv3 / BSD | **OpenCanary** als leichter Sensor-Container pro Netzsegment; T-Pot nur für dedizierte Forschung |
| **Schwachstellen-Scan Netzwerk** | **Greenbone/OpenVAS Community**, Nuclei | AGPL/GPL / MIT | **Greenbone** (Netz), **Nuclei** (Web) |
| **Schwachstellen Container/Images** | **Trivy**, Grype | Apache 2.0 | **Trivy** (Images, SBOM, IaC) |
| **Software-Inventar** | Wazuh Syscollector, osquery/Fleet | GPLv2 / Apache 2.0 | **Wazuh Syscollector** (schon vorhanden, kein Zusatz-Agent) |
| **Update-/Versionsquellen** | endoflife.date API, OSV.dev, NVD, CISA KEV, EPSS, GitHub Releases, Diun/What's up Docker | div. | Kombination, siehe Kap. 6 |
| **Intrusion Prevention** | CrowdSec | MIT | Optional (Phase 5) |
| **Lokaler LLM** | **Ollama**, vLLM, llama.cpp | MIT / Apache 2.0 / MIT | **Ollama** für den Start, vLLM bei viel Last |
| **Identität / SSO** | Keycloak, Authentik | Apache 2.0 / MIT(+EE) | Eingebautes Login + **OIDC/LDAP/AD**; Keycloak optional |
| **Event-Bus** | **NATS**, Redis Streams, Kafka | Apache 2.0 | **NATS** (leicht, JetStream für Persistenz) |
| **Konfig-/Zustandsdatenbank** | **PostgreSQL** | PostgreSQL-Lizenz | **PostgreSQL** |
| **Dashboards Experten** | Grafana OSS | AGPLv3 | Optional intern; **nicht** als Haupt-UI (White-Label nur in Enterprise) |

**Lizenz-Leitplanken für White-Label/Quelloffen:**
- Bausteine **unverändert als eigene Container** zu betreiben ist auch bei AGPL/GPL unproblematisch (keine Vermischung mit unserem Code).
- **Meiden:** Software unter SSPL, NCUL1, BSL oder mit „Commons Clause" sowie das Einbetten von NPSL-Software (nmap).
- Vor Release: Lizenzprüfung aller Images (SBOM via Trivy erzeugt das automatisch).

---

## 3. Architektur

### 3.1 Übersicht

```mermaid
flowchart LR
  subgraph Ziele["Überwachte Systeme (On-Prem / Hybrid / Cloud)"]
    W[Windows-Server<br/>Alloy + Wazuh-Agent]
    L[Debian/Ubuntu<br/>Alloy + Wazuh-Agent]
    S[Software / APIs / Webdienste]
    N[Netzwerk / SNMP-Geräte]
  end

  subgraph Remote["Standort-Collector (optional, pro Kunde/Standort)"]
    C[Collector-Container<br/>puffert, nur ausgehend, mTLS]
    HP[OpenCanary-Honeypot]
    IDS[Suricata-Sensor]
  end

  subgraph Core["Kern-Stack (Docker Compose)"]
    GW[Reverse Proxy<br/>Caddy/Traefik]
    API[Ironwatch-Core<br/>API · Konfiguration · Bewertung · Alarm-Engine]
    UI[Web-UI<br/>Dashboard · White-Label · i18n]
    PG[(PostgreSQL)]
    BUS[[NATS]]
    VM[(VictoriaMetrics)]
    VL[(VictoriaLogs)]
    VMA[vmalert]
    BB[Blackbox-Exporter]
    WZ[Wazuh Manager + Indexer]
    GB[Greenbone-Scanner]
    TR[Trivy]
    UPD[Update-/Versions-Dienst]
    LLM[Ollama<br/>lokales LLM]
    NOTI[Notifier<br/>Apprise + ntfy]
  end

  WD[Watchdog<br/>separater Host/Standort]

  W & L --> C
  W & L -->|direkt, wenn kein Collector| GW
  S & N --> BB
  C --> GW
  HP & IDS --> C
  GW --> API & UI & VM & VL
  VMA --> API
  VM --> VMA
  WZ --> API
  GB & TR & UPD --> API
  API <--> BUS
  API <--> PG
  API <--> LLM
  API --> NOTI
  API -->|Heartbeat| WD
  WD -->|aktive Prüfung| GW
  WD -->|eigener Kanal| Alarm[Mail / Telegram / Push]
  NOTI --> Alarm
```

### 3.2 Die eigenen Komponenten (unser Code)

| Komponente | Aufgabe |
|---|---|
| **Ironwatch-Core** (Backend) | Zentrales Datenmodell, REST/GraphQL-API, Konfiguration aller Engines (erzeugt deren Configs aus der DB), Status-Berechnung, Alarm-Engine, Integrationen, RBAC, Audit-Log |
| **Web-UI** | Dashboard, Drill-down, gesamte Konfiguration, Log-Explorer, Security-Center, Theme/Branding, Sprachen |
| **Enrollment / Agent-Bootstrap** | Ein Befehl (Linux) bzw. ein MSI/PowerShell-Einzeiler (Windows) installiert Alloy + Wazuh-Agent und registriert den Host per Token |
| **Collector** | Leichter Container pro Standort: sammelt lokal, puffert bei Leitungsausfall, verbindet nur **ausgehend** per mTLS (keine offenen Ports beim Kunden/in der Cloud) |
| **Update-/Versions-Dienst** | Abgleich Inventar ↔ Versions-/EOL-/CVE-Quellen (Kap. 6) |
| **LLM-Gateway** | Einziger Zugang zum lokalen Modell, Prompt-Vorlagen, Daten-Maskierung, Protokollierung (Kap. 7) |
| **Watchdog** | Eigenständiger Container, Totalausfall-Erkennung (Kap. 8) |

### 3.3 Einheitliches Datenmodell

```
Mandant ─┬─ Standort ─┬─ Host (Windows/Linux/Gerät/Cloud-Ressource)
         │            │    ├─ Komponenten: CPU, RAM, Disk, Netz, Dienste, Prozesse
         │            │    ├─ Software (Name, Version, Quelle, EOL, CVEs, Update verfügbar)
         │            │    └─ Checks (Metrik-Schwelle, Log-Muster, Dienst, Port, HTTP, Zertifikat …)
         │            └─ Netzwerksegment (IDS-Sensor, Honeypot, Scan-Ziele)
         └─ Business-Service (z. B. „ERP", „Mail") = Gruppe von Hosts/Checks + Abhängigkeiten
```

Alles, was passiert, wird zu einem einheitlichen **Ereignis** (Quelle, Objekt, Schwere, Zeitstempel, Rohdaten-Link) → eine Alarm-Engine, ein Inbox-Konzept, egal ob es von Metriken, Logs, Wazuh, Suricata oder dem Honeypot kommt.

---

## 4. Funktionsumfang

### 4.1 Monitoring (Maschinen & Software)
- **Ressourcen:** CPU, RAM, Disk (inkl. **Prognose „voll in X Tagen"**), Netz, Prozesse, Dienste (systemd / Windows-Dienste), Eventlog/Journal.
- **Software/Applikationen:** fertige Vorlagen (z. B. IIS, nginx, Apache, MSSQL, PostgreSQL, MySQL, Exchange, Docker, Hyper-V, Proxmox, VMware, Veeam/Backup-Jobs), eigene Prozess-/Port-/Log-Checks.
- **Synthetik:** HTTP(S) inkl. Inhalt/Status/Login-Flow, TCP, ICMP, DNS, **TLS-Zertifikatsablauf**, Domain-Ablauf.
- **Netzwerkgeräte:** SNMP (Switches, Firewalls, USV, Drucker).
- **Cloud:** Azure/AWS/M365 per API (Phase 5), Container/Kubernetes.
- **Auto-Discovery:** neue Dienste/Ports auf Hosts werden vorgeschlagen, nicht automatisch scharf geschaltet.
- **Baselines statt nur fester Schwellen:** „ungewöhnlich für diesen Host um diese Uhrzeit".

### 4.2 Bewertung („ist das schlimm?")
Jedes Ereignis bekommt einen **Score**:

```
Score = Basis-Schwere × Kritikalität des Objekts × Business-Service-Gewicht
        × Zeitfaktor (Geschäftszeit) × Bestätigung (mehrere Quellen)
        − Unterdrückung (Wartungsfenster, Folgefehler einer bekannten Ursache)
```

- **Abhängigkeiten / Root-Cause:** Fällt ein Switch oder Hypervisor aus, wird nur er alarmiert, nicht 40 Folgefehler.
- **Deduplizierung & Korrelation:** gleiche Ursache → ein Vorfall.
- **Flapping-Erkennung**, Hysterese.
- **Security-Funde** zusätzlich mit **CVSS + EPSS + CISA-KEV** (tatsächlich ausgenutzt?) priorisiert.
- Optional: LLM-Zusammenfassung „Was ist passiert, was ist wahrscheinlich die Ursache, was tun?".

### 4.3 Alarmierung
- **Kanäle:** E-Mail (eigener SMTP), **Telegram** (Bot, mit Inline-Buttons „Bestätigen / Stummschalten 1h"), **Push** über self-hosted **ntfy** (Android/iOS/Web), Webhooks, optional MS Teams, Slack, SMS-Gateway.
- **Routing-Regeln** in der UI: wer, wann, welcher Kanal, ab welchem Score.
- **Bereitschaftspläne & Eskalation:** nicht bestätigt in 10 Min → nächste Stufe.
- **Wartungsfenster** (einmalig/wiederkehrend), auch per API aus Deployments.
- **Ruhezeiten / Bündelung** (Digest statt 50 Einzelmails).
- **Vorlagen** pro Sprache und pro Marke (White-Label).

> **Entschieden:** Telegram ist Pflichtkanal (Phase 1), ntfy self-hosted für Push (Phase 1), eigene App später (Phase 5).
> Hinweis Push/iOS: ntfy self-hosted funktioniert vollständig intern für Android/Web. Für sofortige iOS-Pushes nutzt ntfy einen Upstream-Server, der **nur eine Abruf-Benachrichtigung ohne Inhalt** weitergibt. Die eigene App wird als weiteres Kanal-Plugin im Notifier angebunden (mit eigenem Branding je Edition).

### 4.4 Logs
- **Erfassung:** Windows Eventlog, journald, Dateien (beliebige Pfade/Globs), Syslog, Docker-Logs, Applikations-Logs.
- **Flexible Abfrage:** Log-Explorer mit LogsQL, Filter-Baukasten, gespeicherte Suchen, Live-Tail, Kontext („5 Zeilen davor/danach"), Korrelation mit Metriken am selben Zeitstrahl.
- **Verarbeitung:** Parsing-Regeln (JSON, Regex, Grok-ähnlich) in der UI, Felder extrahieren, Maskierung sensibler Daten (DSGVO), **Log-basierte Alarme** und Log→Metrik.
- **Natürliche Sprache → Abfrage** über lokales LLM („Zeig mir alle fehlgeschlagenen Logins auf den DCs seit gestern").
- **Aufbewahrung** pro Mandant/Quelle konfigurierbar.

### 4.5 Security
| Bereich | Umsetzung |
|---|---|
| Host-Sicherheit | Wazuh: Datei-Integrität, Rootkit-Erkennung, Konfig-Audit (CIS-Benchmarks), Login-Anomalien, MITRE-ATT&CK-Zuordnung |
| Netzwerküberwachung | Suricata-Sensoren (Mirror-Port/TAP) pro Segment, Fluss-Daten (NetFlow/sFlow), **neue Geräte im Netz** erkennen |
| Honeypot | OpenCanary-Container mit Fake-Diensten (SMB, RDP, SSH, HTTP, MSSQL). **Jeder Zugriff = hochwertiger Alarm**, da es keinen legitimen Grund gibt |
| Schwachstellen | Agentbasiert (Wazuh: installierte Pakete/Hotfixes vs. CVE), netzbasiert (Greenbone, zeitgesteuert), Web (Nuclei), Container (Trivy) |
| Angriffsfläche | Regelmäßiger Port-Scan der eigenen öffentlichen IPs, Abgleich „was sollte offen sein" |
| Security-Score | Pro Host / Mandant: offene kritische CVEs, fehlende Patches, Konfig-Abweichungen, EOL-Software |

### 4.6 Software-Stände & Updates
Siehe Kap. 6.

### 4.7 Dashboard
**Startseite (alles auf einen Blick):**
- Ampel pro **Business-Service** und Standort/Mandant
- Aktive Vorfälle nach Score, mit Dauer und Bearbeiter
- Ressourcen-Hotspots (Top-Auslastung, Prognosen)
- Security-Lage: neue kritische Funde, Honeypot-Treffer, IDS-Alarme
- Update-Lage: ausstehende Patches, EOL-Software, ablaufende Zertifikate
- Verfügbarkeit/SLA der letzten 30 Tage
- Zustand der Plattform selbst (Watchdog, Datenaufnahme, Agenten offline)

**Drill-down:** Kachel → Liste → Objekt (Host/Service) mit Tabs *Übersicht · Metriken · Logs · Software · Security · Alarme · Änderungen · Notizen/Runbook*.

**Weitere Ansichten:** Topologie-/Abhängigkeitskarte, Zeitstrahl, Log-Explorer, Security-Center, Inventar/CMDB, Berichte, TV-/Wandmodus (Kiosk), mobiloptimiert.

---

## 5. White-Label, Mandanten, Mehrsprachigkeit

### 5.1 White-Label
- **Branding-Profil** (in UI pflegbar): Produktname, Logo (hell/dunkel), Favicon, Farben (Design-Tokens), Schriftart, Login-Seite, Impressum/Datenschutz-Links, Support-Kontakt, Mail-Absender & -Vorlagen, Telegram-Bot-Name, Push-Titel, PDF-Berichts-Layout, Domain.
- **Keine fest kodierten Markennamen** im Code – alles läuft über i18n-Schlüssel + Branding-Variablen.
- **Ebenen:** Plattform-Standard → Partner/Marke → Mandant (Kunde sieht ggf. eigenes Logo im Kundenportal).
- **Editionen:** gleicher Code; eine Betreiber-/Partner-Edition = Branding-Profil + ggf. Zusatzmodule. Open-Source-Edition = neutrales Branding.

### 5.2 Mandantenfähigkeit (Empfehlung: von Anfang an im Datenmodell)
- Strikte Trennung von Daten (Mandanten-ID in jeder Tabelle, Tenant-Labels in Metriken/Logs, getrennte Wazuh-Gruppen).
- Rollen: Plattform-Admin, Mandanten-Admin, Techniker, Nur-Lesen, Kunde (Portal).
- Optional: Kunden-Statusseite (öffentlich oder per Login).

### 5.3 Sprachen
- Frontend: i18next mit **ICU MessageFormat** (Plural, Geschlecht, Zahlen-/Datumsformate).
- Backend: Alarmtexte, Mails, Berichte ebenfalls über Sprachschlüssel; Sprache pro Benutzer und pro Empfänger.
- Start: **Deutsch + Englisch**, Struktur für weitere (FR, NL, PL …); Community-Übersetzung über Weblate möglich.
- LLM-Ausgaben in der Sprache des Benutzers.

---

## 6. Software-Stände und Update-Überwachung

```
Inventar (Wazuh Syscollector: Pakete, Windows-Hotfixes, Programme, Docker-Images)
      │
      ├─► Paketquellen:   apt "upgradable" (Debian/Ubuntu), Windows Update/WSUS-Status, winget
      ├─► Upstream:       GitHub/GitLab-Releases, Docker-Registry-Digests (Diun/WUD-Prinzip)
      ├─► Lebenszyklus:   endoflife.date API (OS, Datenbanken, Frameworks …)
      └─► Schwachstellen: OSV.dev, NVD, CISA KEV, EPSS, Distributions-Advisories (DSA/USN)
      │
      ▼
  Bewertung: "Update verfügbar" · "Sicherheitsupdate" · "aktiv ausgenutzt" · "EOL in < 90 Tagen"
      │
      ▼
  Dashboard + Alarm + Wochenbericht  (+ LLM: Changelog-Zusammenfassung, Risiko eines Updates)
```

Zusätzlich sinnvoll:
- **Soll-Stände / Richtlinien:** „Alle Ubuntu-Server auf 24.04", „PHP ≥ 8.3" → Abweichung = Befund.
- **Änderungshistorie:** wann wurde was installiert/aktualisiert (hilft bei Fehlersuche: „seit dem Update …").
- **Optional später:** Updates aus der UI anstoßen (mit Freigabe-Workflow) – bewusst nicht in MVP.

---

## 7. Lokaler LLM

**Betrieb:** Ollama-Container im internen Netz, **ohne Internetzugang** (Docker-Netz `internal: true`, Firewall-Regel). Modelle werden einmalig offline importiert. Alle Anfragen laufen über das LLM-Gateway (Protokollierung, Rechte, Maskierung).

**Sinnvolle Einsatzfälle:**
1. **Vorfall-Zusammenfassung** aus Alarm + Metriken + Logs um den Zeitpunkt → Ursachenhypothese + nächste Schritte.
2. **Natürliche Sprache → Log-/Metrik-Abfrage.**
3. **Log-Muster erklären** („Was bedeutet dieser Fehler? Ist er neu?").
4. **Schwachstellen erklären & priorisieren** im Kontext („betrifft das unseren Einsatz?").
5. **Changelog-/Release-Notes zusammenfassen** vor Updates.
6. **Berichte** (Wochen-/Monatsbericht, Postmortem-Entwurf) in DE/EN.
7. **RAG über eigene Runbooks/Dokumentation**: „Wie haben wir das letztes Mal gelöst?"

**Grundregel:** Das LLM **schlägt vor, entscheidet aber nicht** – kein automatisches Handeln auf Basis von LLM-Ausgaben ohne Freigabe.

**Hardware – Stufenplan (entschieden):**

| Stufe | Hardware | Modelle | Einsatz |
|---|---|---|---|
| **Start** | CPU-only im Kern-Server (oder eigene VM, ≥ 8 Kerne, ≥ 16 GB RAM nur für LLM) | kleine, quantisierte Modelle (ca. 3–8B) | **Asynchron über Job-Warteschlange:** Wochen-/Monatsberichte, nächtliche Log-/Schwachstellen-Zusammenfassungen, Changelog-Zusammenfassungen, Vorfall-Zusammenfassung nachträglich |
| **Ausbau** | GPU-Server (≥ 24 GB VRAM) | 14–32B-Modelle, zusätzlich Embedding-Modell für RAG | Zusätzlich interaktiv: Chat, natürliche Sprache → Abfrage, Live-Analyse im Vorfall |

**Umstieg ohne Codeänderung:** Das LLM-Gateway kennt *Aufgabenprofile* (z. B. `report`, `summarize`, `query`, `chat`) und ordnet ihnen per Konfiguration ein Modell und einen Endpunkt zu. Interaktive Funktionen werden in der UI erst eingeblendet, wenn ein dafür geeignetes Profil konfiguriert ist. Mehrere Ollama-/vLLM-Instanzen parallel möglich (kleines Modell für Klassifizierung, großes für Analyse).

---

## 8. Watchdog (Totalausfall-Erkennung)

**Prinzip „Dead Man's Switch" + aktive Gegenprüfung:**
- Läuft **auf einem kleinen VPS** (entschieden), also unabhängig von Standort, Strom und Internetleitung des Kerns. Er erhält nur Heartbeats und Statuswerte – **keine Monitoring-Daten**. Verbindung Kern → VPS per HTTPS mit gegenseitiger Authentifizierung; Status-Seite des Watchdogs nur mit Login.
- **Passiv:** Core und jede Kernkomponente (Metrik-, Log-DB, Wazuh, Notifier, Collector) senden alle 30–60 s einen Heartbeat. Bleibt er aus → Alarm.
- **Aktiv:** Watchdog prüft selbst Web-UI, API, Datenaufnahme („kam in den letzten 5 Min. überhaupt ein Messwert an?") und Erreichbarkeit der Standorte.
- **Eigener Alarmweg:** eigene SMTP-Zugangsdaten bzw. eigener Telegram-Bot, unabhängig vom Notifier des Kerns.
- **Gegenseitig:** Der Kern überwacht den Watchdog ebenfalls.
- **Optional:** zwei Watchdogs an zwei Standorten; Zustand „Plattform unklar" statt Fehlalarmflut.
- **Minimal gehalten:** ein kleiner Container, keine Datenbank nötig, Konfiguration über Datei + Status-Seite.

---

## 9. Weitere sinnvolle Funktionen (Ergänzungsvorschläge)

| Funktion | Nutzen | Phase |
|---|---|---|
| **Standort-Collector** mit Puffer & nur ausgehender Verbindung | Hybrid/Cloud ohne VPN/Portfreigaben, kein Datenverlust bei Leitungsausfall | 1 |
| **Auto-Enrollment** (Token, Einzeiler/MSI, GPO-fähig) | Rollout auf viele Server in Minuten | 1 |
| **Konfiguration als Code** (Export/Import YAML, Git-Sync) | Nachvollziehbarkeit, Vorlagen pro Kundentyp | 2 |
| **Vorlagen-Bibliothek** (Host-Typen, Software) | „Domain Controller" anklicken → alle passenden Checks | 2 |
| **Inventar/CMDB light** (Hardware, Garantie, Verantwortliche) | Ein Ort für Asset-Infos | 2 |
| **Zertifikats- & Domain-Ablauf** | Häufigste vermeidbare Ausfälle | 1 |
| **Backup-Überwachung** (Veeam, Windows Server Backup, restic, Borg) | Ausfälle, die man sonst erst im Ernstfall bemerkt | 2 |
| **Kapazitätsprognosen** (Disk, RAM, Lizenzen) | Proaktiv statt reaktiv | 3 |
| **SLA-/Verfügbarkeitsberichte** als PDF, monatlich per Mail | Kundenkommunikation, Nachweis | 3 |
| **Statusseite** (intern/öffentlich/pro Kunde) | Weniger Rückfragen bei Störungen | 3 |
| **Runbooks** am Check hinterlegt, Notizen zum Vorfall | Wissen bleibt im Team | 2 |
| **Auto-Remediation** (Dienst neu starten, Temp leeren) mit Freigabe/Allowlist | Weniger Nachtarbeit | 5 |
| **Ticketsystem-Anbindung** (Zammad, Jira, OTOBO, Webhook) | Vorfälle ↔ Tickets | 3 |
| **Compliance-Sicht** (NIS2, ISO 27001, BSI-Grundschutz: Logging, Patchstand, Schwachstellenmanagement) | Nachweisführung, Verkaufsargument | 4 |
| **Audit-Log** aller Änderungen und Zugriffe | Revisionssicherheit | 1 |
| **SSO** (Entra ID, AD/LDAP, OIDC) + 2FA | Sicherheit, Komfort | 1–2 |
| **Plattform-Selbstüberwachung** & Backup der Plattform | Monitoring darf nicht blind ausfallen | 1 |
| **Öffentliche API + Webhooks** | Integration, Automatisierung | 1 |
| **Mobile-optimierte UI / PWA** | Bereitschaft unterwegs | 2 |
| **DSGVO-Werkzeuge** (Log-Maskierung, Aufbewahrungsfristen, Löschkonzept) | Rechtssicherheit bei Logs mit Personenbezug | 2 |

---

## 10. Technischer Stack der Eigenentwicklung (Vorschlag)

| Bereich | Vorschlag | Alternative |
|---|---|---|
| Backend | **Go** (Single Binary, nebenläufig, gleiche Welt wie Prometheus/VictoriaMetrics/Alloy) | Python/FastAPI (schneller Einstieg, LLM-Ökosystem) |
| Frontend | **React + TypeScript**, Vite, TanStack Query, Tailwind + Design-Tokens, ECharts/uPlot | SvelteKit |
| i18n | i18next + ICU | – |
| DB | PostgreSQL (+ Migrationen) | – |
| Bus | NATS JetStream | Redis Streams |
| Deployment | **Docker Compose mit Profilen** (`core`, `logs`, `security`, `netsec`, `llm`, `collector`, `watchdog`), später Helm-Chart | – |
| Reverse Proxy | Caddy (automatisches TLS) | Traefik |
| Sicherheit Plattform | mTLS Agent↔Collector↔Core, Secrets verschlüsselt in DB, signierte Images, SBOM | – |

---

## 11. Roadmap

| Phase | Inhalt | Ergebnis |
|---|---|---|
| **0 – PoC** | Repo-Grundgerüst (Go + React, AGPL-Header, CLA), Docker Compose mit Alloy + VictoriaMetrics + VictoriaLogs + Wazuh auf je 1 Windows-/Linux-Testserver; Lizenzprüfung der Images | Architektur bestätigt |
| **1 – MVP Monitoring** | Core, Datenmodell (mandantenfähig, inkl. vorbereitetem Aktions-Framework), Login lokal + 2FA + Entra ID/OIDC + AD/LDAP, Enrollment, Metriken, Dienst-/HTTP-/Zertifikats-Checks, generisches SNMP, Alarm-Engine, **Mail/Telegram/ntfy**, Dashboard v1, **Watchdog auf VPS**, i18n DE/EN, Branding-Grundlage, Audit-Log | Ersetzt Basis-Monitoring |
| **2 – Logs & Komfort** | Log-Erfassung + Explorer, Syslog-Empfang, Log-Alarme, Vorlagen-Bibliothek, Integrations-Paket-Format + erste Firewall-/Switch-Pakete, Wartungsfenster, Eskalation, Collector mit Puffer, **LLM v1 CPU-only (Batch: Berichte, Zusammenfassungen)**, Backup-Monitoring | Ersetzt Log-Tools |
| **3 – Software & Schwachstellen** | Inventar, Update-/EOL-Abgleich, CVE/KEV/EPSS, Wazuh-Integration ins UI, Trivy, Berichte/SLA, Ticket-Anbindung | Patch-/Schwachstellenlage auf einen Blick |
| **4 – Netzwerk-Security** | Suricata-Sensoren (Mirror-Port/TAP), NetFlow/sFlow, Netz-Discovery, OpenCanary-Honeypots, Greenbone-Scans, weitere Hersteller-Pakete, Security-Score, Compliance-Sicht | Security-Center komplett |
| **5 – Ausbau** | Kundenportal/Statusseite, **eigene App**, **Aktionen freischalten** (manuell → Freigabe → automatisch), **GPU-Server / interaktives LLM**, Cloud-APIs (Azure/AWS/M365), Topologie-Karte, weitere Sprachen, Open-Source-Release | Produktreife |

Empfehlung: Phase 1 so schneiden, dass sie **produktiv parallel** zum bisherigen Monitoring laufen kann; Ablösung des Altsystems erst nach 4–8 Wochen Parallelbetrieb.

---

## 12. Getroffene Entscheidungen (15.10.2026)

| # | Thema | Entscheidung | Konsequenz für die Umsetzung |
|---|---|---|---|
| 1 | **Mandantenfähigkeit** | Mehrere Kunden **+ Kundenportal** | Mandanten-ID in jeder Tabelle, Tenant-Labels in Metriken/Logs, getrennte Wazuh-Gruppen ab Phase 1; Portal/Statusseite Phase 5 |
| 2 | **Mess-Engine** | **VictoriaMetrics + Grafana Alloy** (OpenTelemetry) | Vorlagen-Bibliothek wird selbst aufgebaut (Alloy-/Exporter-Konfigurationen) |
| 3 | **Lizenz** | **AGPLv3 + kommerzielle Lizenz** (Dual-Licensing) | CLA für externe Beiträge ab dem ersten öffentlichen Commit; Lizenz-Header, `LICENSE`, `COMMERCIAL.md`; Betreiber-/Partner-Editionen über kommerzielle Lizenz |
| 4 | **Mengengerüst** | **bis 100 Systeme** | Single-Node-Betrieb: 1 Server mit ca. 8 Kernen / 32 GB RAM / NVMe für Kern + Logs; Wazuh-Indexer bevorzugt auf eigener VM (+ 4 Kerne / 16 GB). Kein Cluster nötig, Architektur aber skalierbar halten |
| 5 | **LLM-Hardware** | **Start CPU-only mit kleinen Modellen**, später GPU-Server | Siehe Kap. 7: Job-Warteschlange für Batch-Aufgaben, Modell-Routing per Konfiguration, Umstieg ohne Codeänderung |
| 6 | **Watchdog** | **Kleiner VPS** | Erhält nur Heartbeats/Statuswerte, keine Monitoring-Daten; eigener SMTP-Zugang + eigener Telegram-Bot |
| 7 | **Push** | **Telegram obligatorisch + ntfy self-hosted**, **eigene App später** | Telegram und ntfy in Phase 1; Notifier über Kanal-Plugins, damit die eigene App (Phase 5) nur ein weiterer Kanal ist |
| 8 | **Backend-Sprache** | **Go** | Frontend React + TypeScript (Kap. 10) |
| 9 | **Anmeldung** | **Lokale Benutzer + 2FA, Entra ID/OIDC, AD/LDAP direkt** | Lokaler Admin bleibt immer als Notfallzugang; Gruppen→Rollen-Mapping pro Mandant |
| 10 | **Netzwerk-Sensorik** | **Mirror-Port/TAP, Firewall Syslog/NetFlow, SNMP** – gängigste Hersteller vorsehen, erweiterbar | Siehe Kap. 12.1: Integrations-Pakete pro Hersteller |
| 11 | **Eingriffe** | **Zunächst nur beobachten**; Aktionen (manuell, mit Freigabe, automatisch) **vorbereitet und konfigurierbar** | Siehe Kap. 12.2: Aktions-Framework im Datenmodell, global deaktiviert |

### 12.1 Netzwerk-Integrationen (erweiterbar)

Herstellerspezifisches wird in **Integrations-Paketen** gekapselt (versioniert, in der UI installierbar, auch von Dritten erstellbar):

```
integration-paket/
  manifest.yaml        # Name, Hersteller, Version, unterstützte Modelle/Firmware
  snmp/                # SNMP-Abfragen (MIBs → Metriken), Schwellen-Vorschläge
  syslog/              # Parser-Regeln (Felder, Schwere, Ereignistyp)
  flow/                # Hinweise zu NetFlow/sFlow/IPFIX-Feldern
  checks/              # Standard-Checks (z. B. VPN-Tunnel, HA-Status, Lizenzablauf)
  dashboards/          # Ansichten für die Detailseite
  i18n/{de,en}.json    # Texte
```

**Startumfang (gängigste Hersteller):**

| Kategorie | Hersteller / Systeme |
|---|---|
| Firewalls | Sophos (XG/XGS/UTM), Fortinet FortiGate, pfSense/OPNsense, Securepoint, Palo Alto, Cisco ASA/FTD, WatchGuard, Zyxel, Lancom |
| Switches/Router/WLAN | Cisco, HPE Aruba / ProCurve, Ubiquiti UniFi, MikroTik, Juniper, Lancom, Netgear |
| Sonstiges | APC/Eaton USV, Synology/QNAP NAS, Drucker (Printer-MIB), generisches SNMP (MIB-II, IF-MIB, HOST-RESOURCES) |

**Generischer Fallback** für alles andere: MIB-II per SNMP, Syslog mit RFC-3164/5424-Grundparser, NetFlow v5/v9/IPFIX und sFlow über GoFlow2 – damit ist jedes Gerät zumindest grundlegend überwachbar, bevor ein eigenes Paket existiert.

**Suricata-Sensoren** werden als Container auf Hosts mit Mirror-Port/TAP betrieben (ein Sensor pro Segment, angebunden über den Standort-Collector).

### 12.2 Aktions-Framework (vorbereitet, standardmäßig aus)

- **Aktionen** sind im Datenmodell definiert: Ziel (Host/Dienst), Typ (Dienst neu starten, Skript aus Bibliothek, Wartungsmodus, Update einspielen …), Parameter, Timeout, Rollback-Hinweis.
- **Modi pro Aktion und Mandant:** `aus` (Standard) · `manuell` (Button) · `mit Freigabe` (Vier-Augen) · `automatisch` (bei definierten Alarmen, mit Rate-Limit).
- **Allowlist:** nur Aktionen aus einer signierten Skript-Bibliothek, keine freien Befehle.
- **Ausführung** über den Standort-Collector (nicht direkt vom Kern), vollständig im Audit-Log.
- **Globaler Hauptschalter** „Eingriffe erlauben" – in Phase 1 bis 4 fest aus; Freischaltung in Phase 5.

---

## 13. Risiken

| Risiko | Gegenmaßnahme |
|---|---|
| Zu großer Umfang („alles auf einmal") | Strikte Phasen, MVP zuerst produktiv |
| Agenten-Wildwuchs auf Servern | Maximal 2 Agenten (Alloy + Wazuh), ein Installer |
| Alarmflut → Alarme werden ignoriert | Bewertung, Abhängigkeiten, Bündelung von Anfang an |
| Wazuh-Indexer ressourcenhungrig | Eigener Host/VM für Security-Profil, Aufbewahrung begrenzen |
| Upstream-Projekte ändern Lizenz | Nur über Standard-Schnittstellen (PromQL, OTel, Syslog, REST) anbinden → austauschbar |
| LLM halluziniert | Nur Vorschläge, Quellen/Rohdaten immer verlinkt |
| Rechtliches (Honeypot, Scans, Logs mit Personenbezug) | Scans nur auf eigene/beauftragte Systeme, Betriebsrat/DSB einbinden, Löschfristen |
