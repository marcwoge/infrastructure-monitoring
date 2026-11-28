# Ironwatch

**Selbst gehostetes Monitoring und Security für Server, Netzwerkgeräte, Webseiten und Logs** –
mandantenfähig, White-Label und zweisprachig (Deutsch/Englisch). Läuft als ein Docker-Compose-Stack.

[English](README.md) · [Dokumentation](docs/de/README.md) · [Documentation](docs/en/README.md)

> **Status: frühe Entwicklung (Phase 1).** Für Tests und kleine Installationen nutzbar; Schnittstellen und
> Konfiguration können sich zwischen Versionen noch ändern. Rückmeldungen und Issues sind willkommen.

![Übersicht](docs/images/de/overview.png)

<sub>Weitere Screenshots: [Systemdetails](docs/images/de/host-detail.png) · [Log-Explorer](docs/images/de/logs.png) ·
[Checks & Geräte](docs/images/de/checks.png) · [Erweiterungen](docs/images/de/extensions.png) ·
[FRITZ!Box per Erweiterung](docs/images/de/fritzbox.png) · [Dashboard](docs/images/de/dashboard.png)</sub>

## Was Ironwatch kann

- **Server** (Windows Server, Debian/Ubuntu): CPU, Arbeitsspeicher, Laufwerke, Netzwerk, Dienste, Laufzeit,
  Ereignisanzeige / Journal / Logdateien – über einen kleinen Agenten ([Grafana Alloy](https://grafana.com/docs/alloy/)),
  installiert mit einem Einzeiler. Was auf welchem Server geprüft wird, wird zentral im Web eingestellt.
- **Software:** IIS, Microsoft SQL Server, MySQL/MariaDB, PostgreSQL, Redis/Valkey, MongoDB, beliebige Logdateien.
- **Netzwerkgeräte** ohne Agent: Switches, Firewalls, USV, Drucker, NAS per SNMP v2c/v3, dazu Syslog.
- **Webseiten und Ports:** HTTP(S)-, TCP- und Ping-Checks inklusive Ablauf des TLS-Zertifikats.
- **Übersicht:** Auslastung über alle Systeme (Median, Durchschnitt, Maximum), Verlauf von Alarmen und
  Fehlern, Top 5, Prognose volllaufender Laufwerke, Detailseite pro System und ein **Log-Explorer** mit Volltextsuche.
- **Alarmierung:** E-Mail, Telegram, Push aufs Handy (mitgelieferter [ntfy](https://ntfy.sh)-Server) und Webhooks –
  mit Schwellen, Verzögerung, Erinnerungen, Bestätigung und Wartungsfenstern. Ein unabhängiger **Watchdog** auf einem zweiten
  Rechner meldet den Totalausfall von Ironwatch selbst.
- **Erweiterungen:** weitere Geräte und Dienste anbinden (FRITZ!Box, Elasticsearch, Kibana, beliebige
  HTTP-/JSON-/XML- oder Prometheus-Endpunkte) mit einer einzigen YAML-Datei – Formular, Abfrage, Diagramme,
  Dashboards und Alarmregeln inklusive, ohne zusätzlichen Container. Katalog in [extensions/](extensions/).
- **Security (optional):** [Wazuh](https://wazuh.com) für Datei-Integrität, Schwachstellen und Konfigurationsprüfung.
- **Anmeldung:** Single Sign-on per OpenID Connect (Microsoft Entra ID, Keycloak …) und LDAP / Active Directory,
  jeweils mit Abbildung von Gruppen auf Rollen und Mandanten, dazu lokale Konten mit Zwei-Faktor-Anmeldung (Authenticator-App, Wiederherstellungscodes),
  wahlweise vorgeschrieben für Administratoren oder alle Benutzer; jede Änderung im Audit-Log.
- **Mandantenfähig:** eine Installation für viele Kunden; Agenten schreiben nur in ihren eigenen Mandanten,
  Benutzer lassen sich auf einzelne Mandanten beschränken.
- **White-Label:** Produktname, Logo, Farben und Rechtslinks werden im Web eingestellt – ohne Neubau.
- **Alles im Browser:** Außer dem Initial-Passwort des Admins gibt es keine Konfigurationsdateien zu pflegen;
  alle internen Passwörter und Zertifikate werden automatisch erzeugt.

## Schnellstart

Voraussetzung: Docker mit Compose v2, ca. 1 GB freier RAM, mit dem optionalen Security-Modul Wazuh ca. 6 GB.
Unter Linux zusätzlich `sysctl -w vm.max_map_count=262144` (nur für Wazuh nötig).

```bash
curl -fsSL https://github.com/marcwoge/infrastructure-monitoring/releases/latest/download/ironwatch-deploy.tar.gz | tar xz
cd ironwatch
cp .env.example .env      # IRONWATCH_ADMIN_PASSWORD setzen (mind. 10 Zeichen)
docker compose up -d
```

`http://<server>:8080` öffnen, als `admin` mit dem Initial-Passwort anmelden und ein eigenes Passwort vergeben.
Danach den [ersten Schritten](docs/de/installation.md#erste-schritte) folgen: Mandant anlegen, Agent-Token
erstellen und den Installationsbefehl auf dem ersten Server ausführen.

## Dokumentation

| Handbuch | Inhalt |
|---|---|
| [Komplettaufbau](docs/de/full-setup.md) | Schritt für Schritt von der VM bis zur Abnahme: Proxy, Firewall, Wazuh, Agenten, Erweiterungen, Sicherung |
| [Installation](docs/de/installation.md) | Voraussetzungen, Installation, erste Schritte, Ports, HTTPS, Konfiguration |
| [Systeme anbinden](docs/de/connecting.md) | Server, Profile, Datenbanken, Logdateien, Netzwerkgeräte, Checks, Syslog |
| [Bedienung](docs/de/using.md) | Übersicht, Systemdetails, Log-Explorer, Checks & Geräte, Alarme |
| [Verwaltung](docs/de/administration.md) | Benutzer, Rollen, Mandanten, Benachrichtigungen, Alarmregeln, Erscheinungsbild, Integrationen |
| [Erweiterungen](docs/de/extensions.md) | FRITZ!Box, Elasticsearch, Kibana und mehr; Dashboards; eigene Pakete schreiben |
| [Betrieb](docs/de/operations.md) | Updates, Sicherung und Wiederherstellung, Aufbewahrung, Fehlersuche |

## Aufbau

```
 Server (Agent)       ─┐                       ┌─ VictoriaMetrics (Metriken)
 Standort-Collectoren ─┼──► gateway ──► core ──┼─ VictoriaLogs (Logs)
 Geräte (SNMP,         │    (Caddy)   (Go-API) ├─ PostgreSQL (Benutzer, Einstellungen, Alarme)
 Syslog, Checks)      ─┘                       ├─ ntfy (Push), Wazuh (Security, optional)
                                               └─ Weboberfläche (React)
```

Ironwatch baut die Messtechnik nicht neu, sondern verbindet bewährte Open-Source-Komponenten
(Grafana Alloy, VictoriaMetrics, VictoriaLogs, Wazuh, ntfy, Caddy) und ergänzt Datenmodell, zentrale
Konfiguration, Alarmierung, Mandantenfähigkeit, White-Label-Oberfläche und Übersetzungen.

## Entwicklung

```bash
# Backend-Tests ohne lokale Go-Installation; die API-Tests brauchen ein PostgreSQL:
docker run -d --name ironwatch-test-pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:18.7-alpine3.24
docker run --rm --add-host=host.docker.internal:host-gateway \
  -e IRONWATCH_TEST_DATABASE_URL="postgres://postgres:test@host.docker.internal:55432/postgres?sslmode=disable" \
  -v "$PWD:/src" -w /src/backend golang:1.27.4-alpine go test ./...
# Der LDAP-Test braucht zusätzlich einen OpenLDAP-Server: scripts/ci/ldap-test-server.sh startet einen und gibt die Variablen aus

# Frontend (leitet /api an einen laufenden Stack weiter); npm run check:locales vergleicht die Übersetzungen
cd web && npm ci && IRONWATCH_API=http://localhost:8080 npm run dev

# Ganzer Stack aus dem Quellcode gebaut statt der veröffentlichten Images
cd deploy && docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

Änderungen kommen in [CHANGELOG.md](CHANGELOG.md); Releases sind in [CONTRIBUTING.md](CONTRIBUTING.md) beschrieben.

Siehe [CONTRIBUTING.md](CONTRIBUTING.md). Geplante Arbeiten: [GitHub-Issues](https://github.com/marcwoge/infrastructure-monitoring/issues) (Labels *phase 1–5*). Konzept: [PLAN.md](PLAN.md).

## Lizenz

Dual lizenziert: **AGPLv3** ([LICENSE](LICENSE)) oder kommerziell ([COMMERCIAL.md](COMMERCIAL.md)).
Beiträge nur mit [CLA](CLA.md). Drittkomponenten: [THIRD_PARTY.md](THIRD_PARTY.md).
Sicherheitslücken melden: [SECURITY.md](SECURITY.md).
