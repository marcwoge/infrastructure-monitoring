# Drittkomponenten / Third-party components

Alle Komponenten laufen als **eigenständige, unveränderte Container** und werden über ihre
Standard-Schnittstellen angebunden. Ironwatch-Code wird nicht mit ihrem Code vermischt.

| Komponente | Version (Test-Stack) | Lizenz | Verwendung |
|---|---|---|---|
| VictoriaMetrics (single-node) | v1.157.0 | Apache 2.0 | Metrik-Speicher |
| VictoriaLogs | v1.54.0 | Apache 2.0 | Log-Speicher |
| Grafana Alloy | v1.22.0 | Apache 2.0 | Agent (Server) und Selbstüberwachung |
| Wazuh Manager / Indexer / Dashboard | 4.14.10 | GPLv2 (Indexer/Dashboard: Apache 2.0, OpenSearch-basiert) | Host-Security, SIEM, Inventar |
| PostgreSQL | 18.7 | PostgreSQL License | Benutzer, Einstellungen, Alarme, Audit-Log |
| ntfy | v2.38.2 | Apache 2.0 / GPLv2 (dual) | Push-Benachrichtigungen |
| govc_exporter (Intrinsec) | 1.2.0 | Apache 2.0 | optional (Profil `vsphere`): liest vCenter/ESXi für das Erweiterungspaket „VMware vSphere“ |
| Caddy | 2.11.9 | Apache 2.0 | Gateway, Auslieferung der Web-UI |
| Go-Standardbibliothek | 1.27 | BSD-3-Clause | Backend |
| pgx (jackc/pgx) | v5.11.0 | MIT | PostgreSQL-Treiber (Backend) |
| golang.org/x/crypto | v0.58.0 | BSD-3-Clause | bcrypt (Backend) |
| coreos/go-oidc | v3.21.0 | Apache 2.0 | Single Sign-on: Discovery und Prüfung der ID-Tokens (Backend) |
| go-jose/go-jose | v4.1.9 | Apache 2.0 | JWT/JWK für go-oidc (Backend) |
| golang.org/x/oauth2 | v0.38.0 | BSD-3-Clause | Single Sign-on: OAuth-2.0-Code-Flow mit PKCE (Backend) |
| go-ldap/ldap | v3.4.15 | MIT | Anmeldung mit LDAP / Active Directory (Backend) |
| go-asn1-ber/asn1-ber, Azure/go-ntlmssp, google/uuid | siehe `backend/go.mod` | MIT / MIT / BSD-3-Clause | Abhängigkeiten von go-ldap (Backend) |
| rsc.io/qr | v0.2.0 | BSD-3-Clause | QR-Code bei der Einrichtung der Zwei-Faktor-Anmeldung (Backend) |
| signintech/gopdf | v0.38.6 | MIT | PDF der Verfügbarkeitsberichte (Backend, reines Go) |
| phpdave11/gofpdi, pkg/errors | siehe `backend/go.mod` | MIT / BSD-2-Clause | Abhängigkeiten von gopdf (Backend) |
| golang.org/x/image | v0.48.0 | BSD-3-Clause | Go-Schriften (Go Regular/Bold) und WebP-Logos in den PDF-Berichten (Backend) |
| IEEE MA-L (OUI) Public Listing | Stand 2026-11-30 | keine Lizenz angegeben; nach der Erklärung von IEEE, die das Debian-Paket `ieee-data` wiedergibt, beansprucht IEEE kein Urheberrecht an der öffentlichen Liste und schränkt ihre Weitergabe nicht ein (<https://metadata.ftp-master.debian.org/changelogs/main/i/ieee-data/unstable_copyright>); die IEEE-Seiten selbst nennen keine Bedingungen | Hersteller zu MAC-Adressen in der Netzwerk-Erkennung (nur im Core, nicht im Runner); verkürzt auf Präfix und Organisation (ohne Anschriften) in `backend/internal/discovery/oui/oui.tsv.gz`, erzeugt mit `backend/internal/discovery/oui/ouigen` aus <https://standards-oui.ieee.org/oui/oui.csv> |
| React, i18next, Vite, uPlot | siehe `web/package.json` | MIT | Frontend (uPlot: Diagramme) |

Die Konfigurationsdateien unter `deploy/wazuh/config/` basieren auf
[wazuh/wazuh-docker](https://github.com/wazuh/wazuh-docker/tree/v4.14.10/single-node) (GPLv2);
Zertifikate und Passwörter erzeugt Ironwatch selbst (`ironwatch-core init`).

Vor jedem Release: SBOM und Lizenzbericht aller Images erzeugen (z. B. `trivy image --format cyclonedx`).
