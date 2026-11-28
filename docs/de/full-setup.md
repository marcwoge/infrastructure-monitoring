# Komplettaufbau Schritt für Schritt

[Handbuch](README.md) · [English](../en/full-setup.md)

Diese Anleitung führt einmal durch einen vollständigen Aufbau, wie er produktiv läuft: Ironwatch mit
Security-Modul (Wazuh) auf einer eigenen VM hinter einem vorhandenen Reverse Proxy, Linux- und Windows-Server
mit Agenten, ein Proxmox-Host, Docker-Hosts, Netzwerkgeräte, Erweiterungen, Benachrichtigungen mit Eskalation
und die Sicherung. Die Einzelheiten stehen in den verlinkten Kapiteln des Handbuchs. Hier geht es um die
Reihenfolge und um die Stellen, an denen ein echter Aufbau hängen bleibt (Firewalls, Proxy, Wazuh-Ports).

Alle Namen und Adressen sind Beispiele: `monitoring.example.com` für die öffentliche Adresse, `10.0.0.20` für die
Ironwatch-VM, `10.0.0.2` für den Reverse Proxy.

## Zielbild

```
                       Browser, Handys (ntfy)
                                │ HTTPS 443
                    ┌───────────▼────────────┐
                    │ Reverse Proxy (HAProxy)│  /ironwatch → 10.0.0.20:8090
                    │ 10.0.0.2               │  /wazuh     → 10.0.0.20:8443
                    └───────────┬────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────┐
│ Ironwatch-VM 10.0.0.20 (Debian, Docker)                          │
│ Weboberfläche/API · Postgres · VictoriaMetrics · VictoriaLogs    │
│ zentraler Collector (SNMP, Syslog, Checks) · Erweiterungs-Runner │
│ Wazuh Manager, Indexer, Dashboard (Profil "security")            │
└──▲───────────────▲───────────────────▲──────────────────▲────────┘
   │ 8090 (HTTP)   │ 1514/1515 (Wazuh) │ 514 Syslog       │ 8006 API (ausgehend)
   │               │                   │ 161 SNMP (ausg.) │
 Linux-/Windows-Server              Switches, USV,      Proxmox VE,
 mit Alloy + Wazuh-Agent            Drucker, Firewalls  Elasticsearch, …
   ▲
   │ HTTPS ausgehend
 Standort-Collector im Kundennetz (SNMP, Syslog, Checks, Erweiterungen vor Ort)
```

## 1. Planen

**VM für Ironwatch:** Debian 12 oder 13, 4 vCPU, 8 GB RAM, 60 GB Festplatte (für rund 100 Systeme mit Wazuh,
90 Tage Metriken, 30 Tage Logs). Ohne Wazuh reichen 2 vCPU und 2 GB RAM. Siehe
[Voraussetzungen](installation.md#voraussetzungen).

**Adresse:** Entweder ein eigener Hostname (`monitoring.example.com`) oder ein Pfad unter einem vorhandenen
Hostnamen (`https://example.com/ironwatch/`). Diese Anleitung nimmt den Pfad, weil das der schwierigere Fall ist;
mit eigenem Hostnamen entfallen `IRONWATCH_BASE_PATH` und `WAZUH_DASHBOARD_BASE_PATH`.

**Verbindungen** – vorher mit den Zuständigen für Firewalls klären:

| Von | Nach | Port | Wofür |
|---|---|---|---|
| Reverse Proxy | Ironwatch-VM | `8090/tcp` | Weboberfläche, API, Installer |
| Reverse Proxy | Ironwatch-VM | `8443/tcp` | Wazuh-Dashboard |
| überwachte Server | Ironwatch-VM (direkt) oder Proxy | `8090/tcp` bzw. `443/tcp` | Metriken und Logs der Agenten |
| überwachte Server | Ironwatch-VM (direkt) | `1514/tcp`, `1515/tcp` | Wazuh-Agent (Ereignisse, Anmeldung) |
| Netzwerkgeräte | Ironwatch-VM | `514/udp+tcp` | Syslog |
| Ironwatch-VM | Netzwerkgeräte | `161/udp` | SNMP-Abfragen |
| Ironwatch-VM | Proxmox-Knoten | `8006/tcp` | Proxmox-API (Erweiterung) |
| Ironwatch-VM | Dienste der Erweiterungen | je Dienst, z. B. `9200/tcp` | Elasticsearch, Kibana, … |
| Ironwatch-VM | Internet | `443/tcp` | Images, Threat-Intelligence-Daten, Benachrichtigungen |
| Standort-Collector | Proxy | `443/tcp` | Daten aus Kundennetzen |

Agenten bauen nur ausgehende Verbindungen auf; auf den überwachten Servern muss nichts freigegeben werden.

## 2. VM vorbereiten

Als root auf der Ironwatch-VM. Docker aus dem offiziellen Repository installieren:

```bash
apt-get update && apt-get install -y ca-certificates curl
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo $VERSION_CODENAME) stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update && apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
docker compose version
```

Für den Wazuh-Indexer (OpenSearch):

```bash
echo 'vm.max_map_count=262144' > /etc/sysctl.d/90-wazuh.conf
sysctl --system
```

Die Uhr muss stimmen (`timedatectl` → *System clock synchronized: yes*), sonst passen Zeitreihen, 2FA-Codes und
Wazuh-Zertifikate nicht.

## 3. Ironwatch installieren

```bash
mkdir -p /opt && cd /opt
curl -fsSL https://github.com/marcwoge/infrastructure-monitoring/releases/latest/download/ironwatch-deploy.tar.gz | tar xz
cd ironwatch
cp .env.example .env
chmod 600 .env
```

In `.env`:

```ini
# einmaliges Startpasswort für "admin" (mind. 10 Zeichen); beim ersten Login wird ein eigenes vergeben
IRONWATCH_ADMIN_PASSWORD=ein-langes-startpasswort

# Security-Modul (Wazuh) starten
COMPOSE_PROFILES=security

# Port, auf den der Reverse Proxy zugreift (8080 ist auf dieser VM oft schon belegt)
IRONWATCH_HTTP_PORT=8090

# hinter HTTPS
IRONWATCH_COOKIE_SECURE=true

# unter einem Pfad statt eigenem Hostnamen
IRONWATCH_BASE_PATH=/ironwatch
WAZUH_DASHBOARD_BASE_PATH=/wazuh

# Das Wazuh-Dashboard ist standardmäßig an 127.0.0.1 gebunden. Da der Proxy auf einer anderen VM läuft,
# hier die LAN-Adresse dieser VM angeben (die Firewall unten beschränkt den Port auf den Proxy).
WAZUH_DASHBOARD_BIND=10.0.0.20
```

Starten:

```bash
docker compose up -d
docker compose ps
```

Der erste Start dauert 3–10 Minuten: Images laden, der Container `init` erzeugt alle internen Passwörter und
Zertifikate und beendet sich mit `(0)`, danach starten Wazuh-Indexer, -Manager und -Dashboard. Fertig ist es, wenn
alle Dienste *running* bzw. *healthy* sind. Lokal prüfen:

```bash
curl -s http://127.0.0.1:8090/api/v1/version
```

Alle Optionen: [Konfiguration](installation.md#konfiguration-deployenv).

### Auf kleiner Hardware (Mini-PC, Raspberry Pi)

Alle Images gibt es für x86-64 und ARM64, auch die von Wazuh. Ironwatch läuft also auch auf einem Mini-PC oder
einem Raspberry Pi – entscheidend sind Arbeitsspeicher und Datenträger:

| Gerät | Ohne Wazuh | Mit Wazuh |
|---|---|---|
| Mini-PC x86-64 (z. B. Intel N100, 16 GB RAM, NVMe-SSD) | gut | gut, die empfohlene kleine Lösung |
| Raspberry Pi 5 mit 8 GB | gut | knapp, für wenige Systeme |
| Raspberry Pi 5 mit 16 GB | gut | geeignet für kleine Umgebungen |
| Raspberry Pi 4 / 4 GB und weniger | für wenige Systeme | nein (der Wazuh-Indexer allein braucht 2–3 GB) |

- **Datenträger:** eine SSD (beim Pi 5 NVMe über HAT oder USB-SSD), **keine SD-Karte**: Metriken, Logs und der
  Wazuh-Index schreiben ständig und machen SD-Karten in Wochen kaputt.
- **Raspberry Pi OS / Debian 64 Bit** (`uname -m` → `aarch64`). Der Pi 5 nutzt standardmäßig einen Kernel mit
  16-KB-Speicherseiten, mit dem manche Datenbanken und Java-Programme nicht laufen. Wenn ein Container (vor allem
  der Wazuh-Indexer) abstürzt, in `/boot/firmware/config.txt` `kernel=kernel8.img` eintragen und neu starten
  (`getconf PAGESIZE` → `4096`).
- Aufbewahrung kleiner wählen, z. B. `VM_RETENTION=30d` und `VL_RETENTION=14d`.
- Der Pi eignet sich auch gut als **Standort-Collector** (Schritt 13) – dafür reichen schon 1–2 GB.

## 4. Reverse Proxy

Der Proxy leitet `/ironwatch` und `/wazuh` **mit unverändertem Pfad** weiter und gibt Host und Schema mit.
Beispiel für HAProxy:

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
    # das Dashboard nutzt ein selbstsigniertes Zertifikat des Stacks
    server wazuh 10.0.0.20:8443 ssl verify none check
```

`haproxy -c -f /etc/haproxy/haproxy.cfg` prüfen, dann `systemctl reload haproxy`. Beispiele für nginx und Caddy:
[HTTPS](installation.md#https) und [Unter einem Pfad](installation.md#unter-einem-pfad).

Danach `https://example.com/ironwatch/` öffnen. Ironwatch vertraut den `X-Forwarded-*`-Headern nur von Proxys aus
privaten Netzen (10/8, 172.16/12, 192.168/16); mit `IRONWATCH_TRUSTED_PROXIES=<IP des HAProxy>/32` in `.env` nur
noch dem HAProxy (empfohlen).

## 5. Firewall auf der Ironwatch-VM

**Wichtig:** Docker veröffentlicht Ports an der `INPUT`-Kette vorbei. Regeln für `8090`, `8443`, `1514`, `1515` und
`514` gehören deshalb in die Kette `DOCKER-USER`, nicht nach `INPUT` (und nicht nur in ufw). Beispiel mit
iptables – nur der Proxy auf Weboberfläche und Dashboard, nur die Servernetze auf Agenten- und Wazuh-Ports:

```bash
# eingehende Schnittstelle der VM, z. B. ens18
IF=ens18
iptables -I DOCKER-USER -i $IF -p tcp -m multiport --dports 8090,8443,1514,1515 -j DROP
iptables -I DOCKER-USER -i $IF -p tcp -s 10.0.0.2  -m multiport --dports 8090,8443 -j RETURN
iptables -I DOCKER-USER -i $IF -p tcp -s 10.0.0.0/24 -m multiport --dports 8090,1514,1515 -j RETURN
iptables -I DOCKER-USER -i $IF -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
```

`-I` fügt oben ein; die Reihenfolge oben ist deshalb umgekehrt zur Wirkung. Dauerhaft speichern, z. B. mit
`iptables-persistent` (`netfilter-persistent save`) oder im vorhandenen Firewall-Skript. Gibt es zusätzlich eine
Firewall auf dem Hypervisor oder zwischen den Netzen, dort dieselben Verbindungen freigeben – siehe Tabelle in
Schritt 1.

## 6. Erste Anmeldung und Grundeinstellungen

1. Als `admin` mit dem Startpasswort anmelden, eigenes Passwort vergeben. Danach `IRONWATCH_ADMIN_PASSWORD` aus der
   `.env` löschen; es wird ohnehin nicht mehr verwendet.
2. Benutzermenü → *Konto & Anmeldung*: **Zwei-Faktor-Anmeldung** einrichten ([Details](administration.md#zwei-faktor-anmeldung)).
3. *Einstellungen → Benachrichtigungen*: **Adresse der Weboberfläche** `https://example.com/ironwatch`, Zeitzone,
   Erinnerungsabstand.
4. **Kanäle** anlegen und jeweils **Test senden** ([Details](administration.md#benachrichtigungen)). Ein bewährter
   Aufbau mit Eskalation:

   | Kanal | Mindest-Schwere | Eskalation | Bereitschaft |
   |---|---|---|---|
   | E-Mail an das Team | Warnung | sofort | immer |
   | Push (ntfy) aufs Bereitschaftshandy | kritisch | nach 15 Min. ohne Bestätigung | Mo–So 18:00–08:00 und Sa–So ganztägig |
   | Telegram an die Teamleitung | kritisch | nach 60 Min. ohne Bestätigung | immer |

   Für Push die [ntfy-Einrichtung](administration.md#push-aufs-handy) durchgehen. Den ntfy-Port (`8089`) über den
   Proxy unter eigenem Hostnamen veröffentlichen und `NTFY_BASE_URL` setzen, wenn Handys von außen zugreifen.
5. *Einstellungen → Benutzer*: persönliche Konten statt `admin` teilen, Rollen Administrator / Operator /
   Betrachter. Oder Anmeldung über [LDAP / Active Directory](administration.md#ldap--active-directory) bzw.
   [Single Sign-on](administration.md#single-sign-on-openid-connect) mit Gruppen-Zuordnung.
6. *Einstellungen → Erscheinungsbild*: Produktname, Logo, Farben, Links zu Impressum und Datenschutz
   ([White-Label](administration.md#erscheinungsbild-white-label)).
7. *Einstellungen → Integrationen*: prüfen, dass **Wazuh** verbunden ist und **Threat Intelligence** einen Stand
   anzeigt (wenige Minuten nach dem Start). Die Adresse des Wazuh-Dashboards eintragen
   (`https://example.com/wazuh/`); **Zugangsdaten anzeigen** liefert die Anmeldung dafür.

## 7. Mandanten und Agent-Tokens

*Einstellungen → Mandanten & Agenten*: einen Mandanten je Kunde bzw. Unternehmensteil (z. B. `intern`,
`kunde-a`), dann je Mandant ein **Agent-Token**. Das Token wird nur einmal angezeigt, zusammen mit fertigen
Installationsbefehlen ([Details](connecting.md#1-mandant-und-agent-token-anlegen)).

**Welche Adresse in den Installationsbefehlen?** Die Befehle enthalten die Adresse, über die die Seite gerade
geöffnet ist. Der Wazuh-Agent verbindet sich mit genau diesem Hostnamen auf `1514`/`1515` – über den HTTP-Proxy
geht das nicht. Zwei Wege:

- **Server im eigenen Netz:** Ironwatch einmal direkt unter `http://10.0.0.20:8090/` öffnen (der direkte Zugriff
  ohne Pfad funktioniert weiter) und die Befehle dort kopieren. Agent und Wazuh-Agent sprechen dann direkt mit der
  VM.
- **Server außerhalb:** die Befehle über `https://example.com/ironwatch/` kopieren und `1514`/`1515` am Proxy als
  TCP-Weiterleitung (HAProxy `mode tcp`) an die VM durchreichen, oder den Wazuh-Agenten dort mit
  `IRONWATCH_WAZUH=0` bzw. `-NoWazuh` weglassen.

## 8. Linux-Server

Auf jedem Server als root (Debian, Ubuntu; auch LXC-Container):

```bash
curl -fsSL http://10.0.0.20:8090/install/linux.sh | IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=hq bash
```

Das installiert Grafana Alloy und den Wazuh-Agenten als systemd-Dienste. Nach etwa einer Minute steht der Server in
der Übersicht, unter *Sicherheit* nach einigen Minuten mit Agent und – nach dem ersten Paket-Scan – Schwachstellen.

- **Docker-Hosts:** zusätzlich `IRONWATCH_DOCKER=1` (gibt dem Agenten Zugriff auf den Docker-Socket; entspricht
  Root-Rechten, deshalb nur bewusst) und ein Profil mit dem Modul *Docker-Container*
  ([Details](connecting.md#docker-container)). Auch die Ironwatch-VM selbst so anbinden: Dann erscheinen alle
  Stack-Container mit Logs.
- **Proxmox-Host:** den Agenten direkt auf dem Proxmox-Knoten installieren (er ist ein Debian) – für CPU,
  Arbeitsspeicher, Dateisysteme, Journal und Wazuh. Gäste und Storage liest zusätzlich die Erweiterung (Schritt 11).
- Erneutes Ausführen des Befehls aktualisiert den Agenten; der Server behält seine Identität.

## 9. Windows-Server

PowerShell als Administrator:

```powershell
& ([scriptblock]::Create((irm http://10.0.0.20:8090/install/windows.ps1))) -Token iw_… -Site hq
```

Installiert Alloy und den Wazuh-Agenten als Dienste. Für viele Server das Skript speichern und als
**GPO-Computer-Startskript** mit denselben Parametern verteilen ([Details](connecting.md#windows-server-powershell-als-administrator)).

## 10. Profile: was zusätzlich überwacht wird

*Einstellungen → Agenten → Profile* ([Details](connecting.md#3a-profile-datenbanken-iis-und-logdateien)) – zum
Beispiel:

| Profil | Gilt für | Prüfungen |
|---|---|---|
| Docker-Hosts | Linux, Servernamen der Docker-Hosts | Docker-Container |
| Anwendungslogs | Linux, Mandant `intern` | Logdateien `/opt/*/logs/*.log` |
| Datenbanken | Servernamen der DB-Server | PostgreSQL / MySQL / SQL Server mit eigenem Lesebenutzer |
| IIS | Windows, Servernamen der Webserver | IIS |
| Prometheus | einzelne Server | Prometheus-Endpunkt, z. B. NiFi, Exporter |

Änderungen erreichen die Agenten innerhalb einer Minute; *Einstellungen → Agenten* zeigt je Agent den Status
*Abgerufen*.

## 11. Erweiterungen

*Einstellungen → Erweiterungen → Katalog* ([Details](extensions.md#erweiterungen-nutzen)):

- **Proxmox VE:** Benutzer `ironwatch@pve` mit Rolle `PVEAuditor` und API-Token anlegen, Gerät mit
  `https://<knoten>:8006` hinzufügen ([Anleitung](extensions.md#proxmox-ve-einrichten)). Die Ironwatch-VM braucht
  dafür Zugriff auf Port `8006` des Knotens – Hypervisor-Firewalls blockieren den oft.
- **Elasticsearch, Kibana, MediaWiki:** Dienst mit Adresse und (Lese-)Zugang hinzufügen, **Verbindung testen**.
- **VMware vSphere:** über den mitgelieferten Exporter ([Anleitung](extensions.md#vmware-vsphere-einrichten)).
- **FRITZ!Box** und Geräte in Kundennetzen: über einen Standort-Collector (Schritt 13)
  ([Anleitung](extensions.md#fritzbox-einrichten)).

Jedes Gerät bekommt eine Detailseite; Pakete bringen Alarmregeln und Dashboards mit.

## 12. Netzwerkgeräte und Checks

*Einstellungen → Geräte & Checks*:

- **SNMP-Geräte** (Switches, Firewalls, USV mit `apcups`, Drucker, NAS): Adresse, Module, v2c-Community oder v3
  ([Details](connecting.md#4-netzwerkgeräte-snmp)). Auf den Geräten Lesezugriff nur für `10.0.0.20` erlauben.
- **Syslog** der Geräte an `10.0.0.20:514` schicken; Ironwatch ordnet sie über die IP-Adresse zu.
- **Web-Checks** für alle öffentlichen Adressen (Zertifikatsablauf inklusive), **Port-Checks** für Mail, VPN
  usw., **Ping** für Geräte ohne SNMP ([Details](connecting.md#5-web--port--und-ping-checks)).

## 13. Standort-Collectoren

Für Kundennetze, die die Ironwatch-VM nicht erreicht: auf einem Linux-Rechner mit Docker im Kundennetz (ein
Raspberry Pi reicht)

```bash
curl -fsSL https://example.com/ironwatch/install/collector.sh | sudo IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=kunde-a bash
```

Der Collector verbindet sich ausgehend per HTTPS über den Proxy. Danach in Geräten, Checks und Erweiterungen unter
*Abfrage durch* auswählen ([Details](connecting.md#6-standort-collectoren-für-entfernte-netze)).

## 14. Alarmregeln, Log-Regeln, Wartungsfenster

- *Einstellungen → Alarmregeln*: Schwellen und Dauer der eingebauten Regeln prüfen
  ([Details](administration.md#alarmregeln)). Die Sicherheitsregeln (*Sicherheitsereignis*, *Aktiv ausgenutzte
  Schwachstelle*, *Ohne Herstellersupport*) sind an.
- **Log-Regeln** für wiederkehrende Probleme, am schnellsten aus dem Log-Explorer mit **Als Alarmregel**, z. B.
  „failed password“ ab 10 Treffern in 5 Minuten ([Details](administration.md#log-regeln)).
- **Log-Verarbeitung:** E-Mail-Adressen, IP-Adressen und Passwörter in Logs maskieren, bevor sie den Server
  verlassen, und Felder wie Antwortzeiten herauslösen ([Details](administration.md#log-verarbeitung)).
- **Wartungsfenster** für geplante Arbeiten (Updates, Neustarts), damit niemand nachts geweckt wird
  ([Details](using.md#wartungsfenster)).

## 15. Betrieb absichern

- **Sicherung** der Volumes `ironwatch_secrets` und `ironwatch_pg-data` täglich, die übrigen nach Bedarf
  ([Sicherung](operations.md#sicherung)). Ohne `ironwatch_secrets` lassen sich gespeicherte Zugangsdaten nicht
  mehr entschlüsseln.
- **Externer Watchdog**, der meldet, wenn Ironwatch selbst ausfällt ([Watchdog](operations.md#watchdog)).
- **Updates:** neues Release laut [Aktualisieren](operations.md#aktualisieren) – Wartungsfenster, Sicherung, Deploy-
  Paket entpacken, `docker compose pull && docker compose up -d`. Agenten laufen weiter.
- **Aufbewahrung** an den Speicher anpassen: `VM_RETENTION`, `VL_RETENTION` ([Aufbewahrung](operations.md#aufbewahrung)).

## Abnahme-Checkliste

- [ ] Weboberfläche über `https://example.com/ironwatch/` erreichbar, Version unten auf der Seite stimmt
- [ ] Wazuh-Dashboard über `https://example.com/wazuh/` erreichbar
- [ ] Admin mit eigenem Passwort und 2FA, persönliche Konten angelegt
- [ ] Jeder Kanal hat einen erfolgreichen **Test senden**; Eskalationskanal einmal mit einem Testalarm geprüft
- [ ] Alle Server in der Übersicht *online*, unter *Sicherheit* mit verbundenem Agenten und Schwachstellen
- [ ] *Einstellungen → Integrationen*: Wazuh verbunden, Threat Intelligence mit aktuellem Stand
- [ ] Docker-Hosts zeigen ihre Container, der Proxmox-Host seine Gäste im Dashboard
- [ ] SNMP-Geräte und Checks grün, Syslog im Log-Explorer sichtbar
- [ ] Firewall: von außerhalb der freigegebenen Netze sind `8090`, `8443`, `1514`, `1515` nicht erreichbar
- [ ] Sicherung läuft und wurde einmal testweise zurückgespielt
- [ ] Externer Watchdog eingerichtet

## Häufige Stolpersteine

| Symptom | Ursache |
|---|---|
| Proxy liefert 503, lokal geht `curl` auf `:8090` | Firewall der VM (`DOCKER-USER`) oder des Hypervisors lässt den Proxy nicht durch |
| Seite lädt ohne Styles, Links ohne `/ironwatch` | Proxy schneidet den Pfad ab oder `IRONWATCH_BASE_PATH` fehlt |
| Anmeldung klappt, aber man fliegt sofort raus | `IRONWATCH_COOKIE_SECURE=true` bei Zugriff über HTTP |
| Server da, aber unter *Sicherheit* kein Agent | `1514`/`1515` gesperrt oder Installationsbefehl über den Proxy-Hostnamen kopiert (Schritt 7) |
| Wazuh-Indexer startet nicht | `vm.max_map_count` nicht gesetzt oder zu wenig RAM |
| Proxmox-Erweiterung: *Verbindung testen* läuft in einen Timeout | Port `8006` vom Ironwatch-Host aus gesperrt |
| Docker-Container fehlen | Agent ohne `IRONWATCH_DOCKER=1` installiert oder kein Profil mit *Docker-Container* |

Weitere Hinweise: [Fehlersuche](operations.md#fehlersuche).
