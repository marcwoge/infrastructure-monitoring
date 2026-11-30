# Systeme anbinden

[Handbuch](README.md) · [English](../en/connecting.md)

Alle Daten kommen auf drei Wegen zu Ironwatch:

| Was | Wie | Installiert wo |
|---|---|---|
| Windows- und Linux-Server | **Agent** (Grafana Alloy) | auf jedem Server |
| Netzwerkgeräte (SNMP, Syslog), Webseiten, Ports, Ping | **Collector** | zentraler Collector ist Teil des Stacks; optional **Standort-Collector** in entfernten Netzen |
| Ironwatch selbst | eingebaute Selbstüberwachung | nichts zu tun |

Agenten und Collectoren brauchen nur **ausgehenden** HTTP(S)-Zugriff auf den Web-Port von Ironwatch. Ihre
Konfiguration wird zentral verwaltet: Auf dem System liegen nur eine kleine Startkonfiguration und das Token;
alles Weitere holt der Agent von Ironwatch und gleicht es jede Minute ab.

## 1. Mandant und Agent-Token anlegen

*Einstellungen → Mandanten & Agenten*

1. **Mandant anlegen** – Name (z. B. „Beispiel GmbH") und Kurzname (z. B. `beispiel`; Kleinbuchstaben, Ziffern, Bindestrich).
2. **Agent-Token** für diesen Mandanten erstellen und die Art wählen: **Server** oder **Standort-Collectoren**
   (Abschnitt 6). Das Token (`iw_…`) wird **einmalig** zusammen mit fertigen Installationsbefehlen angezeigt –
   jetzt kopieren. Tokens werden nur als Hash gespeichert; ein verlorenes Token lässt sich nicht erneut anzeigen,
   einfach ein neues erstellen.

Das Token legt serverseitig den Mandanten fest. **Sperren** eines Tokens trennt sofort alle Agenten, die es nutzen.
Ein Server-Token kann nicht die Konfiguration eines Standort-Collectors (SNMP-Zugangsdaten) abrufen und umgekehrt.
Tokens, die vor Ironwatch 0.1.17 erstellt wurden, erscheinen als *Server und Standort-Collectoren (alt)*; diese durch
getrennte Tokens ersetzen.

### Agent-Schlüssel: ein System je Name

Alle Systeme eines Mandanten teilen sich sein Token, und jedes System meldet seinen Namen selbst. Damit sich ein
kompromittiertes System nicht als ein anderes ausgeben und dessen Konfiguration (Datenbankverbindungen,
SNMP-Zugangsdaten, Werte von Erweiterungen) abrufen kann, erhält jedes System beim ersten Kontakt einen eigenen
**Agent-Schlüssel** (`ik_…`). Ironwatch bindet den Namen an diese Installation (und an ihre Art, Server oder
Collector); Abrufe für diesen Namen ohne den Schlüssel werden abgewiesen (HTTP 403).

- Der Schlüssel liegt neben dem Token: Linux `/etc/alloy/ironwatch-agent-key`, Windows
  `C:\ProgramData\Ironwatch\agent-key`, Standort-Collector `/opt/ironwatch-collector/key/agent-key`. Erneutes
  Ausführen des Installers behält ihn.
- *Einstellungen → Agenten*, Spalte **Bindung**: *Agent-Schlüssel* – mit Schlüssel gebunden; *Ohne Schlüssel* – vor
  Ironwatch 0.1.17 installiert (Installer erneut ausführen); *Freigegeben* – das nächste System mit diesem Namen
  übernimmt ihn.
- **System neu aufgesetzt** (oder einen Collector auf einen früher genutzten Namen umbenannt)? Sein Schlüssel ist
  weg, Ironwatch weist es ab. In *Einstellungen → Agenten* bei ihm **Bindung zurücksetzen** klicken; der nächste
  Kontakt bindet den Namen neu und erhält einen neuen Schlüssel.
- *Einstellungen → Mandanten & Agenten* zeigt unter **Genutzt von**, welche Systeme ein Token verwenden.
- **Agent-Schlüssel verlangen** (*Einstellungen → Agenten*) weist Systeme ohne Schlüssel ab. Bei neuen
  Installationen ist es eingeschaltet; nach einem Update von einer älteren Version einschalten, sobald alle
  Agenten ihren Schlüssel haben – das ist der wichtigste Härtungsschritt für Agenten.
- Der erste Kontakt gewinnt: Wer ein Token des Mandanten hat (etwa von einem kompromittierten System), kann einen
  Namen belegen, bevor das echte System installiert wird. Jede neue Bindung (`agent.bound`) und jede Abweisung
  wegen fremdem Schlüssel oder falscher Art (`agent.refused`, höchstens einmal je Stunde und Grund) steht deshalb
  im **Audit-Log** (*Einstellungen → Audit-Log*). Wird ein frisch installiertes System abgewiesen, dort prüfen, wer
  den Namen gebunden hat, dann die Bindung zurücksetzen und bei Verdacht das Token des Mandanten erneuern.

## 2. Agent auf Servern installieren

Der **Standort** ist optional und frei wählbar (z. B. `hq`); er hilft beim Filtern und bei Profilen.

### Linux (Debian, Ubuntu)

```bash
curl -fsSL https://monitoring.example.com/install/linux.sh | sudo IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=hq IRONWATCH_WAZUH_PASSWORD=… bash
```

Installiert Grafana Alloy aus dem offiziellen Paket-Repository, den Wazuh-Agenten (wenn das Security-Modul
aktiv ist; abschaltbar mit `IRONWATCH_WAZUH=0`) und startet beide als systemd-Dienste. Alloy läuft als Benutzer
`alloy` mit Lesezugriff auf das Journal. `IRONWATCH_WAZUH_PASSWORD` gibt es nur mit Security-Modul, siehe
[Registrierungspasswort](#registrierungspasswort-security-modul).

Der Installer vertraut den Signaturschlüsseln der Grafana- und Wazuh-Repositories nur, wenn ihr Fingerabdruck dem
im Skript hinterlegten entspricht (Grafana `B53A E77B ADB6 30A6 8304 6005 963F A277 1045 8545`, Wazuh
`0DCF CA55 47B1 9D2A 6099 5060 96B3 EE5F 2911 1145`), und bricht sonst ab. Alloy und der Wazuh-Agent werden in
genau den von Ironwatch gepinnten Versionen installiert und festgehalten (`apt-mark hold`); erneutes Ausführen des
Installationsbefehls nach einem Ironwatch-Update hebt sie auf die neuen Versionen.

### Windows Server (PowerShell als Administrator)

```powershell
& ([scriptblock]::Create((irm https://monitoring.example.com/install/windows.ps1))) -Token iw_… -Site hq -WazuhPassword …
```

Installiert Alloy und – außer mit `-NoWazuh` – den Wazuh-Agenten als Windows-Dienste (mit automatischem
Neustart bei Fehlern). Für die Verteilung auf viele Server das Skript speichern und als
**GPO-Computer-Startskript** mit denselben Parametern ausführen; mehrfaches Ausführen schadet nicht.

Der Installer prüft den Alloy-Installer und das Wazuh-MSI vor dem Start gegen fest hinterlegte SHA-256-Summen der
gepinnten Versionen und bricht bei Abweichung ab. Zusätzlich meldet er eine fehlende oder fremde
Authenticode-Signatur (Grafana Labs bzw. Wazuh, Inc) als Warnung.

### Registrierungspasswort (Security-Modul)

Wazuh nimmt neue Agenten nur mit dem **Registrierungspasswort** an. Ironwatch erzeugt es bei der Installation;
es steht nicht in den öffentlichen Installationsskripten. In den Installationsbefehlen der Oberfläche
(*Einstellungen → Agenten* und nach dem Erstellen eines Tokens) setzt **Registrierungspasswort einsetzen** es
ein – jeder Abruf wird im Audit-Log vermerkt.

Der Installer fragt Ironwatch mit dem Agent-Token nach der **Wazuh-Gruppe des Mandanten**
(`ironwatch-<kurzname>`) und registriert den Wazuh-Agenten darin. Über diese Gruppe ordnet Ironwatch die
Sicherheitsereignisse und Schwachstellen dem Mandanten zu: Haben zwei Mandanten ein System gleichen Namens, sieht
jeder nur die Befunde seines eigenen Systems.

Das Passwort gilt für alle Mandanten. Befehle mit Passwort daher nur an vertrauenswürdige Administratoren
weitergeben und Port `1515` nach dem Einrichten der Server per Firewall auf deren Netze beschränken
(siehe [Installation → Netzwerk-Ports](installation.md#netzwerk-ports)).

### Was immer erfasst wird

| Linux | Windows |
|---|---|
| CPU, Arbeitsspeicher, Dateisysteme, Netzwerk, Last, Laufzeit | CPU, Arbeitsspeicher, Laufwerke, Netzwerk, Laufzeit |
| fehlgeschlagene systemd-Dienste | automatisch startende Dienste, die nicht laufen |
| systemd-Journal (mit Schweregrad), `/var/log/*.log` | Ereignisprotokolle *System*, *Anwendung*, *Sicherheit* (mit Schweregrad) |

**Container (LXC, z. B. unter Proxmox):** Im Container zeigen die CPU-Zähler den ganzen Host. Der Installer
erkennt den Container (`systemd-detect-virt -c`), Ironwatch zeigt dann die CPU-Auslastung des Containers selbst
(100 % = alle dem Container zugewiesenen Kerne). Vor 0.1.5 installierte Agenten bekommen das, wenn der Installer
noch einmal ausgeführt wird.

Nach etwa einer Minute erscheint der Server in der Übersicht und unter *Einstellungen → Agenten* mit dem
Konfigurationsstatus **Abgerufen**.

### Wenn Ironwatch nicht erreichbar ist

Der Agent holt seine Konfiguration jede Minute (Linux: systemd-Timer `ironwatch-module.timer`, Windows: geplante
Aufgabe *Ironwatch agent configuration*) und legt sie lokal ab. Ist Ironwatch nicht erreichbar – Wartung, Netzausfall,
Neustart beider Seiten –, startet und läuft der Agent mit der zuletzt geholten Konfiguration weiter und puffert:

- **Metriken** auf der Festplatte (bis zu 8 Stunden), danach werden sie nachgeliefert.
- **Logs** bis zu 3 Tage: Journal, Logdateien und Windows-Ereignisprotokolle werden angehalten und danach ab der
  gespeicherten Position weitergelesen. Wird der Agent während des Ausfalls neu gestartet, gehen die gerade
  wartenden Zeilen (höchstens einige Sekunden) verloren. Syslog von Geräten kann ein Collector nicht puffern.

Agenten, die vor 0.1.14 installiert wurden, brauchen Ironwatch beim Start; den Installationsbefehl einmal erneut
ausführen, dann gilt das Obige (der Server behält Identität und Daten).

## 3. Erkannt – mit einem Klick überwachen

Der Agent meldet jede Minute, was auf seinem System läuft: Docker, PostgreSQL, MySQL/MariaDB, Redis, MongoDB, SQL
Server, IIS sowie die Webserver nginx und Apache, HAProxy, Traefik und Caddy, Festplatten/RAIDs und die Windows-Rollen
Active Directory, DNS-Server, DHCP-Server und Hyper-V (nur die Namen, keine Daten). Was
noch nicht überwacht wird, erscheint unter *Einstellungen → Agenten* und auf der Detailseite des Systems (für
Administratoren) als **Erkannt – überwachen?**:

- **Docker, IIS, Webserver (Apache, nginx):** ein Klick auf **Überwachen**. Ironwatch legt ein Profil *Auto: … (Mandant)* an
  oder ergänzt es um das System.
- **Reverse Proxys (HAProxy, Traefik, Caddy):** ebenfalls ein Klick auf **Überwachen**; den Metrik-Endpunkt des Proxys
  einmal von Hand einschalten, siehe [Reverse Proxys](#reverse-proxys-haproxy-traefik-caddy).
- **Festplatten und RAID:** ein Klick auf **Überwachen**; unter Linux liest SMART erst nach `apt install
  smartmontools`, siehe [Festplatten und RAID](#festplatten-und-raid).
- **Windows-Serverrollen (Active Directory, DNS, DHCP, Hyper-V):** ein Klick auf **Überwachen**, je Rolle, siehe
  [Windows-Serverrollen](#windows-serverrollen-active-directory-dns-dhcp-hyper-v).
- **Datenbanken:** Ironwatch zeigt den einen Befehl, der dem Agenten Lesezugriff gibt – bei PostgreSQL unter Linux
  ohne Passwort (der Agent meldet sich als lokaler Benutzer `alloy` an), sonst mit einem zufällig erzeugten Passwort
  für einen Benutzer `ironwatch`. Befehl auf dem Server ausführen, dann **Jetzt überwachen**; die Verbindung wird
  verschlüsselt im Profil *Auto: … – System* gespeichert.
- **Docker ohne Zugriff:** Der Zugriff auf Docker entspricht Root-Rechten und wird deshalb nicht aus Ironwatch heraus
  vergeben: den Installationsbefehl einmal mit `IRONWATCH_DOCKER=1` ausführen, danach erscheint *Überwachen*.

Die Erkennung braucht Agenten ab 0.1.14 (älter: Installationsbefehl erneut ausführen).

## 3a. Profile: Datenbanken, IIS und Logdateien

![Agenten und Profile](../images/de/profiles.png)

*Einstellungen → Agenten → Profile*

Ein Profil ergänzt Prüfungen auf allen passenden Servern:

- **Gilt für:** Mandant (optional), Betriebssystem (Linux/Windows/alle), Standort (optional) und optional eine
  Liste von Servernamen.
- **Prüfungen:**

  | Prüfung | Einstellungen |
  |---|---|
  | Logdateien | absolute Pfade, einer pro Zeile, `*` erlaubt (z. B. `/opt/app/logs/*.log`, `D:\Apps\Log\*.txt`) |
  | IIS (Windows) | nichts – ergänzt IIS-Metriken und die IIS-Logdateien |
  | Microsoft SQL Server | Bezeichnung + Verbindung, z. B. `sqlserver://benutzer:passwort@localhost:1433` |
  | MySQL / MariaDB | Bezeichnung + Verbindung, z. B. `benutzer:passwort@(localhost:3306)/` |
  | PostgreSQL | Bezeichnung + Verbindung, z. B. `postgresql://benutzer:passwort@localhost:5432/postgres?sslmode=disable` |
  | Redis / Valkey | Bezeichnung + Verbindung, z. B. `redis://ironwatch:passwort@localhost:6379` – [Redis](#redis) |
  | MongoDB | Bezeichnung + Verbindung, z. B. `mongodb://ironwatch:passwort@localhost:27017/admin` – [MongoDB](#mongodb) |
  | Prometheus-Endpunkt | Bezeichnung (z. B. `nifi`) + Adresse der Metriken, z. B. `http://localhost:9090/metrics` oder `https://benutzer:passwort@localhost:8443/nifi-api/flow/metrics/prometheus` – jedes Tool mit Prometheus-Metriken, gelesen vom Agenten auf dem Server |
  | Docker-Container (Linux) | nichts – Status, CPU, Arbeitsspeicher, Netzwerk und Logs aller Container auf dem Server; braucht [Zugriff auf Docker](#docker-container) |
  | Apache (Linux) | Logdateien (Vorgabe `/var/log/apache2/*.log`), optional die Adresse der Status-Seite – [Webserver](#webserver-apache-nginx) |
  | nginx (Linux) | Logdateien (Vorgabe `/var/log/nginx/*.log`), optional die Metriken eines nginx-prometheus-exporter – [Webserver](#webserver-apache-nginx) |
  | HAProxy, Traefik, Caddy | optional die Adresse des Metrik-Endpunkts (leer = Vorgabe, siehe unten) – [Reverse Proxys](#reverse-proxys-haproxy-traefik-caddy) |

Die **Bezeichnung** (z. B. `erp-db`) erscheint in Alarmen und auf der Detailseite. Verbindungsdaten werden
verschlüsselt gespeichert und nie wieder angezeigt; beim Bearbeiten das Feld leer lassen, um sie zu behalten.
Auf der Datenbank am besten einen eigenen Überwachungsbenutzer mit Leserechten anlegen.

Änderungen erreichen die Agenten innerhalb einer Minute. Den Schweregrad von Logdatei-Zeilen erkennt Ironwatch
am ersten Level-Wort am Zeilenanfang (`ERROR`, `warn`, `level=info` …).

### Docker-Container

Das Modul **Docker-Container** zeigt auf der Detailseite eines Linux-Servers alle Container – Status, CPU
(100 % = ein Kern), Arbeitsspeicher, Compose-Projekt und Laufzeit – und sammelt ihre Logs ein (Log-Explorer,
Feld `container`). Stoppt ein Container, der mindestens 15 Minuten lief, gibt es den Alarm **Container läuft
nicht mehr**; gestoppte und entfernte Container bleiben 24 Stunden sichtbar.

Der Agent liest das über den Docker-Socket. Die Mitgliedschaft in der Gruppe `docker` entspricht
Root-Rechten auf dem Server und wird deshalb nicht automatisch vergeben. Bei der Installation freischalten:

```bash
curl -fsSL https://monitoring.example.com/install/linux.sh | sudo IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=hq IRONWATCH_DOCKER=1 bash
```

Mit dem containerd-Image-Store von Docker (Standard bei Neuinstallationen ab Docker 29) gibt der Installer der
Gruppe `docker` außerdem Zugriff auf den containerd-Socket (systemd-Drop-in
`/etc/systemd/system/containerd.service.d/ironwatch.conf`). Um den Zugriff nachträglich auf einem Server mit
bereits installiertem Agenten freizuschalten, den Installer einfach noch einmal mit `IRONWATCH_DOCKER=1`
ausführen – der Server behält seine Identität und Daten.

Danach das Modul einem Profil hinzufügen, das für den Server gilt.

### Redis

Das Modul **Redis / Valkey** liest die Kennzahlen aus `INFO` – auch von Valkey und Memurai. Die Detailseite des Systems
zeigt je Instanz Status, Version, belegten Speicher gegenüber `maxmemory` (mit Verdrängungsstrategie), Clients,
Schlüssel, verdrängte Schlüssel pro Sekunde, Rolle (Primär mit Zahl der Replikate oder Replikat), den Zustand der
Persistenz (letzter RDB-Snapshot und AOF-Schreibvorgang) und die Laufzeit, dazu Diagramme für Speicher, Clients und
Befehle pro Sekunde.

Alarme (Schwellen unter *Einstellungen → Alarmregeln*):

| Regel | Auslöser |
|---|---|
| **Datenbank nicht erreichbar** | der Agent erreicht Redis nicht (falsche Adresse, Passwort oder Rechte) |
| **Redis-Speicher fast voll** | mehr als 90 % von `maxmemory` belegt, 5 Minuten lang (ohne `maxmemory` greift stattdessen *Arbeitsspeicher*) |
| **Redis-Persistenz fehlgeschlagen** | letzter RDB-Snapshot (`BGSAVE`) oder AOF-Schreib-/Rewrite-Vorgang fehlgeschlagen – z. B. Platte voll oder keine Schreibrechte; Redis lehnt dann ggf. Schreibzugriffe ab |

**Erreichbarkeit:** Der Agent verbindet sich wie jeder Client, normalerweise lokal auf `localhost:6379`. Lauscht Redis
nur auf einer anderen Adresse (`bind` in `redis.conf`) oder einem Unix-Socket, die TCP-Adresse in die Verbindung
eintragen; mit TLS `rediss://…`. Läuft Redis in einem Container, muss der Port auf dem Host veröffentlicht sein
(z. B. `127.0.0.1:6379:6379`).

**Benutzer mit minimalen Rechten (Redis ab 6, ACL):** Ironwatch braucht nur `INFO` – keine Schlüssel, kein `CONFIG`
(der Agent ruft `CONFIG GET` bewusst nicht auf – dafür bräuchte er Rechte, mit denen er die ganze Konfiguration
samt Passwörtern lesen könnte):

```bash
redis-cli ACL SETUSER ironwatch on '>EIN-LANGES-ZUFÄLLIGES-PASSWORT' -@all +@connection +info +latency
redis-cli CONFIG REWRITE      # Benutzer dauerhaft in redis.conf speichern; mit aclfile stattdessen: redis-cli ACL SAVE
```

Ist für den Standardbenutzer ein Passwort gesetzt, `redis-cli` mit `--user`/`--pass` bzw. `-a` aufrufen. Verbindung im
Profil: `redis://ironwatch:PASSWORT@localhost:6379`. Sonderzeichen im Passwort URL-kodieren (`@` → `%40`).

**Ohne ACL:** Bei Redis vor 6 (nur `requirepass`) die Verbindung `redis://:PASSWORT@localhost:6379`; ohne Passwort
(nur lokal erreichbar) einfach `localhost:6379`.

Erkennt der Agent Redis (Linux: Port 6379, Windows: Dienst *Redis*/*Memurai*), zeigt **Erkannt – überwachen?** den
ACL-Befehl mit zufälligem Passwort.

### MongoDB

Das Modul **MongoDB** meldet, ob die Datenbank erreichbar ist (Liste *Datenbanken* auf der Detailseite und Alarm
**Datenbank nicht erreichbar**); der Agent liest dazu Server- und Replikatset-Status. Einen Benutzer mit der Rolle
`clusterMonitor` anlegen:

```bash
mongosh admin --eval 'db.createUser({user: "ironwatch", pwd: "EIN-LANGES-ZUFÄLLIGES-PASSWORT",
  roles: [{role: "clusterMonitor", db: "admin"}, {role: "read", db: "local"}]})'
```

Verbindung im Profil: `mongodb://ironwatch:PASSWORT@localhost:27017/admin` (mit TLS `…?tls=true`). Der Agent verbindet
sich direkt mit dieser einen Instanz, nicht mit dem ganzen Replikatset – auf jedem Mitglied einen Agenten mit eigenem
Profil einrichten. Erkannt wird MongoDB unter Linux an Port 27017, unter Windows am Dienst *MongoDB*.

### Webserver (Apache, nginx)

![Webserver-Reiter](../images/de/webserver.png)

Die Module **Apache** und **nginx** (Linux) lesen die Logdateien des Webservers und zerlegen jede Zeile der
Access-Logs in Felder: `method`, `path` (ohne Query-String), `status`, `bytes`, `referer` (ohne Query-String),
`user_agent`, `client_ip` und – bei Apaches `other_vhosts_access.log` – `vhost`. Ausgewertet wird das Combined- oder
Common-Log-Format, wie Apache und nginx es standardmäßig schreiben. Zeilen mit Status 5xx bekommen den Schweregrad
*error*, 4xx *warning*; Zeilen der Error-Logs behalten ihren Schweregrad. Daraus entsteht auf der Detailseite der Reiter
**Webserver** mit der Zugriffsstatistik (siehe [Bedienung](using.md#webserver)).

Erkennt der Agent `/var/log/apache2`, `/var/log/httpd` oder `/var/log/nginx`, reicht ein Klick auf **Überwachen**
(Profil *Auto: Apache (Mandant)* bzw. *Auto: nginx (Mandant)*). Wurden die Logs bisher als *Logdateien* im
gleichnamigen Auto-Profil gesammelt, ersetzt der Klick das Modul – die Dateien werden weiterhin nur einmal gelesen.

**Apache-Status (mod_status):** Der Agent liest zusätzlich die Status-Seite `http://127.0.0.1/server-status?auto` –
Anfragen pro Sekunde, belegte und freie Worker, Verbindungen, gesendete Daten, Laufzeit und Version. Unter Debian und
Ubuntu ist `mod_status` bereits eingeschaltet und nur lokal erreichbar. Sonst (z. B. RHEL, `/etc/httpd/conf.d/status.conf`):

```apache
<Location "/server-status">
    SetHandler server-status
    Require ip 127.0.0.1 ::1
</Location>
```

Danach `systemctl reload apache2` bzw. `systemctl reload httpd`. Die Seite nur für `127.0.0.1` freigeben – sie zeigt
die gerade bearbeiteten Anfragen samt Client-Adressen. Liegt sie woanders, die Adresse im Profil unter
**Status-Seite** eintragen (z. B. `http://127.0.0.1:8080/server-status`).

**nginx-Status (stub_status):** nginx liefert seine Kennzahlen nicht im Prometheus-Format. Wer Verbindungen und
Anfragen pro Sekunde sehen will, schaltet `stub_status` lokal ein und lässt den
[nginx-prometheus-exporter](https://github.com/nginx/nginx-prometheus-exporter) daraus Metriken machen:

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

Im Profil beim Modul nginx unter **Exporter-Metriken** `http://127.0.0.1:9113/metrics` eintragen. Die
Zugriffsstatistik braucht das nicht – sie kommt allein aus den Access-Logs.

**Datenschutz:** Client-Adressen, Referer und User-Agents sind personenbezogene Daten. Eine Regel unter
*Einstellungen → Log-Verarbeitung* mit **IPv4** bzw. **IPv6** im Modus **Pseudonym** ersetzt die Adresse in der
Zeile, bevor sie den Server verlässt; das Feld `client_ip` enthält dann nur noch das Pseudonym (z. B.
`<ip:1a2b3c4d5e6f>`), und die Top-Clients bleiben trotzdem zählbar. Query-Strings werden nicht in Felder übernommen,
stehen aber in der Logzeile selbst – bei Bedarf mit einer eigenen Maskierungsregel entfernen.

Die Alarmregel **Webserver: viele Serverfehler** meldet, wenn in den letzten 10 Minuten mehr als 10 % der Anfragen
(ab 20 Anfragen) mit 5xx beantwortet wurden; Schwelle und Dauer unter *Einstellungen → Alarmregeln*.

### Reverse Proxys (HAProxy, Traefik, Caddy)

Die Module **HAProxy**, **Traefik** und **Caddy** lesen die Prometheus-Metriken, die der Proxy selbst anbietet – ein
zusätzlicher Exporter ist nicht nötig. Der Agent holt sie jede Minute auf dem Server ab. Sie füllen den Reiter
**Webserver** des Systems (siehe [Ironwatch benutzen](using.md#webserver)): Zustand, Laufzeit und (HAProxy) Version,
Anfragen pro Sekunde, Serverfehler (5xx) pro Sekunde, offene Verbindungen und die Liste der Server hinter dem Proxy mit
ihrem Zustand; die Übersicht des Systems zeigt Anfragen, Anteil der Serverfehler, offene Verbindungen und wie viele
Server verfügbar sind.

| Modul | Vorgabe-Adresse | Anfragen | Verbindungen | Server |
|---|---|---|---|---|
| HAProxy (ab 2.4) | `http://127.0.0.1:8405/metrics` | Antworten aller Frontends | aktuelle Sitzungen der Frontends | Server je Backend (UP, DOWN, MAINT, DRAIN, NOLB) |
| Traefik (v2, v3) | `http://127.0.0.1:8080/metrics` | Anfragen aller Einstiegspunkte | offene Verbindungen | Server je Dienst (Health-Check) |
| Caddy (2.x) | `http://127.0.0.1:2019/metrics` | Anfragen je Server | laufende Anfragen | Upstreams des Reverse Proxys (Health) |

Liegt der Endpunkt woanders, seine Adresse im Profil unter **Metrik-Adresse** eintragen (Zugangsdaten als
`https://benutzer:passwort@host:port/metrics` werden zu Basic Auth und verschlüsselt gespeichert). Die Metrik-Endpunkte
enthalten keine Anfragedaten, verraten aber den Aufbau (Namen und Adressen von Backends und Servern): nur an
`127.0.0.1` oder ein internes Netz binden und nie im Internet veröffentlichen.

Alarme (*Einstellungen → Alarmregeln*):

- **Reverse Proxy: Backend ohne Server** (kritisch, nach 2 Minuten) – ein Backend von HAProxy ist DOWN oder ein Dienst
  von Traefik hat keinen gesunden Server mehr.
- **Reverse Proxy: Server ausgefallen** (Warnung, nach 5 Minuten) – ein Server hinter HAProxy oder Traefik bzw. ein
  Upstream von Caddy besteht seinen Health-Check nicht. Server eines ganz ausgefallenen Backends meldet schon der Alarm
  oben; HAProxy-Server in Wartung (MAINT) zählen nicht. Traefik und Caddy melden den Zustand nur für Dienste mit
  Health-Check.
- **Webserver: viele Serverfehler** – zählt auch die Proxys: mehr als 10 % der Antworten der letzten 10 Minuten mit 5xx
  (ab 20 Antworten). Der Alarm nennt das Modul (z. B. `haproxy`) als Betreff.

Findet der Agent `/etc/haproxy/haproxy.cfg`, `/etc/traefik`, `/etc/caddy/Caddyfile`, das Programm `haproxy`,
`traefik` bzw. `caddy` oder einen laufenden Prozess dieses Namens (auch in einem Docker-Container), bietet er das Modul
unter **Erkannt – überwachen?** an (Agenten, die vor diesen Modulen installiert wurden – für Proxys in Containern vor
Ironwatch 0.1.30 –: Installationsbefehl erneut ausführen). Den Endpunkt selbst einmal einschalten:

**Proxy in einem Container:** Der Agent liest den Endpunkt auf dem Host. Den Port des Endpunkts deshalb nur auf der
Loopback-Schnittstelle des Hosts veröffentlichen, z. B. in Docker Compose `- "127.0.0.1:8405:8405"`, und im Container auf
allen Schnittstellen des Containers lauschen lassen (`bind :8405`). Das Gateway von Ironwatch selbst (ebenfalls Caddy)
bietet der Agent nicht an.

**HAProxy:** HAProxy ab 2.4 mit eingebautem Prometheus-Exporter (im offiziellen Docker-Image und in den meisten
Distributionspaketen enthalten; prüfen mit `haproxy -vv | grep -i prometheus`). In `/etc/haproxy/haproxy.cfg` ein
eigenes Frontend ergänzen:

```haproxy
frontend prometheus
    bind 127.0.0.1:8405
    mode http
    http-request use-service prometheus-exporter if { path /metrics }
    no log
```

Mit `haproxy -c -f /etc/haproxy/haproxy.cfg` prüfen, dann `systemctl reload haproxy`. Der Zustand der Server braucht
Health-Checks (`check` an den `server`-Zeilen); ohne sie meldet HAProxy jeden Server als UP. Anfragen an dieses
Frontend (eine pro Minute) werden wie alle anderen gezählt.

**Traefik:** die Prometheus-Metriken einschalten. Traefik liefert sie standardmäßig auf seinem Einstiegspunkt
`traefik` (Port 8080, derselbe wie API/Dashboard) – diesen an die Loopback-Schnittstelle binden:

```bash
--metrics.prometheus=true
--entryPoints.traefik.address=127.0.0.1:8080
```

oder in `traefik.yml`:

```yaml
entryPoints:
  traefik:
    address: "127.0.0.1:8080"
metrics:
  prometheus: {}
```

Ein eigener Einstiegspunkt geht ebenso (`--entryPoints.metrics.address=127.0.0.1:8082`,
`--metrics.prometheus.entryPoint=metrics`); dann `http://127.0.0.1:8082/metrics` im Profil eintragen. Läuft Traefik in
Docker, den Port nur an die Loopback-Adresse des Hosts veröffentlichen (`-p 127.0.0.1:8080:8080`). Der Zustand der
Server (`up`/`down`) braucht einen Health-Check am Dienst (`loadBalancer.healthCheck`).

**Caddy:** die Metriken liegen auf dem Admin-Endpunkt (`localhost:2019`, standardmäßig nur lokal erreichbar). Die
HTTP-Metriken je Anfrage mit der globalen Option `metrics` am Anfang des Caddyfile einschalten (vor Caddy 2.9:
`servers { metrics }` in den globalen Optionen):

```caddyfile
{
	metrics
}
```

Danach `systemctl reload caddy`. Den Admin-Endpunkt nicht im Netz erreichbar machen – er kann die Konfiguration ändern.
Ist er abgeschaltet (`admin off`), die Metriken auf einer eigenen lokalen Site anbieten und deren Adresse im Profil
eintragen:

```caddyfile
http://127.0.0.1:9180 {
	metrics
}
```

Caddy zählt eine Anfrage einmal je Handler, den sie durchläuft (z. B. `subroute` und `reverse_proxy`); Ironwatch nimmt
je Server den Handler mit den meisten Anfragen, Anfragen werden also nicht doppelt gezählt. Der Zustand der Upstreams
braucht aktive oder passive Health-Checks in `reverse_proxy`.

### Festplatten und RAID

Das Modul **Festplatten und RAID** überwacht den Zustand der Festplatten und SSDs und der RAIDs eines Servers:

| System | Quelle | Werte |
|---|---|---|
| Linux | `smartctl` (smartmontools ab 7.0, JSON-Ausgabe) | SMART-Gesamtzustand, Vorausfall-Attribute (Pre-Fail), umgelagerte, schwebende und nicht korrigierbare Sektoren, NVMe-Verschleiß und Medienfehler, Temperatur, Betriebsstunden |
| Linux | `/proc/mdstat` | Software-RAID (mdadm): Zustand, fehlende oder ausgefallene Platten, Neuaufbau mit Fortschritt |
| Linux | `zpool status` | ZFS-Pools: Zustand (ONLINE, DEGRADED, FAULTED …), Resilver mit Fortschritt |
| Windows | `Get-PhysicalDisk`, Zuverlässigkeitszähler | Zustand der physischen Platten (Healthy/Warning/Unhealthy), Temperatur, Verschleiß, nicht korrigierte Lese-/Schreibfehler, Betriebsstunden |
| Windows | Storage Spaces | Speicherpools und Speicherplätze: Zustand, Reparatur mit Fortschritt |

Der Agent schlägt das Modul unter **Erkannt – überwachen?** vor, sobald `smartctl` installiert ist, ein Software-RAID
oder ein ZFS-Pool existiert (Linux) bzw. ein Speicherpool oder eine physische, nicht virtuelle Platte (Windows). In
Containern (LXC …) wird es nicht vorgeschlagen: Sie sehen die Platten des Hosts nicht – dort das Modul auf dem Host
selbst einrichten.

**Rechte:** Der Agent (Benutzer `alloy`) läuft ohne Root-Rechte und bekommt **keinen** Zugriff auf die Platten – SMART
lesen braucht Rohzugriff auf die Geräte, und wer den hat, kann auch Daten lesen oder Platten löschen. Stattdessen
installiert der Installer einen kleinen Dienst, der als root läuft und nur die Messwerte weitergibt:

- `ironwatch-disk-health.timer` startet alle 5 Minuten `/usr/local/lib/ironwatch/disk-health` (systemd-Dienst
  `ironwatch-disk-health.service`, ohne Netzwerk, System- und Home-Verzeichnisse schreibgeschützt).
- Der Dienst ruft `smartctl --json=g -a -n standby` für jede Platte aus `smartctl --scan` auf, liest `/proc/mdstat`
  und `zpool status` und schreibt nur die Werte nach `/var/lib/ironwatch/textfile/disk-health.prom` (Gruppe `alloy`,
  nur lesbar).
- Der Agent liest diese Datei mit dem Textfile-Collector – er ruft selbst nichts mit Root-Rechten auf, und es gibt
  keine sudo-Regel.
- Der Dienst liest die Platten nur, solange das Modul dem Server zugewiesen ist (er erkennt das an der Konfiguration
  des Agenten); sonst tut er nichts.
- Platten im Standby werden **nicht** aufgeweckt (`-n standby`). Ironwatch meldet dann ihre zuletzt gelesenen Werte
  weiter (bis zu 7 Tage, gekennzeichnet mit `ironwatch_disk_standby 1`; gespeichert unter
  `/var/lib/ironwatch/disk-health-state`, nur für root lesbar) – offene Alarme bleiben bestehen, statt beim
  Einschlafen zu enden und beim Aufwachen neu ausgelöst zu werden.
- Jede Platte trägt neben dem Gerätenamen (`/dev/sda`) ihre Seriennummer (ohne Seriennummer: WWN) als Label
  `serial`. Benennt der Kernel die Platten nach einem Neustart anders, vergleicht Ironwatch die Sektoren trotzdem
  mit den Werten derselben Platte.

Unter Windows erledigt das die geplante Aufgabe **Ironwatch disk health** (als SYSTEM, alle 5 Minuten); sie schreibt
nach `C:\ProgramData\Ironwatch\textfile`, das nur SYSTEM und Administratoren lesen dürfen.

**Einrichten unter Linux:**

```bash
sudo apt install smartmontools
```

Danach erscheint das Modul nach etwa einer Minute unter *Erkannt – überwachen?*. Für mdadm und ZFS ist nichts zu
installieren. Platten hinter einem Hardware-RAID-Controller meldet `smartctl --scan` je nach Controller einzeln (z. B.
MegaRAID als `/dev/bus/0:megaraid,2`); was der Controller verbirgt, sieht auch Ironwatch nicht – den Zustand des
Controllers selbst dann über dessen Werkzeug oder SNMP überwachen.

> Agenten, die vor diesem Modul installiert wurden, haben den Dienst noch nicht: den Installationsbefehl einmal erneut
> ausführen. Das System behält seine Identität und seine Daten.

**Alarmregeln** (unter *Einstellungen → Alarmregeln* anpassbar):

| Regel | Standard | Wann |
|---|---|---|
| **Festplatte: SMART-Fehler** | kritisch, sofort | SMART-Gesamtzustand „fehlgeschlagen“ oder ein Vorausfall-Attribut hat seine Schwelle erreicht; NVMe: kritische Warnung (z. B. Reserve unter der Schwelle); Windows: Zustand *Warning* oder *Unhealthy* |
| **Festplatte: neue defekte Sektoren** | Warnung, sofort | umgelagerte oder schwebende Sektoren (NVMe/Windows: nicht korrigierte Medienfehler) sind in den letzten 24 Stunden gestiegen; endet, wenn sie 24 Stunden gleich bleiben. Verglichen wird je Seriennummer, nicht je Gerätename; alte Werte einer neu angebundenen Platte zählen nicht |
| **SSD abgenutzt** | Warnung, ab 90 % | verbrauchter Anteil der vom Hersteller angegebenen Schreibmenge (NVMe *Percentage Used*, Windows *Wear*) |
| **Festplatte zu warm** | Warnung, ab 60 °C für 10 Minuten | Temperatur der Platte |
| **RAID/Pool beeinträchtigt** | kritisch, nach 2 Minuten | mdadm-Array mit fehlender oder ausgefallener Platte oder nicht gestartet, ZFS-Pool nicht ONLINE, Speicherpool oder Speicherplatz nicht *Healthy*. Der Metadaten-Container eines Firmware-RAIDs (Intel RST/IMSM, DDF) ist immer *inactive* und zählt nicht, nur die Arrays darin |
| **RAID wird neu aufgebaut** | Info | mdadm recovery/resync/reshape, ZFS resilver, Reparatur eines Speicherplatzes; eine Prüfung (mdadm check, ZFS scrub) zählt nicht |

Während eines Neuaufbaus ist das Array gleichzeitig *beeinträchtigt* – beide Alarme landen im selben Vorfall.

**Selbst prüfen** (auf dem Server):

```bash
sudo systemctl start ironwatch-disk-health.service
sudo cat /var/lib/ironwatch/textfile/disk-health.prom
```

### Container-Images prüfen (Trivy)

Das Modul **Container-Image-Prüfung** prüft die lokalen Docker-Images eines Linux-Servers mit
[Trivy](https://trivy.dev) auf bekannte Schwachstellen und hält zu jedem Image eine Stückliste (SBOM, CycloneDX)
vor. Die Funde sehen aus wie die des Sicherheitsmoduls – Schweregrad, CVSS, KEV und EPSS (mit Bedrohungsdaten),
korrigierte Version – plus Image, Tags, Digest und die Container, die es nutzen. Es funktioniert ohne das
Sicherheitsmodul (Wazuh).

**Ironwatch installiert Trivy nicht** und lädt nichts auf den Server: Installieren Sie es selbst aus dem
Paket-Repository von Trivy (siehe [Installationsanleitung von Trivy](https://trivy.dev/latest/getting-started/installation/)),
zum Beispiel unter Debian und Ubuntu:

```bash
sudo apt-get install -y wget gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install -y trivy
```

Mit Docker und `trivy` auf dem Server erscheint das Modul unter *Erkannt – überwachen?*; es lässt sich auch von Hand
in ein Profil aufnehmen (nur Linux). Ohne Trivy werden die Images trotzdem aufgelistet, und die Seite zeigt
**Trivy nicht installiert** – Fehlermeldungen im Log des Agents gibt es dafür nicht.

**So funktioniert es:**

- `ironwatch-image-scan.timer` startet stündlich `/usr/local/lib/ironwatch/image-scan` (systemd-Dienst
  `ironwatch-image-scan.service`, als root – Trivy liest die Images über den Docker-Socket – mit niedriger CPU- und
  I/O-Priorität, höchstens 2 GB Speicher vor dem Bremsen und höchstens 4 Stunden je Lauf). Solange das Modul dem
  Server nicht zugewiesen ist, tut er nichts.
- Er meldet die lokalen Images (Image-ID, Tags, Digests) und die daraus erzeugten Container an Ironwatch, das
  antwortet, welche Images zu prüfen sind: neue oder geänderte Images (andere Image-ID) sofort, die übrigen erneut
  nach dem **Prüfabstand** (Standard 24 Stunden, 1–168, im Modul einstellbar), damit neu veröffentlichte
  Schwachstellen auftauchen. Images laufender Container kommen zuerst; höchstens 10 Images je Lauf.
- Die Images werden **nacheinander** geprüft, jedes höchstens 15 Minuten:
  `trivy image --image-src docker --scanners vuln --list-all-pkgs --format json`. Gelesen werden nur lokale
  Images – aus einer Registry wird nichts geladen. Die SBOM entsteht aus demselben Bericht
  (`trivy convert --format cyclonedx`), ohne zweite Prüfung. Trivy hält seine Schwachstellendatenbank in
  `/var/cache/ironwatch/trivy` und aktualisiert sie selbst (von seinen üblichen Spiegeln; der Server braucht
  Internetzugang oder einen eingerichteten Spiegel, siehe Trivys Doku zu abgeschotteten Umgebungen).
- Die Berichte gehen mit Token und Agent-Schlüssel des Agents an Ironwatch (`POST /agent/images…`). Eine Prüfung,
  die abbricht oder fehlschlägt, behält die bisherigen Funde und wird so angezeigt; ein Upload, den Ironwatch
  ablehnt, steht im Journal von `ironwatch-image-scan.service`. Ein Image wird frühestens 6 Stunden später erneut
  angefordert. Nach jedem Lauf wird der Scan-Cache geleert (`trivy clean --scan-cache`, ab Trivy 0.53); die
  Schwachstellendatenbank bleibt.
- Images ohne Tag und ohne Container (verwaiste Schichten früherer Builds) bleiben außen vor.

Auf der Seite **Sicherheit** listet die Karte **Container-Images** die Systeme mit dem Zustand ihres Scanners, die
Images mit ihren Schwachstellen, dem behebbaren Anteil, dem SBOM-Download (CycloneDX-JSON) und die Funde – standardmäßig
die laufender Container, kritisch und hoch, nach Priorität geordnet wie beim Sicherheitsmodul (aktiv ausgenutzte
zuerst, dann EPSS, Schweregrad, CVSS). Auch die Detailseite eines Systems zeigt seine Images.

**Alarmregel** **Verwundbares Container-Image** (kritisch, sofort): Ein laufender Container nutzt ein Image mit einer
aktiv ausgenutzten Schwachstelle (CISA KEV, braucht Bedrohungsdaten) oder einer kritischen, die eine neuere Version
behebt. Kritische Funde ohne Fix lösen keinen Alarm aus – dagegen hilft nur Abwarten. Ein Alarm je Image; die
Benachrichtigung nennt die CVEs und die Container. Er endet 30 Minuten, nachdem das Image neu gebaut, aktualisiert
oder entfernt wurde.

Wird das Modul vom Server entfernt oder der Agent gelöscht, verschwinden seine Images, Funde und Alarme mit (binnen
5 Minuten). Ironwatch nimmt Berichte nur für Images an, die es zur Prüfung angefordert hat, behält höchstens 20.000
Funde je Image und SBOMs bis 32 MB.

> Agents, die vor diesem Modul installiert wurden, haben den Dienst noch nicht: Installationsbefehl einmal erneut
> ausführen.

**Selbst nachsehen** (auf dem Server):

```bash
sudo /usr/local/lib/ironwatch/image-scan inventory
sudo systemctl start ironwatch-image-scan.service && journalctl -u ironwatch-image-scan.service -n 20
```

### Windows-Serverrollen (Active Directory, DNS, DHCP, Hyper-V)

Für Windows-Server mit diesen Rollen gibt es je ein Modul. Der Agent schlägt jedes unter **Erkannt – überwachen?**
vor, sobald die Rolle installiert ist (erkannt am Dienst der Rolle: `NTDS`, `DNS`, `DHCPServer`, `vmms`):

| Modul | Werte |
|---|---|
| **Active Directory** | Replikation mit jedem Partner-Domänencontroller je Namenskontext (Fehlversuche in Folge, letzter Fehlercode, aus `repadmin /showrepl /csv`), Zeitabweichung zum PDC-Emulator (`w32tm /stripchart`), SYSVOL und NETLOGON freigegeben (`SysvolReady`) |
| **DNS-Server** | beantwortet der Server seine Forward-Zonen (SOA-Abfrage an 127.0.0.1, höchstens 20 Zonen); Abfragen, Antworten und Fehler aus den Leistungsindikatoren (Collector `dns` des Agenten) |
| **DHCP-Server** | je IPv4-Bereich: aktiv, vergebene und freie Adressen, Belegung in Prozent; je Failover-Beziehung: Partner, Modus, Zustand; Leistungsindikatoren (Collector `dhcp`) |
| **Hyper-V** | VMs nach Zustand, je VM: läuft, Heartbeat, Hyper-V-Replikat (Modus, Zustand, Integrität), Anzahl und Alter des ältesten Prüfpunkts |

Die Dienste der Rollen (NTDS, DNS, Netlogon, KDC, DFSR, DHCPServer, vmms …) überwacht Ironwatch ohnehin: Ein
automatisch startender Dienst, der nicht läuft, löst die Regel **Dienst läuft nicht** aus.

**Wie gesammelt wird:** Die geplante Aufgabe **Ironwatch server roles** (als SYSTEM, alle 5 Minuten) fragt nur die
Rollen ab, die dem Server in Ironwatch zugewiesen sind, und schreibt die Werte nach
`C:\ProgramData\Ironwatch\roles` (nur SYSTEM und Administratoren), wo der Agent sie mit dem Textfile-Collector liest.

- **Nur lesend:** Die Aufgabe ruft ausschließlich Abfragen auf (`repadmin /showrepl`, `w32tm /stripchart`, CIM,
  `Get-DhcpServerv4Scope`, `Get-VM` …) und ändert nichts an AD, DNS, DHCP oder den VMs.
- **Mit Zeitlimit:** Jede Abfrage hat eine eigene Zeitgrenze (15–60 Sekunden); hängt eine, liefern die anderen Rollen
  trotzdem ihre Werte, und die Aufgabe endet spätestens nach 4 Minuten.
- **Ohne Zugangsdaten:** Sie läuft auf dem Server selbst als SYSTEM – auf einem Domänencontroller hat das Konto die
  nötigen Leserechte, für die übrigen Rollen genügt die lokale Berechtigung.
- Schlägt eine Abfrage fehl (Modul fehlt, Zeitlimit), meldet die Rolle `ironwatch_server_role_query_ok 0` statt
  Werten. Aus fehlenden Werten entstehen keine Fachalarme, dafür nach 30 Minuten die Warnung **Serverrolle nicht
  abfragbar**.

**Voraussetzungen:** `repadmin` und `w32tm` bringt ein Domänencontroller mit. Für DHCP und Hyper-V nutzt die Aufgabe
die PowerShell-Module der Rollen, die der Server-Manager beim Hinzufügen der Rolle mit installiert. Fehlen sie
(Rolle per `Install-WindowsFeature` ohne `-IncludeManagementTools`):

```powershell
Install-WindowsFeature RSAT-DHCP          # DHCP-Server
Install-WindowsFeature Hyper-V-PowerShell # Hyper-V
```

> Agenten, die vor diesen Modulen installiert wurden, haben die Aufgabe noch nicht: den Installationsbefehl einmal
> erneut ausführen. Das System behält seine Identität und seine Daten.

**Alarmregeln** (unter *Einstellungen → Alarmregeln* anpassbar):

| Regel | Standard | Wann |
|---|---|---|
| **Active Directory: Replikation fehlerhaft** | kritisch, ab 1 für 15 Minuten | die Replikation von einem Partner-DC ist öfter in Folge fehlgeschlagen als die Schwelle (Fehlversuche): Standard ab dem zweiten in Folge, ein einzelner beim Neustart eines Partners löst nichts aus; 0 meldet schon den ersten |
| **Active Directory: SYSVOL nicht freigegeben** | Warnung, nach 30 Minuten | SYSVOL oder NETLOGON nicht freigegeben oder SYSVOL nicht bereit (`SysvolReady`) |
| **DHCP-Bereich fast voll** | Warnung, ab 90 % für 10 Minuten | ein aktiver Bereich hat mehr als diesen Anteil seiner Adressen vergeben |
| **DHCP-Failover gestört** | Warnung, nach 15 Minuten | eine Failover-Beziehung ist nicht im Zustand *Normal* (z. B. *CommunicationInterrupted*, *PartnerDown*) |
| **Hyper-V-Replikation kritisch** | kritisch, nach 10 Minuten | Hyper-V-Replikat meldet die Integrität einer VM als *kritisch* (*Warnung* löst nichts aus) |
| **VM-Heartbeat verloren** | Warnung, nach 5 Minuten | eine laufende VM sendet keinen Heartbeat mehr, nachdem er da war (*LostCommunication*). VMs ohne Integrationsdienste (*NoContact*) und ausgeschaltete VMs werden nicht bewertet |
| **Alter Hyper-V-Prüfpunkt** | Info, ab 7 Tagen | ältester Prüfpunkt einer VM; Wiederherstellungspunkte von Hyper-V-Replikat zählen nicht, liegen gebliebene Prüfpunkte von Sicherungsprogrammen schon |
| **Serverrolle nicht abfragbar** | Warnung, nach 30 Minuten | die Abfrage einer zugewiesenen Rolle schlägt fehl (`ironwatch_server_role_query_ok 0`: PowerShell-Modul fehlt, Zeitlimit …) – solange können ihre übrigen Alarme nicht auslösen |

**Selbst prüfen** (PowerShell als Administrator auf dem Server):

```powershell
Start-ScheduledTask -TaskName "Ironwatch server roles"
Get-Content C:\ProgramData\Ironwatch\roles\server-roles.prom
```

## 4. Netzwerkgeräte (SNMP)

*Einstellungen → Geräte & Checks → Netzwerkgeräte*

| Feld | Bedeutung |
|---|---|
| Name | Anzeige in Ironwatch (Buchstaben, Ziffern, `. _ -`) |
| Adresse | IP-Adresse oder Hostname |
| Abfrage durch | **Zentraler Collector** (Gerät vom Ironwatch-Host erreichbar) oder ein **Standort-Collector** |
| Abgefragte Daten | `system` (Name, Laufzeit), `if_mib` (Schnittstellen/Datenverkehr), `apcups`, `printer_mib`, `synology`, `mikrotik`, `ubiquiti_unifi`, `paloalto_fw`, `cisco_wlc` |
| SNMP-Version | v2c (Community) oder v3 (Benutzer, Authentifizierung und Verschlüsselung) |

Jedes Gerät bekommt eine eigene Detailseite (Datenverkehr je Schnittstelle, Antwortzeit, Schnittstellenstatus)
und einen Alarm, wenn es nicht mehr antwortet. Alle 30 Minuten werden außerdem seine LLDP- und CDP-Nachbartabellen
gelesen (nur lesend, mit denselben Zugangsdaten) – für die [Topologiekarte](using.md#topologiekarte); Geräte ohne
LLDP/CDP haben einfach keine Nachbarn.

### Syslog

Das Syslog der Geräte an den Collector schicken, der sie abfragt (UDP oder TCP Port 514; RFC 3164 oder 5424).
Ironwatch ordnet die Meldungen über die IP-Adresse dem Gerät zu; sie erscheinen im Log-Explorer unter dem
Gerätenamen und Mandanten. Das gilt auch für Geräte aus einem [Erweiterungspaket](extensions.md) vom Typ
Netzwerkgerät, deren Adresse eine IP-Adresse ist; das Paket kann Regeln mitbringen, die aus den Meldungen Felder machen.

#### Unbekannte Absender

Meldungen von Absendern, die (noch) nicht als Gerät eingerichtet sind, werden trotzdem gespeichert – unter dem
Hostnamen aus der Meldung:

- **Standort-Collector:** immer beim Mandanten des Collectors. Das Gateway setzt auf alles, was ein
  Standort-Collector schickt, den Mandanten seines Tokens; ein Collector kann keinen anderen wählen.
- **Zentraler Collector:** beim Mandanten, der unter *Einstellungen → Geräte & Checks → Syslog von unbekannten
  Absendern* eingestellt ist. Ohne Einstellung bleiben die Meldungen ohne Mandanten und sind nur für Benutzer ohne
  Mandanten-Einschränkung sichtbar. Die Einstellung gilt ab dem nächsten Konfigurationsabruf des Collectors
  (≤ 1 Minute) für neue Meldungen; eingerichtete Geräte behalten ihren eigenen Mandanten.

Darunter steht die Liste der unbekannten Absender (IP-Adresse, Hostname, Collector, Mandant, zuerst/zuletzt
gesehen, Anzahl, letzte Meldung) der letzten 24 Stunden, 7 oder 30 Tage. **Als Gerät hinzufügen** öffnet das
Geräteformular mit Name, Adresse, Collector und Mandant vorbelegt; nach dem Speichern erhalten neue Meldungen
Gerätenamen und Mandanten des Geräts. Bereits gespeicherte Meldungen behalten ihren Mandanten.

Die Liste steht auch im Log-Explorer (*Logs → Syslog von unbekannten Absendern*). Benutzer mit
Mandanten-Einschränkung sehen dort nur Absender ihrer Mandanten, Absender ohne Mandanten gar nicht.

## 5. Web-, Port- und Ping-Checks

*Einstellungen → Geräte & Checks → Web- und Port-Checks*

| Art | Ziel | Misst |
|---|---|---|
| Webseite (HTTP/HTTPS) | `https://www.example.com` | Erfolg (2xx), Antwortzeit, HTTP-Status, **Tage bis zum Ablauf des TLS-Zertifikats** |
| Port (TCP) | `mail.example.com:25` | Port erreichbar, Antwortzeit |
| Ping | Host oder IP-Adresse | erreichbar, Antwortzeit |

**Zentraler Collector** für Ziele im Internet oder von Ironwatch aus erreichbar, ein Standort-Collector für
interne Ziele eines Kunden.

## 6. Standort-Collectoren für entfernte Netze

Für Kundennetze, die Ironwatch nicht erreicht, je Standort einen Collector auf einem beliebigen Linux-Rechner mit
Docker in diesem Netz installieren. Er braucht ein Agent-Token der Art **Standort-Collectoren**; der Befehl
erscheint nach dem Erstellen:

```bash
curl -fsSL https://monitoring.example.com/install/collector.sh | sudo IRONWATCH_TOKEN=iw_… IRONWATCH_SITE=filiale1 bash
```

Optional: `IRONWATCH_COLLECTOR_NAME` (Standard `collector-<hostname>`), `IRONWATCH_SYSLOG_PORT` (Standard 514).
Der Collector erscheint danach in der Auswahl *Abfrage durch* bei Geräten, Checks und Erweiterungs-Geräten.

Der Befehl startet drei Container: `ironwatch-collector` (Grafana Alloy: SNMP, Syslog, Checks), `ironwatch-collector-config`
(holt die Konfiguration jede Minute, der Collector läuft bei einem Ausfall von Ironwatch damit weiter) und
`ironwatch-runner` (fragt die Geräte von [Erweiterungen](extensions.md) in diesem Netz ab; Host-Netzwerk, damit
lokale Namen wie `fritz.box` funktionieren; läuft auf x86-64 und ARM64, z. B. Raspberry Pi). Erneutes Ausführen des
Befehls aktualisiert beide. Logs: `docker logs ironwatch-runner`. Das Skript enthält die SHA-256-Summe des
Runners, den Ironwatch ausliefert, und installiert ihn nur, wenn die heruntergeladene Datei dazu passt.

### Netzwerk-Erkennung

Ein Standort-Collector kann sein Netz nach Zeitplan durchsuchen und die gefundenen Geräte auflisten, damit neue
Geräte in einem Kundennetz nicht unbemerkt bleiben. Einrichten unter *Einstellungen → Netzwerk-Erkennung*: Collector
wählen und eintragen

- **Bereiche**: IPv4-Bereiche in CIDR-Schreibweise, einer je Zeile – nur private Netze (10/8, 172.16/12,
  192.168/16), je Bereich höchstens /22 (1024 Adressen), 16 Bereiche je Collector. Öffentliche Bereiche werden
  abgelehnt, ebenso 100.64.0.0/10 (Carrier-Grade-NAT und Overlay-VPNs, deren Adressen anderen gehören).
- **Ausgenommen**: Adressen oder Bereiche, die nie geprüft werden (z. B. empfindliche Steuerungen).
- **TCP-Ports**: eine kurze Liste, die an jeder Adresse geprüft wird (Standard 22, 23, 80, 443, 445, 502, 631, 3389,
  3493, 8006, 8007, 8080, 8443, 9100, 9419, 49000; höchstens 32).
- **Prüfungen je Sekunde** (Standard 100) und **Zeitplan** (Standard täglich; *Jetzt starten* beginnt einen Lauf
  innerhalb einer Minute). Ein Lauf darf höchstens 3 Stunden dauern; eine Einrichtung, deren Prüfungen allein mehr
  als 2 Stunden bräuchten (Adressen × Ports ÷ Rate), wird abgelehnt.
- **SNMP-Lese-Zugangsdaten** (Communities für v1/v2c, Benutzer für v3), der Reihe nach an jedem gefundenen Host
  versucht. Sie werden verschlüsselt gespeichert und nur mit dem Lauf an den Collector gegeben; kommt ein Bereich
  hinzu, müssen sie erneut eingegeben werden.

Ein Lauf, vollständig in Ironwatchs eigenem Go-Code (kein externer Scanner): ICMP-Echo an jede Adresse,
TCP-Verbindungsversuche auf die Portliste (ein offener Port oder ein Reset zeigt einen Host), dann die ARP-Tabelle des
Collectors – in direkt angeschlossenen Netzen findet sie auch Hosts, deren Firewall alles verwirft – und zuletzt
Reverse-DNS und die SNMP-Systemgruppe (`sysName`, `sysDescr`, `sysObjectID`) jedes gefundenen Hosts. Antwortet
mindestens die Hälfte der Adressen eines Bereichs nur mit einem Reset, weist eine Firewall dazwischen für sie ab;
Resets zählen in diesem Bereich dann nicht (der Runner protokolliert das), nur Echo-Antworten, offene Ports und
ARP-Einträge. Ironwatch ergänzt
den Hersteller der MAC-Adresse (IEEE-Register, mitgeliefert), schätzt Gerätetyp und passendes Erweiterungspaket (nach
sysObjectID, Hersteller und offenen Ports) und markiert Geräte, die schon überwacht werden (als Gerät,
Erweiterungs-Gerät, Check oder Agent mit dieser Adresse oder diesem Namen). Ein Gerät wird an seiner MAC-Adresse
erkannt, eine neue Adresse per DHCP behält also seinen Eintrag. MAC-Adressen sind nur in den eigenen Netzen des
Collectors sichtbar: Hinter einem Router erkennt Ironwatch ein Gerät an seiner Adresse. Ebenso ein Gerät mit
zufälliger (lokal verwalteter) MAC-Adresse, etwa Telefone mit privater WLAN-Adresse – die Liste markiert es mit
*zufällige MAC*, und eine geänderte MAC-Adresse legt keinen neuen Eintrag an.

Die Liste unter *Gefundene Geräte* zeigt je Gerät erstes und letztes Auftreten, Adresse, MAC und Hersteller,
DNS-Namen, offene Ports und SNMP-Identität, gefiltert nach Collector und Status. Aktionen: **Überwachen** öffnet das
Formular des passenden Pakets (oder eines SNMP-Geräts) mit Name, Adresse und Collector; **Bekannt** und
**Ignorieren** nehmen das Gerät von der Prüfliste; **Alle als bekannt markieren** erledigt das für alle neuen Geräte
eines Collectors, etwa nach dem ersten Lauf. Auf Mandanten beschränkte Benutzer sehen nur die Geräte ihrer Mandanten
(API); Operatoren dürfen den Status ändern, die Einrichtung nur Administratoren.

Die Alarmregel **Unbekanntes Gerät im Netzwerk** (Warnung) meldet Geräte, die weder überwacht noch als bekannt oder
ignoriert markiert sind und innerhalb von zwei Intervallen ihres Collectors (plus einer Stunde) gesehen wurden –
einmal je Gerät, benannt nach seiner MAC-Adresse (sonst seiner Adresse), nicht bei jedem Lauf. Ein Gerät, das einen
Lauf verpasst, oder ein Lauf, der an der Zeitgrenze abbricht, lässt den Alarm bestehen. Sie ist je Collector aus, bis
*Bei unbekannten Geräten alarmieren* eingeschaltet wird; prüfen Sie vorher den ersten Lauf. Der Alarm endet, wenn das
Gerät geprüft oder überwacht wird oder zwei Intervalle lang nicht gesehen wurde.

> **Durchsuchen Sie nur Netzwerke, die Sie selbst betreiben oder für die der Kunde es Ihnen erlaubt hat – am besten
> schriftlich.** Ein Lauf schickt Verbindungsversuche an jede Adresse der Bereiche; Systeme zur Angriffserkennung
> (IDS) und Firewalls können ihn als Portscan melden oder den Collector sperren. Informieren Sie die Betreiber des
> Netzes vorher, lassen Sie die Adresse des Collectors im IDS zu, halten Sie die Rate in empfindlichen Netzen (z. B.
> Industriesteuerungen) niedrig und nehmen Sie Geräte aus, die nicht angesprochen werden dürfen.

Der Runner braucht Ironwatch 0.1.36 oder neuer (Installationsbefehl des Collectors erneut ausführen). ICMP nutzt
einen Raw-Socket, den der Runner-Container standardmäßig hat; ohne ihn läuft der Suchlauf mit TCP und ARP weiter.
Der Runner versucht etwa eine halbe Stunde lang, einen Bericht zuzustellen; ein Lauf ohne Bericht nach 4 Stunden gilt
als verloren und wird erneut vergeben. Logs: `docker logs ironwatch-runner`.

### Netzwerk-Schwachstellenscans (Greenbone / OpenVAS)

Wenn Sie eine **Greenbone Community Edition** oder **OpenVAS** betreiben, übernimmt Ironwatch die Ergebnisse ihrer
Scans und zeigt sie neben den anderen Schwachstellen. Ironwatch installiert, bündelt oder steuert Greenbone nicht und
startet keine Scans: Planen Sie die Scan-Aufgaben wie gewohnt in Greenbone. Ironwatch liest den **letzten
abgeschlossenen Bericht jeder Scan-Aufgabe** über das Greenbone Management Protocol (GMP) – nur lesende Befehle
(`get_version`, `authenticate`, `get_tasks`, `get_reports`).

**Einrichtung**

1. **Ein Greenbone-Benutzer mit Leserechten.** Legen Sie in Greenbone einen Benutzer für Ironwatch an
   (*Administration → Benutzer*) mit der Rolle *Observer* und tragen Sie ihn bei den Scan-Aufgaben, die Ironwatch
   übernehmen soll, als Beobachter ein (*Scans → Aufgaben → Bearbeiten → Beobachter*). Schreibrechte braucht
   Ironwatch nie.
2. **GMP erreichbar machen.** gvmd lauscht standardmäßig auf einem Unix-Socket. Entweder
   - lassen Sie gvmd zusätzlich per TCP mit TLS lauschen (`gvmd --listen=<Adresse> --port=9390`, Zertifikate z. B.
     von `gvm-manage-certs -a`; den Port per Firewall beschränken), oder
   - lesen Sie den Socket mit einem Standort-Collector auf dem Greenbone-Host: Geben Sie dessen Container
     `ironwatch-runner` Zugriff auf den Socket (einbinden, z. B. `-v /run/gvmd/gvmd.sock:/run/gvmd/gvmd.sock`) und
     tragen Sie den Socket-Pfad als Adresse ein.
3. **Verbindung anlegen** unter *Einstellungen → Greenbone*:
   - **Mandant**: der Mandant, dessen Systeme die Scans abdecken. *Alle Mandanten* (nur Administratoren) ordnet
     mandantenübergreifend zu; Ergebnisse, deren Adresse oder Name zu Systemen mehrerer Mandanten passt, sehen dann
     nur Administratoren.
   - **Gelesen von**: der Ironwatch-Server oder der Runner eines Standort-Collectors dieses Mandanten, wenn gvmd in
     einem entfernten Netz steht (der Collector braucht Ironwatch 0.1.37 oder neuer: Installationsbefehl erneut
     ausführen).
   - **gvmd-Adresse**: `host:port` (meist Port 9390) oder der Socket-Pfad (nur Collector).
   - **GMP-Benutzer und Passwort** aus Schritt 1. Sie werden verschlüsselt gespeichert, nur an den Leser der
     Verbindung gegeben und nie von der API zurückgegeben oder protokolliert. Eine geänderte Adresse oder
     abgeschaltete TLS-Prüfung verlangt das Passwort erneut.
   - **TLS-Prüfung** ist standardmäßig an. Bei einem Zertifikat Ihrer eigenen CA fügen Sie das CA-Zertifikat (PEM)
     ein. Schalten Sie die Prüfung nur in einem vertrauenswürdigen Netz ab.
   - **Aufgabenfilter** (optional): ein GMP-Filter für die Aufgaben, z. B. `tag=ironwatch` oder `name~prod`.
   - **Mindest-QoD** (Erkennungsqualität, Standard 70 wie in Greenbone): Ergebnisse, bei denen Greenbone unsicher ist
     – etwa eine aus einem Banner gelesene Version bei zurückportierten Korrekturen –, werden ausgelassen, um
     Fehlalarme zu begrenzen.
   - **Import**-Abstand (Standard stündlich; *Jetzt importieren* holt innerhalb einer Minute).

Der Server erreicht gvmd über denselben Netzwerkschutz wie Erweiterungen: Loopback und das eigene Netz des Stacks sind
gesperrt, solange ein Administrator sie nicht unter *Einstellungen → Erweiterungen* erlaubt.

**Was übernommen wird.** Ergebnisse mit einem CVSS-Wert über 0 (Log-Meldungen und in Greenbone als Fehlalarm
markierte Ergebnisse fallen weg; die Übersteuerungen von Greenbone gelten), mit Adresse, Hostname, Port, NVT (OID und
Name), Schweregrad und CVSS-Wert, QoD, CVEs und der empfohlenen Lösung. Ein Ergebnis, das im nächsten Bericht fehlt,
wird entfernt; ein fehlgeschlagener Import behält die bisherigen Ergebnisse und zeigt den Fehler unter
*Einstellungen → Greenbone*. Höchstens 50.000 Ergebnisse je Verbindung werden übernommen, die schwersten zuerst
(alle Berichte werden nach Schweregrad absteigend gelesen, die leichtesten Ergebnisse über der Grenze fallen weg). Ein
so gekürzter Import – auch bei mehr als 500 passenden Aufgaben – ist als *zu viele Ergebnisse* markiert und entfernt
keine bisherigen Ergebnisse, da die ausgelassenen noch bestehen können; engen Sie den Aufgabenfilter ein oder erhöhen
Sie die QoD-Schwelle.

**Zuordnung zu Systemen.** Ironwatch ordnet jede gescannte Adresse einem überwachten System des Mandanten der
Verbindung zu – einem Agent-System, einem SNMP-Gerät oder einer Erweiterungsinstanz: zuerst über die Adresse (von
Geräten und Erweiterungsinstanzen), dann über den vollen Hostnamen, den Greenbone meldet, dann – bei Agent-Systemen,
die ohne Domäne benannt sind, etwa `web01` – über den ersten Teil dieses Namens (`web01.example.org`). Kurznamen von
Geräte- oder Erweiterungsadressen zählen nie. Passen mehrere Systeme, gewinnen die am Standort des lesenden
Collectors; sonst bleibt das Ergebnis ohne System und ist als *mehrere Systeme passen* markiert. Ergebnisse ohne
System werden gesondert gelistet (*Sicherheit → Netzwerk-Schwachstellenscans → Ohne überwachtes System*), damit
unverwaltete Hosts nicht untergehen. Die Zuordnung wird alle paar Minuten aktualisiert, wenn Systeme hinzukommen
oder wegfallen.

> **Überlappende private Netze.** Verschiedene Mandanten nutzen oft dieselben privaten Adressen (z. B.
> 192.168.1.10). Eine Verbindung für *alle Mandanten* ordnet eine private, CGNAT- oder Link-local-Adresse daher nur
> dann einem System zu, wenn auch der von Greenbone gemeldete Hostname dasselbe System nennt; die Adresse allein
> könnte zu einem nicht überwachten Host im Netz eines anderen Mandanten gehören. Solche Ergebnisse bleiben ohne
> System und nur für Administratoren aller Mandanten sichtbar. Geben Sie jedem Mandanten mit überlappenden Netzen
> eine eigene Verbindung (eine mandantenbezogene Verbindung vertraut Adressen innerhalb ihres Mandanten).

Die Funde erscheinen unter *Sicherheit* mit KEV und EPSS wie die anderen Schwachstellen (siehe
[Bedienung → Sicherheit](using.md#sicherheit)). Die Alarmregel **Netzwerk-Schwachstelle** meldet sich einmal je
System und gescannter Adresse mit hohen oder kritischen Funden oder Funden mit aktiv ausgenutzter CVE (CISA KEV).
Funde auf Agent-Systemen zählen außerdem in der [Sicherheitsbewertung](using.md#sicherheitsbewertung-und-compliance)
wie die Schwachstellen des Sicherheitsmoduls (jede CVE einmal je System).

## 7. Weitere Geräte und Tools

Alles mit HTTP-API – Router wie die FRITZ!Box, Elasticsearch, Kibana, Speichersysteme, Anwendungen – wird über ein
**Erweiterungspaket** angebunden: *Einstellungen → Erweiterungen*. Siehe [Erweiterungen](extensions.md).

## Systeme entfernen

Soll ein Server nicht mehr überwacht werden, zuerst den Agenten auf dem Server deinstallieren, danach das System
in Ironwatch entfernen. Läuft der Server weiter, vorher ein [Wartungsfenster](using.md#wartungsfenster) für ihn
eintragen – sonst löst die Deinstallation einen Alarm „nicht erreichbar“ aus.

### Agent unter Windows deinstallieren

In einer **Windows PowerShell** als Administrator (`Uninstall-Package` gibt es in PowerShell 7 nicht):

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

Alternativ **Alloy** und **Wazuh Agent** unter *Einstellungen → Apps* deinstallieren und die drei Ordner löschen.

### Agent unter Linux (Debian, Ubuntu) deinstallieren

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

`wazuh-agent` gibt es nur, wenn der Security-Agent mitinstalliert wurde; sonst meldet apt ihn als nicht installiert.

### Standort-Collector entfernen

Auf dem Docker-Host am Standort:

```bash
sudo docker rm -f ironwatch-collector ironwatch-collector-config ironwatch-runner
sudo docker volume rm ironwatch-collector-data
sudo rm -rf /opt/ironwatch-collector
```

### System in Ironwatch entfernen

- Ein stillgelegter Server meldet weiter „nicht erreichbar“, bis er entfernt wird: Übersicht → Systemliste →
  **Entfernen** (bei Offline-Systemen, nur für Administratoren). Es bleibt entfernt, bis es wieder Daten sendet.
- *Einstellungen → Agenten*: den Eintrag des Agenten entfernen (gibt auch seinen Namen und Agent-Schlüssel frei).
  Das Token sperren, wenn kein anderer Server es mehr nutzt (*Genutzt von* in der Token-Liste).
- Mit dem Security-Modul bleibt der Agent zusätzlich in Wazuh registriert (angezeigt als *disconnected*). Im
  Wazuh-Dashboard entfernen (*Agents management → Summary*) oder im Ordner `deploy/`:

```bash
docker compose exec wazuh.manager /var/ossec/bin/manage_agents -l         # Liste: ID und Name
docker compose exec wazuh.manager /var/ossec/bin/manage_agents -r 001     # per ID entfernen
```

### Ältere Wazuh-Agenten einem Mandanten zuordnen

Wazuh-Agenten, die vor Ironwatch 0.1.17 registriert wurden, gehören zu keiner Mandantengruppe. Ironwatch ordnet
sie weiter über den Hostnamen zu – aber nur, wenn es ein System dieses Namens in genau einem Mandanten gibt.
Sonst sehen nur Administratoren ihre Befunde. Abhilfe: den Installer erneut ausführen oder den Agenten der
Gruppe zuweisen (im Ordner `deploy/`; die Gruppe legt Ironwatch beim ersten Installer-Aufruf des Mandanten an,
sonst `-a -g ironwatch-beispiel -q` vorab):

```bash
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i 001 -g ironwatch-beispiel -q
```

## Weiter

[Bedienung →](using.md)
