# Installation

[Handbuch](README.md) · [English](../en/installation.md)

## Voraussetzungen

| | Minimum | Hinweise |
|---|---|---|
| Host | Linux-Server oder VM (Debian/Ubuntu empfohlen); Docker Desktop reicht zum Testen | 64 Bit |
| Software | Docker Engine mit Compose v2 | `docker compose version` |
| RAM | ca. 1 GB ohne Wazuh, ca. 6 GB mit Wazuh | gemessen im Leerlauf: ca. 0,6 GB Ironwatch, ca. 3,5 GB Wazuh |
| Festplatte | 20 GB + Daten | abhängig von Anzahl der Systeme und Aufbewahrung, siehe [Betrieb](operations.md#aufbewahrung) |
| Kernel-Einstellung (nur mit Wazuh) | `vm.max_map_count=262144` | `sysctl -w vm.max_map_count=262144`, dauerhaft in `/etc/sysctl.d/` |

Ausgelegt ist Ironwatch auf bis zu ca. 100 überwachte Systeme auf einem kleinen VPS (4 vCPU, 8 GB RAM, mit Wazuh).

## Installieren

Das Deploy-Paket des neuesten Releases herunterladen – Compose-Datei und ihre Konfigurationsdateien, kein
Quellcode – und die Konfiguration anlegen:

```bash
curl -fsSL https://github.com/marcwoge/infrastructure-monitoring/releases/latest/download/ironwatch-deploy.tar.gz | tar xz
cd ironwatch
cp .env.example .env
```

In `.env` **nur** das Initial-Passwort des Admins setzen:

```ini
IRONWATCH_ADMIN_PASSWORD=ein-langes-passwort
```

Optional: `COMPOSE_PROFILES=` leer lassen, wenn das Security-Modul Wazuh nicht gebraucht wird.

```bash
docker compose up -d
docker compose ps        # alle Dienste "running"/"healthy", "init" mit (0) beendet
```

Der erste Start dauert einige Minuten (die Images werden geladen, der Container `init` erzeugt alle internen
Passwörter und Zertifikate). Danach `http://<server>:8080` öffnen. Die installierte Version steht unten auf
jeder Seite.

> **Aus einem Git-Clone** funktioniert der Ordner `deploy/` genauso. Dazu einen Release-Tag auschecken
> (`git checkout vX.Y.Z`): Die Compose-Datei eines Releases startet immer genau die Images dieses Releases.
> Die Images heißen `ghcr.io/marcwoge/ironwatch-core` und `ghcr.io/marcwoge/ironwatch-gateway` (amd64 und
> arm64); selbst bauen siehe [Aus dem Quellcode bauen](operations.md#aus-dem-quellcode-bauen).
> Ab 0.1.21 sind sie signiert (cosign) – prüfen: [Images verifizieren](operations.md#images-verifizieren).

> **Das Initial-Passwort gilt nur einmal.** Beim ersten Login muss ein eigenes Passwort vergeben werden;
> danach wird der Wert in `.env` ignoriert. Admin-Passwort verloren? Siehe [Fehlersuche](operations.md#fehlersuche).

## Erste Schritte

1. Als `admin` **anmelden** und ein eigenes Passwort vergeben.
2. *Einstellungen → Benachrichtigungen*: **Adresse der Weboberfläche** eintragen (für Links in Meldungen) und
   mindestens einen **Kanal** anlegen (E-Mail, Telegram, Push, Webhook). **Test senden** drücken.
3. *Einstellungen → Mandanten & Agenten*: einen **Mandanten** anlegen (z. B. die eigene Firma oder den ersten
   Kunden), dann ein **Agent-Token** dafür. Ironwatch zeigt fertige Installationsbefehle an.
4. Den Befehl auf dem ersten Server ausführen – siehe [Systeme anbinden](connecting.md). Nach etwa einer Minute
   erscheint der Server in der Übersicht.
5. *Einstellungen → Geräte & Checks*: einen Web-Check für die eigene Homepage anlegen – er läuft im zentralen
   Collector, es muss nichts installiert werden.
6. *Einstellungen → Benutzer*: Konten für Kolleginnen und Kollegen anlegen, statt `admin` zu teilen.

## Netzwerk-Ports

| Port | Richtung | Zweck |
|---|---|---|
| `8080/tcp` (`IRONWATCH_HTTP_PORT`) | Browser, Agenten, Collectoren → Ironwatch | Weboberfläche, API, Agentendaten, Installer |
| `8089/tcp` (`NTFY_PORT`) | Handys → Ironwatch | mitgelieferter ntfy-Push-Server (nur bei Push) |
| `514/udp+tcp` (`SYSLOG_PORT`) | Geräte → Ironwatch | Syslog an den zentralen Collector (nur für von hier erreichbare Geräte) |
| `1514/tcp`, `1515/tcp` | Server → Ironwatch | Wazuh-Agenten (nur mit Security-Modul): 1514 Ereignisse, 1515 Registrierung |
| `127.0.0.1:8443` (`WAZUH_DASHBOARD_PORT`) | lokal / Reverse Proxy → Ironwatch | Wazuh-Dashboard (nur mit Security-Modul); standardmäßig an localhost gebunden, siehe `WAZUH_DASHBOARD_BIND` |
| `127.0.0.1:8428`, `127.0.0.1:9428` | nur lokal | Oberflächen von VictoriaMetrics / VictoriaLogs zur Fehlersuche (Anmeldung: [Betrieb](operations.md#victoriametrics-und-victorialogs)) |

Agenten und Collectoren bauen nur **ausgehende** Verbindungen zu Ironwatch auf; auf den überwachten
Systemen muss nichts freigegeben werden.

Die Wazuh-Registrierung (`1515/tcp`) verlangt ein Passwort, das Ironwatch erzeugt (siehe
[Systeme anbinden → Registrierungspasswort](connecting.md#registrierungspasswort-security-modul)). Trotzdem
gilt: Port `1515` per Firewall auf die Netze der überwachten Server beschränken und nach dem Einrichten ganz
schließen, wenn keine neuen Server mehr dazukommen. Bereits registrierte Agenten brauchen nur `1514/tcp`.

## HTTPS

Einen Reverse Proxy mit TLS vor Port 8080 setzen (Caddy, nginx, Traefik, Load Balancer …) und in `.env`:

```ini
IRONWATCH_COOKIE_SECURE=true
```

danach `docker compose up -d`. Der Proxy muss Hostnamen und Schema weitergeben (`Host` / `X-Forwarded-Host`,
`X-Forwarded-Proto`). Ironwatch vertraut diesen Headern von Proxys in privaten Netzen (10/8, 172.16/12,
192.168/16, fc00::/7) und nutzt sie für Installationsbefehle und Links. Die Client-Adresse (Anmeldebremse,
Audit-Log) ist der rechteste Eintrag in `X-Forwarded-For`, der nicht von einem solchen Proxy stammt. Mit
`IRONWATCH_TRUSTED_PROXIES=10.0.0.5/32` (Adresse des Proxys) vertraut Ironwatch nur noch diesem; dann können auch
Clients im eigenen Netz, die Port 8080 direkt ansprechen, keine falsche Adresse vorgeben. Kommt die Anfrage laut
`X-Forwarded-Proto` über HTTPS, sind die Cookies automatisch `Secure`.

Ohne TLS gehen Installationsskripte, Agent-Tokens und die Watchdog-Konfiguration (mit den Zugangsdaten der
Benachrichtigungskanäle) im Klartext über das Netz. Ist die Adresse, unter der Ironwatch aufgerufen wird,
`http://` und nicht privat (keine private, Loopback- oder Link-Local-IP, kein Name ohne Punkt oder mit `.local`,
`.lan`, `.internal`, `.home.arpa` …), zeigen die Installationsbefehle in der Oberfläche und die Installer selbst
eine Warnung. Namen werden dabei nicht aufgelöst: Ein öffentlich aussehender Name, der intern auf eine private
Adresse zeigt, löst die Warnung ebenfalls aus.

> **Sicherheitsrelevant:** Setzen Sie `IRONWATCH_TRUSTED_PROXIES` bei jeder Installation hinter einem Reverse
> Proxy auf dessen Adresse. Mit dem Standard kann jeder Client aus einem privaten Netz eine beliebige
> Client-Adresse vorgeben und so die Anmeldebremse pro Adresse umgehen. Als Rückfall begrenzt Ironwatch
> Fehlanmeldungen zusätzlich pro Proxy (100 in 15 Minuten über alle Clients, die er weiterreicht); wird diese
> Grenze erreicht, steht im Log des Core ein Hinweis mit der Proxy-Adresse.

Beispiel mit Caddy auf demselben Host (Zertifikat automatisch von Let's Encrypt):

```
monitoring.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

Beispiel für nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    client_max_body_size 20m;
}
```

Ironwatch dann nur lokal veröffentlichen: `IRONWATCH_HTTP_PORT=127.0.0.1:8080`. Anschließend die **Adresse der
Weboberfläche** unter *Einstellungen → Benachrichtigungen* anpassen und neue Installationsbefehle verwenden
(sie enthalten die Adresse).

Für Push über HTTPS den ntfy-Port genauso veröffentlichen und `NTFY_BASE_URL` setzen.

### Unter einem Pfad

Muss sich Ironwatch einen Hostnamen mit anderen Diensten teilen, läuft es auch unter einem Pfad wie
`https://example.com/ironwatch/`. Den Pfad in `deploy/.env` eintragen (mit führendem, ohne abschließenden
Schrägstrich) und den Gateway mit `docker compose up -d` neu starten:

```
IRONWATCH_BASE_PATH=/ironwatch
```

Den Reverse Proxy so einstellen, dass er `/ironwatch` und alles darunter **mit unverändertem Pfad** an
Ironwatch weiterleitet (Pfad nicht abschneiden); Ironwatch entfernt ihn selbst. `/ironwatch` ohne
abschließenden Schrägstrich wird auf `/ironwatch/` umgeleitet. Beispiel für nginx:

```nginx
location /ironwatch/ {
    proxy_pass http://127.0.0.1:8080;   # ohne Pfad hinter der Adresse: der Pfad bleibt erhalten
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    client_max_body_size 20m;
}
```

Installationsbefehle, Single Sign-On und Links in Benachrichtigungen enthalten dann den Pfad. Der direkte
Zugriff auf den Port ohne Pfad funktioniert weiter. Der Wazuh-Agent verbindet sich mit dem Hostnamen aus dem
Installationsbefehl auf den Ports 1514/1515: Leitet der Reverse Proxy diese Ports nicht weiter, die
Installationsbefehle für Server mit Security-Modul über die direkte Adresse (`http://<server>:8080`) kopieren.

Das **Wazuh-Dashboard** (Security-Modul) lässt sich genauso unter einem eigenen Pfad veröffentlichen, z. B.
`https://example.com/wazuh/`: `WAZUH_DASHBOARD_BASE_PATH=/wazuh` setzen, `docker compose up -d` ausführen und
den Reverse Proxy `/wazuh` unverändert an `https://127.0.0.1:8443` weiterleiten lassen (das Dashboard nutzt ein
selbstsigniertes Zertifikat des Stacks). Danach die Adresse unter *Einstellungen → Integrationen →
Adresse des Wazuh-Dashboards* eintragen.

Die Anmeldung am Dashboard ist das `admin`-Konto des Indexers, deshalb ist der Port standardmäßig an
`127.0.0.1` gebunden. Ein Reverse Proxy auf **demselben** Host erreicht ihn dort. Ein Proxy auf einem **anderen**
Host braucht `WAZUH_DASHBOARD_BIND` auf eine erreichbare Adresse (die LAN-IP oder `0.0.0.0`); den Port dann per
Firewall auf den Proxy beschränken.

## Konfiguration (`deploy/.env`)

Alles andere wird in der Weboberfläche eingestellt.

| Variable | Standard | Bedeutung |
|---|---|---|
| `IRONWATCH_ADMIN_PASSWORD` | – (Pflicht) | Passwort von `admin` beim allerersten Start, mind. 10 Zeichen |
| `IRONWATCH_HTTP_PORT` | `8080` | Port (oder `adresse:port`) der Weboberfläche |
| `COMPOSE_PROFILES` | `security` | `security` = Wazuh starten; leer = ohne Wazuh |
| `IRONWATCH_COOKIE_SECURE` | `false` | `true`, wenn per HTTPS ausgeliefert |
| `IRONWATCH_BASE_PATH` | – | Pfad hinter einem Reverse Proxy, z. B. `/ironwatch` ([Unter einem Pfad](#unter-einem-pfad)) |
| `IRONWATCH_TRUSTED_PROXIES` | `private_ranges` | Adresse(n) des Reverse Proxys, dessen `X-Forwarded-*` vertraut wird, z. B. `10.0.0.5/32`; **sicherheitsrelevant**, hinter einem Proxy immer setzen |
| `NTFY_PORT` | `8089` | Port des mitgelieferten Push-Servers |
| `NTFY_BASE_URL` | – | öffentliche Adresse des Push-Servers, z. B. `https://push.example.com` |
| `NTFY_UPSTREAM_BASE_URL` | – | z. B. `https://ntfy.sh` für sofortige Zustellung auf iOS (braucht `NTFY_BASE_URL`) |
| `SYSLOG_PORT` | `514` | Syslog-Port des zentralen Collectors |
| `WAZUH_DASHBOARD_PORT` | `8443` | Wazuh-Dashboard |
| `WAZUH_DASHBOARD_BIND` | `127.0.0.1` | Adresse, auf der der Dashboard-Port veröffentlicht wird; für einen Reverse Proxy auf einem anderen Host auf eine erreichbare Adresse (oder `0.0.0.0`) setzen |
| `WAZUH_DASHBOARD_BASE_PATH` | – | Pfad des Wazuh-Dashboards hinter einem Reverse Proxy, z. B. `/wazuh` |
| `VM_RETENTION` | `90d` | Aufbewahrung der Metriken |
| `VL_RETENTION` | `30d` | Aufbewahrung der Logs |
| `IRONWATCH_SUBNET` | `10.182.0.0/24` | Docker-Netz; nur ändern, wenn es mit eigenen Netzen kollidiert |
| `IRONWATCH_REGISTRY` | `ghcr.io/marcwoge` | woher die Images geladen werden, z. B. ein eigener Mirror |
| `IRONWATCH_VERSION` | Release der Compose-Datei | legt andere Images fest; normalerweise nicht setzen, siehe [Aktualisieren](operations.md#aktualisieren) |

## Weiter

[Systeme anbinden →](connecting.md)
