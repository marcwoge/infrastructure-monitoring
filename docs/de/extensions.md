# Erweiterungen

[Handbuch](README.md) · [English](../en/extensions.md)

Erweiterungen binden Geräte, Dienste und Anzeigen an, die Ironwatch nicht von Haus aus kennt – einen Router,
ein Speichersystem, eine Anwendung mit HTTP-API – **ohne Programmierung und ohne zusätzlichen Container**. Ein
Paket ist eine einzelne YAML- (oder JSON-)Datei. Ironwatch liest sie und

- zeigt für jedes hinzugefügte Gerät bzw. jeden Dienst ein **Formular** (Adresse, Benutzer, Passwort …),
- **fragt es ab** – mit der eingebauten Abfrage-Engine (HTTP/HTTPS, JSON, XML/SOAP, Text, Prometheus-Format,
  SNMP v1/v2c/v3, Network UPS Tools),
- wertet die **Syslog-Meldungen** von Netzwerkgeräten aus, wenn das Paket Regeln dafür mitbringt,
- speichert die Werte wie alle anderen Metriken, zeigt **Kennzahlen und Diagramme auf der Detailseite** und in
  **Dashboards**,
- wertet die **Alarmregeln** aus, die das Paket mitbringt.

Pakete enthalten keinen ausführbaren Code, nur Beschreibungen; das Hochladen ist daher sicher. Passwörter aus
dem Formular werden verschlüsselt gespeichert.

## Erweiterungen nutzen

![Erweiterungen](../images/de/extensions.png)

*Einstellungen → Erweiterungen*

- **Katalog:** fertige Pakete aus dem [Erweiterungs-Katalog](../../extensions/) – *Installieren* klicken. Gibt es
  eine neuere Version, zeigt der Knopf *Aktualisieren auf …*. Der Standardkatalog ist der Stand des
  Repositorys zum Release-Tag der laufenden Version (z. B. `v0.1.21`), nicht der `main`-Branch: Neue Pakete
  erscheinen mit dem nächsten Update von Ironwatch. Er ist in Ironwatch eingebaut und braucht keinen Zugriff
  auf GitHub (auch ohne Internetzugang nutzbar). Unter *Katalog und Netzzugriff* lässt sich ein anderer
  Katalog eintragen (z. B. eines Partners).
- **Update verfügbar:** Ironwatch vergleicht die installierten Pakete einmal pro Stunde mit dem Katalog. Ein Paket
  mit neuerer Version bekommt auf seiner Karte das Kennzeichen *Update auf … verfügbar*, und die Alarmregel
  *Erweiterungs-Update verfügbar* (Warnung, unter *Einstellungen → Alarmregeln*) meldet es den Kanälen der
  Administratoren **einmal je neuer Version** – nicht bei jeder Prüfung erneut und auch nicht erneut, wenn der
  Katalog zwischendurch nicht erreichbar oder seine Signatur ungültig ist. Der Alarm endet (nach 15 Minuten),
  sobald das Update installiert ist; eine spätere Version wird wieder gemeldet. Mandanten-Kanäle bekommen ihn nie.
  Ist der Katalog nicht erreichbar oder blockiert, vergleicht die Prüfung mit den Versionen der letzten guten Prüfung –
  ein Update per Upload beendet den Alarm also trotzdem. Bei mehreren Core-Instanzen teilen sie das Prüfergebnis
  über die Datenbank.
- **Herausgeber-Signatur:** Der Katalog-Abschnitt zeigt, ob der Katalog *In diese Version eingebaut* ist, von
  einem *Verifizierten Herausgeber* stammt, *Unsigniert* ist oder eine *ungültige Signatur* hat – siehe
  [Signierte Kataloge](#signierte-kataloge). Die Karte eines aus dem Katalog installierten Pakets zeigt dieselbe
  Kennzeichnung.
- **Paket hochladen:** eine `.yaml`-/`.json`-Datei installieren. Ist sie fehlerhaft, werden alle Probleme mit dem
  betroffenen Feld aufgelistet. Ein Paket mit derselben `id` erneut hochladen aktualisiert es; Einstellungen
  bestehender Geräte und Alarmregeln bleiben erhalten.
- **Vor der Installation prüfen:** Bevor ein Paket aus dem Katalog oder ein hochgeladenes Paket installiert wird,
  zeigt Ironwatch, was es anspricht – die je Gerät eingetragene Adresse, weitere Hosts, die das Paket selbst nennt
  (feste Hosts und Vorgabewerte seiner Adress-Einstellung), und ob es die Prüfung von TLS-Zertifikaten abschaltet
  (*immer* oder *wahlweise* über eine Einstellung des Geräts). Erst **Installieren** in dieser Ansicht installiert
  das Paket. Ändert sich ein Katalog-Paket zwischen Prüfung und Installation, wird es abgelehnt. Die Hosts und eine
  dauerhaft abgeschaltete TLS-Prüfung stehen auch auf der Karte eines installierten Pakets.
- **Gerät hinzufügen / Dienst hinzufügen:** Formular ausfüllen, **Verbindung testen** drücken – das fragt einmal ab
  und zeigt jede Anfrage mit HTTP-Status und allen gefundenen Werten – dann **Speichern**. Innerhalb einer Minute
  erscheint das Gerät in der Systemliste mit eigener Detailseite.
- **Aktiv** aus-/einschalten stoppt die Abfragen und Alarmregeln; **Löschen** entfernt das Paket mit seinen
  Geräten und Regeln.
![Formular mit Testergebnis](../images/de/extension-test.png)

- Alarmregeln eines Pakets erscheinen unter *Einstellungen → Alarmregeln* und lassen sich wie eingebaute anpassen.
- Dashboards eines Pakets erscheinen im Hauptmenü unter **Dashboards**.

**Wo abgefragt wird – *Abfrage durch*:** **Zentral** heißt, der Ironwatch-Server fragt das Gerät selbst ab; es muss
von dort erreichbar sein. Geräte in anderen Netzen (der Router eines Kunden hinter NAT, ein Dienst in einer Filiale)
fragt ein **Standort-Collector** in diesem Netz ab: unter *Abfrage durch* auswählen. Der Runner des Collectors holt
sich seine Geräte von Ironwatch, fragt sie vor Ort ab und schickt die Ergebnisse zurück; auch *Verbindung testen*
läuft dann auf dem Collector – der Test zeigt also genau, was der Collector erreicht. Einen Standort-Collector
installieren wie unter [Systeme anbinden](connecting.md#6-standort-collectoren-für-entfernte-netze) beschrieben;
ältere Collectoren bekommen den Runner, indem der Installationsbefehl erneut ausgeführt wird.

**Was der Ironwatch-Server erreichen darf:** Anfragen zentral abgefragter Pakete (und *Verbindung testen*) laufen im
Ironwatch-Core, also im Stack-Netz. Damit ein Paket die Daten des Stacks weder lesen noch ändern kann, prüft der Core
jede Verbindung beim Aufbau – an der tatsächlich gewählten Adresse. Ein Hostname, der später auf eine andere Adresse
zeigt (DNS-Rebinding), fällt so ebenfalls auf. Immer gesperrt sind:

- Loopback (`127.0.0.0/8`, `::1`) und die unspezifizierte Adresse,
- Link-Local-Adressen (`169.254.0.0/16`, `fe80::/10`), auch der Cloud-Metadatendienst `169.254.169.254`,
- das Stack-Netz `IRONWATCH_SUBNET` (Standard `10.182.0.0/24`) und die aktuellen Adressen der Stack-Dienste
  (`victoriametrics`, `postgres`, `core`, …).

Geräte in privaten Netzen (`10.x`, `172.16–31.x`, `192.168.x`, `fd00::/8`) und das Internet bleiben erreichbar.
Ausnahmen stehen unter *Einstellungen → Erweiterungen → Katalog und Netzzugriff → Erlaubte interne Ziele*, eine pro
Zeile: `host:port` (z. B. `vsphere-exporter:9752`), `host` (jeder Port) oder ein CIDR-Bereich (z. B.
`10.182.0.50/32`). Ab Werk ist nur der vSphere-Exporter des Stacks erlaubt. Eine Ausnahme gilt für jedes Paket und
jeden Benachrichtigungskanal – nur Vertrauenswürdiges freigeben. Standort-Collectoren sind nicht eingeschränkt: Sie
fragen das Netz ab, in dem sie stehen, auch `127.0.0.1` auf dem Collector selbst.

Dieselbe Prüfung gilt für Benachrichtigungskanäle (Webhook, ntfy-Server, E-Mail-Server); der mitgelieferte
ntfy-Server des Stacks bleibt immer erreichbar. Fehlgeschlagene Kanaltests zeigen nur den HTTP-Status, nie die
Antwort des Servers.

**Wohin Passwörter gehen:** Werte von `password`-Einstellungen (Passwörter, API-Token, SNMP-Communities) werden nur
in `auth`, `headers` und `body` einer Anfrage gesendet (SNMP: als Community oder v3-Passwörter), und nur an die für
das Gerät eingetragene Adresse – seine Einstellung `url`, `address` oder `host`. Ein Paket, das ein Passwort in eine
Adresse schreibt oder an einen festen Host schickt, wird bei der Installation abgelehnt; zentrale Abfrage und
Standort-Collectoren prüfen das Ziel vor jeder Anfrage erneut (siehe [Anfragen](#anfragen)).

**Tools auf den eigenen Servern:** Für Software mit Prometheus-Metriken (z. B. NiFi, viele Exporter und
Anwendungen) braucht es nicht einmal ein Paket: im Profil (*Einstellungen → Agenten → Profile*) die Prüfung
**Prometheus-Endpunkt** hinzufügen; der Agent liest die Metriken dann direkt auf dem Server.

FRITZ!Box und ein Elasticsearch-Cluster, angebunden über Erweiterungen (Screenshots mit Demo-Daten):

![FRITZ!Box](../images/de/fritzbox.png)

![Elasticsearch](../images/de/elasticsearch.png)

## Ein Paket schreiben

Ein kleines, vollständiges Paket für einen Dienst mit JSON-Status-API:

```yaml
ironwatch: 1                 # Format-Version
id: meine-app                # eindeutig: a-z, 0-9, -
version: 1.0.0
name: {en: My App, de: Meine App}
description: {en: Health of My App, de: Zustand von Meine App}
author: Beispiel GmbH
license: MIT

device:
  class: service             # service | network
  settings:                  # das Formular; Werte stehen als {{key}} zur Verfügung
    - {key: url, type: text, label: URL, default: "http://localhost:8080", required: true}
    - {key: token, type: password, label: API-Token}
  collect:
    interval: 60s
    requests:
      - id: health
        url: "{{url}}/api/health"
        auth: {type: bearer, token: "{{token}}"}
        format: json
        metrics:
          - {name: meineapp_up, value: status, map: {ok: 1, "*": 0}}
          - {name: meineapp_queue_length, value: queue.length}
  views:
    facts:
      - {label: Warteschlange, query: meineapp_queue_length, unit: count}
    charts:
      - id: queue
        title: {en: Queue length, de: Warteschlange}
        unit: count
        series: [{query: meineapp_queue_length}]
  alerts:
    - id: down
      name: {en: My App unhealthy, de: Meine App gestört}
      query: max by (tenant, site, host) (meineapp_up)
      condition: below
      threshold: 1
      severity: critical
      for: 2m
```

Ausprobieren: unter *Einstellungen → Erweiterungen* hochladen, einen Dienst hinzufügen und *Verbindung testen*.

### Oberste Ebene

| Feld | Pflicht | Bedeutung |
|---|---|---|
| `ironwatch` | ja | Format-Version, derzeit `1` |
| `id` | ja | eindeutige Kennung, 2–63 Zeichen `a-z 0-9 -`; dieselbe `id` erneut hochladen aktualisiert das Paket |
| `version` | ja | z. B. `1.2.0` |
| `name`, `description` | name | Text oder Übersetzungen `{en: …, de: …}` (Englisch ist der Rückfall) |
| `author`, `license`, `homepage`, `category` | nein | Anzeige in der Oberfläche; `homepage` als http(s)-Adresse |
| `icon` | nein | SVG direkt im Paket (max. 32 KB), wird als Bild angezeigt |
| `device` | eins von beiden | überwachte Geräte/Dienste (siehe unten) |
| `dashboards` | eins von beiden | Seiten im Menü *Dashboards* (siehe unten) |

### `device`

| Feld | Bedeutung |
|---|---|
| `class` | `network` – erscheint als Netzwerkgerät; schlagen die Pflicht-Anfragen fehl, greift die eingebaute Regel *Netzwerkgerät antwortet nicht*. `service` – Anwendung oder Cloud-Dienst. |
| `settings` | Formularfelder: `key`, `type` (`text`, `password`, `number`, `bool`, `select` mit `options`), `label`, `help`, `default`, `required`. `password`-Felder werden verschlüsselt gespeichert und nie wieder angezeigt. `name` und `site` sind reserviert (hat jede Instanz). `showIf: {anderer_key: "a|b"}` zeigt das Feld nur, solange eine andere Einstellung einen dieser Werte hat. |
| `collect.interval` | 10 s – 1 h, Standard 60 s |
| `collect.timeout` | für alle Anfragen einer Abfrage, Standard 10 s |
| `collect.login` | optionale Anmeldung vor den Anfragen, für APIs mit Sitzungs-Token ([unten](#anmeldung-mit-sitzungs-token)) |
| `collect.requests` | 1–20 Anfragen (siehe unten) |
| `views.facts` | Kennzahlen auf der Detailseite |
| `views.charts` | Diagramme auf der Detailseite |
| `alerts` | Alarmregeln |
| `syslog` | Regeln für Syslog-Zeilen der Geräte ([unten](#syslog-regeln)) |

### Anfragen

| Feld | Bedeutung |
|---|---|
| `id` | eindeutiger Name, erscheint im Testergebnis |
| `method` | `GET` (Standard), `POST`, `PUT` |
| `url` | `http://…`, `https://…` oder eine Einstellung mit der Basisadresse, z. B. `{{url}}/api/status` |
| `headers`, `body` | optional; Platzhalter erlaubt |
| `auth` | `{type: basic, username, password}`, `{type: digest, …}` (z. B. FRITZ!Box), `{type: bearer, token}` oder `{type: login}` (das Token aus [`collect.login`](#anmeldung-mit-sitzungs-token)) |
| `insecureTLS` | `true` oder eine `bool`-Einstellung wie `"{{skip_tls_verify}}"`, um selbstsignierte Zertifikate zu akzeptieren |
| `format` | `json`, `xml` (auch SOAP), `text` (reguläre Ausdrücke), `prometheus` (Text-Format), `snmp` ([unten](#snmp-anfragen)), `nut` ([unten](#nut-anfragen)), `modbus` ([unten](#modbus-anfragen)), `bacnet` ([unten](#bacnet-anfragen)) oder `mqtt` ([unten](#mqtt-anfragen)) |
| `optional` | `true`: ein Fehler markiert das Gerät nicht als gestört (z. B. Funktionen, die nur manche Modelle haben) |
| `metrics` | auszulesende Werte (json, xml, text) |
| `include`, `prefix` | nur `prometheus`: nur Metriken, deren Name zum regulären Ausdruck passt; Präfix voranstellen |
| `follow` | nur `json`: die Dokumente lesen, auf die die Antwort verweist ([unten](#verweisen-folgen)) |

**Platzhalter:** `{{key}}` setzt eine Einstellung ein; `{{key|url}}`, `{{key|xml}}`, `{{key|json}}` maskieren sie
für Adressen, XML- und JSON-Inhalte. `{{name}}` und `{{site}}` sind Name und Standort der Instanz.

**Passwort-Einstellungen** (`type: password`) sind nur in `auth`, `headers` und `body` erlaubt, nie in `url` oder
`insecureTLS`. Eine Anfrage, die eine verwendet, muss an die eigene Adresse des Geräts gehen: Ihre `url` beginnt mit
einer Verbindungs-Einstellung – `{{url}}` (z. B. `{{url}}/api`), `http(s)://{{address}}` oder `http(s)://{{host}}`,
optional mit Port wie `:49000` –, die als `text`-Einstellung angelegt ist. Für SNMP gilt dasselbe für `snmp.target`
(Standard `{{address}}`). Pakete, die ein Token im Query-String brauchen, werden nicht unterstützt; stattdessen das
Token in einem Header senden.

### Anmeldung mit Sitzungs-Token

Manche APIs nehmen das Passwort nicht bei jeder Anfrage an, sondern geben bei einer Anmeldung ein Sitzungs-Token aus
(z. B. der OAuth2-Passwort-Flow von Veeam Backup & Replication). `collect.login` sendet eine solche Anmeldung einmal
je Abfrage-Durchlauf vor den Anfragen; Anfragen mit `auth: {type: login}` senden das Token dann als
`Authorization: Bearer <Token>`. Mit `logout` wird die Sitzung nach der letzten Anfrage beendet, damit der Server
nicht je Durchlauf eine offene Sitzung behält.

```yaml
collect:
  login:
    url: "{{url}}/api/oauth2/token"
    headers: {Content-Type: application/x-www-form-urlencoded}
    body: "grant_type=password&username={{username|url}}&password={{password|url}}"
    insecureTLS: "{{skip_tls_verify}}"
    token: access_token          # Pfad des Tokens in der JSON-Antwort (Standard access_token)
    logout: "{{url}}/api/oauth2/logout"
  requests:
    - id: jobs
      url: "{{url}}/api/v1/jobs"
      auth: {type: login}
      format: json
      metrics: [...]
```

| Feld | Bedeutung |
|---|---|
| `url`, `method` (Standard `POST`), `headers`, `body`, `insecureTLS` | wie bei einer Anfrage; die Antwort muss JSON sein |
| `token` | Pfad des Tokens in der Antwort, Standard `access_token` |
| `logout` | optionale Adresse; eine Anfrage mit dem Token und den Headern der Anmeldung nach der letzten Anfrage |
| `logoutMethod` | `POST` (Standard) oder `DELETE` |
| `header` | Header, der das Token trägt, z. B. `Guacamole-Token`; Standard `Authorization: Bearer <Token>` |

Die Anmeldung erscheint im Verbindungstest als Abfrage `login`. Schlägt sie fehl, gilt das Gerät als nicht
erreichbar, und Anfragen mit `auth: {type: login}` werden nicht gesendet; HTTP 400, 401 und 403 werden als
abgelehnte Anmeldung gemeldet. Das Token gilt als Zugangsdaten der Instanz: Anmeldung, Abmeldung und jede Anfrage mit
`auth: {type: login}` müssen an die eigene Adresse der Instanz gehen (`{{url}}`, `{{address}}` oder `{{host}}`, wie
bei Passwort-Einstellungen). Das Token gilt nur für einen Durchlauf. Standort-Collectoren brauchen für Pakete mit
Anmeldung Ironwatch 0.1.32 oder neuer, für `header` und `logoutMethod` 0.1.33 oder neuer.

### Verweisen folgen

APIs wie Redfish verteilen ein Gerät auf Dokumente, die aufeinander verweisen, und die Pfade unterscheiden sich je
Hersteller (`/Systems/1`, `/Systems/System.Embedded.1`, …). `follow` liest statt der Antwort die Dokumente, auf die
sie verweist: Jeder Eintrag ist ein Pfad zu einem Verweis oder einer Liste von Verweisen – einem OData-Verweis
`{"@odata.id": "/redfish/v1/Systems/1"}` oder einer Zeichenkette –, die Schritte werden nacheinander verfolgt. Die
Metriken gelten für die Dokumente des letzten Schritts.

```yaml
- id: drives
  url: "{{url}}/redfish/v1/Systems"
  auth: {type: basic, username: "{{username}}", password: "{{password}}"}
  format: json
  follow: [Members, Storage, Members, Drives]   # Systeme → Storage-Sammlung → Controller → Laufwerke
  metrics:
    - {name: x_drive_health, value: Status.Health, map: {OK: 0, Warning: 1, Critical: 2}, labels: {storage: $parent.Id, drive: Name}}
```

- Ein verfolgtes Dokument sieht das Dokument, das auf es verweist, als `$parent` (`$parent.Id`,
  `$parent.$parent.Name`); Elemente von `each` sehen das Dokument, zu dem sie gehören, als `$parent`.
- Verweise werden nur auf derselben Instanz verfolgt: Ein Verweis muss ein absoluter Pfad sein (`/redfish/v1/…`),
  Schema, Host und Port bleiben die der Anfrage. Andere Verweise werden mit einer Warnung übersprungen. Ein Fragment
  (`#/Fans/0`) wird ignoriert; ein Pfad-Präfix der Anfrage-Adresse (Reverse Proxy) bleibt nicht erhalten, weil
  Verweise absolut sind.
- Die verfolgten Anfragen sind `GET` mit `headers`, `auth` und `insecureTLS` der Anfrage. Innerhalb eines
  Durchlaufs wird jedes Dokument nur einmal geholt, auch wenn mehrere Anfragen darüber laufen.
- Ein fehlender Verweis ist kein Fehler (z. B. ein Gehäuse ohne Netzteile); endet eine Anfrage ohne ein einziges
  Dokument, meldet sie einen Fehler. Höchstens 6 Schritte und 200 Dokumente je Anfrage.
- Standort-Collectoren brauchen für Pakete mit `follow` Ironwatch 0.1.34 oder neuer.

### SNMP-Anfragen

Eine Anfrage mit einem `snmp`-Block fragt einen SNMP-Agenten statt eines HTTP-Servers ab (`format: snmp` ergibt
sich daraus). Ohne weitere Angaben verwendet sie die folgenden Standard-Einstellungen. Ironwatch **fügt sie dem
Formular automatisch hinzu**, wenn das Paket sie nicht selbst festlegt:

| Einstellung | Bedeutung |
|---|---|
| `address` | Hostname oder IP-Adresse, optional mit Port (Standard 161) |
| `snmp_version` | `2c` (Standard), `3` oder `1` |
| `snmp_community` | v1/v2c, leer = `public` (verschlüsselt gespeichert) |
| `snmp_user`, `snmp_auth_protocol`, `snmp_auth_password`, `snmp_priv_protocol`, `snmp_priv_password`, `snmp_context` | v3; ohne Authentifizierungspasswort `noAuthNoPriv`, ohne Verschlüsselungspasswort `authNoPriv` |

Das Formular zeigt nur die Felder der gewählten Version (siehe `showIf`). Felder im `snmp`-Block ersetzen die
Standard-Einstellungen und sind Platzhalter: `snmp: {version: "2c", community: "{{community}}"}` legt die Version
fest und nimmt eine eigene Einstellung des Pakets. Bei fester Version kommen nur die Felder dieser Version hinzu.

SNMP-Metriken verwenden `oid` oder `walk` statt `value`:

```yaml
- id: ups
  snmp: {}
  metrics:
    - {name: ups_battery_charge_percent, oid: 1.3.6.1.2.1.33.1.2.4.0}       # ein Wert
    - {name: ups_on_battery, oid: 1.3.6.1.2.1.33.1.4.1.0, map: {"5": 1, "*": 0}}
    - name: ups_info                                                        # Info-Metrik mit Labels
      oid: 1.3.6.1.2.1.33.1.1.2.0
      const: 1
      labels: {model: 1.3.6.1.2.1.33.1.1.2.0, firmware: 1.3.6.1.2.1.33.1.1.3.0}
    - name: if_in_octets                                                    # Tabellenspalte: eine Zeitreihe je Zeile
      walk: 1.3.6.1.2.1.2.2.1.10
      labels: {ifindex: index, ifname: 1.3.6.1.2.1.2.2.1.2}
```

- `oid` – numerische OID eines einzelnen Werts (`.0` bei Skalaren). Labels nennen weitere OIDs.
- `walk` – OID einer Tabellenspalte; jede Zeile wird eine Zeitreihe. Labels sind `index` (der Zeilenindex) oder
  eine andere Spalte derselben Tabelle, deren Wert aus derselben Zeile genommen wird. Eine leere Tabelle wird als
  Warnung gemeldet, außer die Metrik ist `optional` (z. B. eine Alarmtabelle, die nur bei aktivem Alarm Zeilen hat).
- Zahlen (Integer, Counter, Gauge, TimeTicks in Hundertstelsekunden) werden unverändert übernommen – mit `scale`
  umrechnen, z. B. `0.01` für TimeTicks → Sekunden. Textwerte werden mit `map` zu Zahlen; Binärwerte wie
  MAC-Adressen erscheinen als `00:1a:2b:…`.
- OIDs, die ein Gerät nicht kennt, erscheinen im Testergebnis als Warnung; solche Werte gehören in eine Anfrage
  mit `optional`.

Der Server schickt SNMP durch denselben Netzwerkschutz wie HTTP-Anfragen. Geräte in anderen Netzen fragt der
Standort-Collector ab (*Abfrage durch*); Standort-Collectoren brauchen für SNMP-Pakete Version 0.1.18 oder neuer.

### NUT-Anfragen

Eine Anfrage mit einem `nut`-Block liest die Variablen einer USV von einem
[Network-UPS-Tools](https://networkupstools.org)-Server (upsd) über dessen eigenes TCP-Protokoll (`format: nut` ergibt
sich daraus). Ironwatch sendet nur den lesenden Befehl `LIST VAR <ups>` und danach `LOGOUT` – keine Anmeldung, keine
Befehle, die etwas ändern.

| Feld | Bedeutung |
|---|---|
| `nut.target` | NUT-Server als `host` oder `host:port` (Standardport 3493); Standard `{{address}}` |
| `nut.ups` | USV-Name aus der `ups.conf` (`upsc -l` listet sie); Standard `{{ups}}` |

Die Einstellungen `address` und `ups` kommen automatisch ins Formular, wenn das Paket sie nicht selbst festlegt.
Metriken nennen in `value` eine Variable, z. B. `battery.charge`; auch Labels können Variablen nennen. Die Flags von
`ups.status` stehen als `ups.status.OL`, `ups.status.OB`, `ups.status.LB`, `ups.status.RB` usw. bereit: `1`, solange
das Flag gesetzt ist, sonst `0`.

```yaml
requests:
  - id: ups
    nut: {}
    metrics:
      - {name: myups_on_battery, value: ups.status.OB}
      - {name: myups_charge_percent, value: battery.charge, optional: true}
      - {name: myups_info, const: 1, labels: {model: device.model}}
```

Variablen, die eine USV nicht meldet, ergeben eine Warnung, außer die Metrik ist `optional`. Antworten wie
`ERR UNKNOWN-UPS` oder `ERR DATA-STALE` erscheinen als Fehler der Anfrage. NUT-Anfragen laufen wie HTTP-Anfragen durch
den Netzwerkschutz; TLS (`STARTTLS`) und Server, die zum Lesen eine Anmeldung verlangen, werden nicht unterstützt.
Standort-Collectoren brauchen für NUT-Pakete Version 0.1.33 oder neuer.

### Modbus-Anfragen

Eine Anfrage mit einem `modbus`-Block liest Register eines Modbus-TCP-Geräts – USV-Karten, Steuerungen von
Netzersatzanlagen und Umschaltern, Energiezähler, Sensoren oder serielle Modbus-RTU-Geräte hinter einem
Modbus-TCP-Gateway (`format: modbus` ergibt sich daraus). Der Client ist **schon vom Aufbau her nur lesend**: Er
kennt nur die Funktionscodes 1 bis 4 (Coils, Discrete Inputs, Holding Register, Input Register lesen); einen Weg zum
Schreiben gibt es nicht. Modbus hat keine Authentifizierung – solche Geräte daher von einem Standort-Collector im
selben Netz abfragen, statt das Netz zu öffnen.

```yaml
requests:
  - id: status
    modbus:
      reads:
        - {name: battery_charge, function: input, address: 30, type: uint16, scale: 0.1}
        - {name: output_power, function: holding, address: 120, type: float32, order: cdab}
        - {name: on_battery, function: discrete, address: 4}
        - {name: alarm_fan, function: holding, address: 200, type: bits, bit: 3}
        - {name: serial, function: holding, address: 300, type: string, count: 8}
    metrics:
      - {name: myups_battery_charge_percent, value: battery_charge}
      - {name: myups_output_power_watts, value: output_power, labels: {phase: "'L1'"}}
      - {name: myups_on_battery, value: on_battery}
      - {name: myups_info, const: 1, labels: {serial: serial}}
```

| Feld | Bedeutung |
|---|---|
| `modbus.target` | Gerät oder Gateway als `host` oder `host:port` (Standardport 502); Standard `{{address}}` |
| `modbus.unit` | Unit-ID (Slave-Adresse) 0–255, als Zahl oder Einstellung; Standard `{{unit}}` |
| `modbus.base` | `0` (Standard): Adressen sind Protokolladressen; `1`: Adressen zählen ab 1 wie in vielen Handbüchern |
| `modbus.gap` | Werte, die höchstens so viele Register auseinanderliegen, in einer Anfrage lesen (Standard `0`: nur direkt benachbarte) |
| `modbus.pause` | Pause zwischen zwei Anfragen für langsame Geräte und Gateways, z. B. `100ms` (höchstens `5s`) |
| `modbus.reads` | 1 bis 200 Werte, siehe unten |

Jeder Wert:

| Feld | Bedeutung |
|---|---|
| `name` | Bezeichner; Metriken nennen ihn in `value`, Labels können String-Werte nennen |
| `function` | `coil` (1), `discrete` (2, Discrete Inputs), `holding` (3, Holding Register), `input` (4, Input Register) |
| `address` | Register- bzw. Coil-Adresse wie in der Registerkarte (dezimal oder `0x…`), siehe `base` |
| `type` | `uint16` (Standard bei Registern), `int16`, `uint32`, `int32`, `uint64`, `int64`, `float32`, `float64`, `string` (`count` Register), `bits` (ein Bit eines Registers, `bit` 0–15), `bool` (Register ungleich null; der einzige Typ für Coils und Discrete Inputs) |
| `order` | Byte-Reihenfolge mehrbytiger Werte auf der Leitung, bezogen auf den Big-Endian-Wert ABCD: `abcd` (Standard, hohes Wort zuerst), `cdab` (niedriges Wort zuerst), `badc` (Bytes in jedem Wort vertauscht), `dcba` |
| `scale`, `offset` | numerische Typen: Wert = Rohwert × scale + offset, z. B. `scale: 0.1, offset: -40` |

Die Einstellungen `address` und `unit` (Zahl, Standard 1) kommen automatisch ins Formular, wenn das Paket sie nicht
selbst festlegt. Metriken nennen in `value` einen Wert; `scale` und `map` der Metrik gelten wie gewohnt. Labels
nennen einen Wert (meist einen `string`) oder festen Text in einfachen Anführungszeichen, etwa `phase: "'L1'"` –
Register haben keine Namen, deshalb stehen Labels wie die Phase im Paket.

Werte derselben Funktion werden zu möglichst wenigen Anfragen zusammengefasst (je höchstens 125 Register oder 2000
Coils). **Verbindung testen** listet jeden Wert mit Adresse, Rohregistern und dekodiertem Wert, z. B.
`output_power (holding 120) [0x0000 0x4348] = 200` – so findet man am schnellsten das richtige `base`, `type` und
`order`, denn Registerkarten der Hersteller sind oft um eins verschoben. Eine Exception-Antwort (z. B. *illegal data
address*) wird für diesen Block gemeldet, die übrigen Blöcke werden trotzdem gelesen; Timeout, geschlossene
Verbindung oder eine Antwort mit falscher Transaction-ID oder Unit lassen die Anfrage scheitern. Modbus-Anfragen
laufen wie HTTP-Anfragen durch den Netzwerkschutz. Standort-Collectoren brauchen für Modbus-Pakete Version 0.1.34
oder neuer.

### BACnet-Anfragen

Eine Anfrage mit einem `bacnet`-Block liest Eigenschaften von BACnet/IP-Objekten – Gebäudeautomation wie
Klimageräte (Umluftkühlgeräte, Reihenkühler, Kaltwassersätze), Lüftung, Heizung und deren Regler, auch BACnet-MS/TP-
Geräte hinter einem BACnet-Router (`format: bacnet` ergibt sich daraus). Der Client ist **schon vom Aufbau her nur
lesend**: Die einzigen bestätigten Dienste, die er kodieren kann, sind *ReadProperty* und *ReadPropertyMultiple*, der
einzige unbestätigte ist *Who-Is*; einen Weg für *WriteProperty*, Befehle oder andere Dienste gibt es nicht.
BACnet/IP hat keine Authentifizierung – solche Geräte daher von einem Standort-Collector im Gebäudenetz abfragen.

```yaml
requests:
  - id: unit
    bacnet:
      device: "{{device_instance}}"
      reads:
        - {name: supply, object: analog-input:1}
        - {name: supply_fault, object: ai:1, property: status-flags, bit: 1}
        - {name: setpoint, object: "{{setpoint_object}}"}
        - {name: alarm, object: binary-input:2}
        - {name: mode, object: msv:4}
        - {name: vendor, object: device, property: vendor-name}
    metrics:
      - {name: mycrac_supply_celsius, value: supply}
      - {name: mycrac_supply_fault, value: supply_fault}
      - {name: mycrac_setpoint_celsius, value: setpoint, optional: true}
      - {name: mycrac_alarm, value: alarm}
      - {name: mycrac_info, const: 1, labels: {vendor: vendor}}
```

| Feld | Bedeutung |
|---|---|
| `bacnet.target` | Gerät oder BACnet-Router als `host` oder `host:port` (Standardport 47808); Standard `{{address}}` |
| `bacnet.device` | Geräteinstanz (0–4194302), als Zahl oder Einstellung; nur für das Device-Objekt und die Suche nötig. Ohne sie wird das Device-Objekt mit der Platzhalter-Instanz 4194303 gelesen |
| `bacnet.network`, `bacnet.mac` | für ein Gerät hinter einem BACnet-Router: seine Netznummer (1–65534) und seine Adresse dort (MS/TP 0–254 oder Hex-Bytes wie `c0a80a32bac0`) |
| `bacnet.discover` | `true` oder eine `bool`-Einstellung: zuerst *Who-Is* an das Ziel senden und das Gerät lesen, das mit *I-Am* antwortet. Auf einem Standort-Collector darf das Ziel die Broadcast-Adresse des lokalen Subnetzes sein (z. B. `192.0.2.255`), und der Collector lauscht auf dem BACnet-Port (wo möglich gemeinsam mit anderer BACnet-Software), weil viele Geräte ihr *I-Am* dorthin broadcasten – nur für *Who-Is*/*I-Am* und immer nur eine Suche zugleich; gelesen wird danach über einen eigenen Port. Das zentrale Ironwatch sendet *Who-Is* nur an die Adresse selbst und sieht nur Geräte, die dem Absender antworten |
| `bacnet.batch` | Eigenschaften je *ReadPropertyMultiple*-Anfrage (Standard 16, höchstens 50); `1` liest jede Eigenschaft mit *ReadProperty* |
| `bacnet.reads` | 1 bis 200 Eigenschaften, siehe unten |

Jeder Wert:

| Feld | Bedeutung |
|---|---|
| `name` | Bezeichner; Metriken nennen ihn in `value`, Labels können Text-Eigenschaften nennen |
| `object` | `typ:instanz` – `analog-input`, `analog-output`, `analog-value`, `binary-input`, `binary-output`, `binary-value`, `multi-state-input`, `multi-state-output`, `multi-state-value` (kurz `ai`, `ao`, `av`, `bi`, `bo`, `bv`, `msi`, `mso`, `msv`) – oder `device`. Darf eine Einstellung sein, etwa `"{{supply_object}}"`; eine leere Einstellung lässt den Wert aus |
| `property` | `present-value` (Standard), `status-flags`, `event-state`, `out-of-service`, `units`, `reliability`, `object-name`, `description`, `high-limit`, `low-limit`, `number-of-states`, `system-status`, `vendor-name`, `vendor-identifier`, `model-name`, `firmware-revision`, `application-software-version`, `location`, `protocol-revision` oder eine Eigenschaftsnummer |
| `index` | Array-Index einer Array-Eigenschaft |
| `bit` | ein Flag eines Bitstrings, 0 bis 31 – bei `status-flags`: 0 in-alarm, 1 fault, 2 overridden, 3 out-of-service. Ohne `bit` ist ein Bitstring eine Zahl (Bit 0 = 1, Bit 1 = 2, …) |

Werte werden so zu Zahlen, wie sie kommen: `real`, `double`, `unsigned`, `signed`, Aufzählungen (Binärobjekte:
0 inaktiv, 1 aktiv; `event-state`: 0 normal, 1 fault, 2 offnormal, 3 high-limit, 4 low-limit; `units`: die
BACnet-Einheit, z. B. 62 °C, 64 °F, 98 %), Boolesche Werte 1/0; Zeichenketten dienen als Labels. Ein `null` ergibt
keinen Wert. Eigenschaften desselben Objekts teilen sich eine Read-Access-Specification; lehnt ein Gerät
*ReadPropertyMultiple* ab oder bräuchte die Antwort Segmentierung, liest Ironwatch die Eigenschaften einzeln.
Lässt ein Gerät ein ganzes *ReadPropertyMultiple* wegen eines unbekannten Objekts oder einer unbekannten Eigenschaft
scheitern, wird dieser Block Eigenschaft für Eigenschaft gelesen, damit die übrigen Werte trotzdem zählen.
**Verbindung testen** listet jeden Wert mit Objekt, Eigenschaft, Datentyp und Wert, z. B.
`supply (analog-input:1 present-value) real = 19.5`, bei der Suche außerdem die *I-Am*-Antwort. Fehler einzelner
Eigenschaften (*unknown object*, *unknown property*) werden je Wert gemeldet, die übrigen zählen trotzdem; keine
Antwort nach drei Versuchen lässt die Anfrage scheitern. Unicast-Anfragen laufen wie HTTP-Anfragen durch den
Netzwerkschutz. Standort-Collectoren brauchen für BACnet-Pakete Version 0.1.36 oder neuer.

### MQTT-Anfragen

Eine Anfrage mit einem `mqtt`-Block abonniert Topics auf einem vorhandenen MQTT-Broker – IoT-Sensoren,
Zigbee-Gateways (Zigbee2MQTT), Tasmota- oder Shelly-Geräte, Energiezähler – und macht aus der letzten Nachricht jedes
Topics Metriken (`format: mqtt` ergibt sich daraus). Der Client spricht MQTT 3.1.1 (das auch MQTT-5-Broker annehmen)
und ist **schon vom Aufbau her nur abonnierend**: Er kann CONNECT, SUBSCRIBE, PINGREQ und DISCONNECT kodieren, einen
Weg zum Veröffentlichen gibt es nicht. Er abonniert mit QoS 0 und bestätigt deshalb auch keine Nachrichten.

Anders als bei den übrigen Anfragetypen überdauert die Verbindung eine Abfrage: Die erste Abfrage verbindet sich und
abonniert (Retained-Nachrichten kommen sofort), dazwischen schickt der Broker Nachrichten, und jede Abfrage liest die
letzte Nachricht je Topic. Eine unterbrochene Verbindung wird im Hintergrund neu aufgebaut (nach 5 s, dann bis zu
einmal pro Minute); die vorher empfangenen Werte bleiben, bis sie veraltet sind. Retained-Nachrichten zählen ab dem
Abonnieren (der Broker verrät nicht, wann sie gesendet wurden), und wiederholt der Broker nach einem Neuaufbau eine
unveränderte Retained-Nachricht, behält sie ihr Alter – ein längst ausgefallener Sensor wirkt so nicht wieder frisch.
Leere Nachrichten tragen keinen Wert (eine leere Retained-Nachricht löscht das Topic). Das Abonnement endet sofort,
wenn die Instanz gelöscht, deaktiviert, einem Collector zugewiesen oder ihre Einstellungen geändert werden, nach
einem Verbindungstest, der es geöffnet hat, und sonst, wenn die Instanz drei Intervalle lang (mindestens 5 Minuten)
nicht abgefragt wurde.

```yaml
requests:
  - id: sensors
    insecureTLS: "{{skip_tls_verify}}"
    mqtt:
      tls: "{{tls}}"
      username: "{{username}}"
      password: "{{password}}"
      topics: ["zigbee2mqtt/+", "tele/+/SENSOR"]
      stale: 90m
    metrics:
      - {name: mysensor_temperature_celsius, each: "zigbee2mqtt/+", value: temperature, optional: true, labels: {sensor: $topic.1}}
      - {name: myplug_power_watts, each: "tele/+/SENSOR", value: ENERGY.Power, labels: {plug: $topic.1}}
      - {name: mysensor_stale, value: $stale, labels: {topic: $topic}}
```

| Feld | Bedeutung |
|---|---|
| `mqtt.target` | Broker als `host` oder `host:port` (Standard 1883, mit TLS 8883; `mqtts://host` schaltet TLS ein); Standard `{{address}}` |
| `mqtt.tls` | `true` oder eine `bool`-Einstellung: mit TLS verbinden. `insecureTLS` der Anfrage überspringt die Zertifikatsprüfung |
| `mqtt.username`, `mqtt.password` | Anmeldung am Broker (optional) |
| `mqtt.clientCert`, `mqtt.clientKey` | Client-Zertifikat und Schlüssel (PEM, nur mit TLS) für Broker, die eines verlangen |
| `mqtt.ca` | CA-Zertifikat (PEM) eines Broker-Zertifikats aus einer eigenen CA |
| `mqtt.topics` | 1 bis 32 Topic-Filter; `+` steht für eine Ebene, `#` am Ende für beliebig viele |
| `mqtt.stale` | ein Topic ohne Nachricht seit dieser Zeit ist veraltet: eine Dauer (`90m`) oder Minuten (`90`), Standard 1 Stunde |

Metriken gelten für jedes Topic des Abonnements, mit `each` nur für die Topics, die zu diesem Topic-Filter passen.
`value` und `labels` sind Pfade in der JSON-Nachricht wie bei `format: json`; `.` ist die ganze Nachricht – für
einfache Nachrichten wie `21.5` oder `ON` (mit `map`). Zusätzlich hat jedes Topic `$topic` (das Topic), `$topic.N`
(Ebene N, ab 0 gezählt; `-1` ist die letzte), `$age` (Sekunden seit der letzten Nachricht), `$stale` (1, wenn sie
älter als `stale` ist) und `$staleAfter` (die Zeit bis „veraltet“ in Sekunden, für Alarmregeln). Veraltete Topics liefern keine Werte mehr, nur noch `$age` und `$stale` – so unterscheidet ein
Alarm einen Sensor, der nicht mehr meldet, von einem Wert, der sich nicht ändert. Felder, die eine Nachricht nicht
hat, ergeben eine Warnung, außer die Metrik ist `optional`. Die Instanz ist ausgefallen, solange keine Verbindung zum
Broker besteht (und keine Werte von vorher vorliegen), wenn alle Topics veraltet sind (der Broker antwortet, aber
nichts veröffentlicht mehr) und wenn nach dem Abonnieren länger als `stale` überhaupt keine Nachricht kam.

Je Abonnement werden höchstens 2000 Topics gehalten, Nachrichten über 64 KB werden übersprungen (in der Testausgabe
gezählt). Passwort-Einstellungen dürfen in `username`, `password` und `clientKey` stehen; der Broker muss dann die
eigene Adresse der Instanz sein. Da Einstellungsfelder einzeilig sind, dürfen PEM-Blöcke mit Leerzeichen statt
Zeilenumbrüchen eingefügt werden. Verbindungen laufen wie HTTP-Anfragen durch den Netzwerkschutz.
Standort-Collectoren brauchen für MQTT-Pakete Version 0.1.36 oder neuer.

### Metriken

| Feld | Bedeutung |
|---|---|
| `name` | Prometheus-Metrikname (`a-z A-Z 0-9 _`); mit dem Paket als Präfix, z. B. `meineapp_` |
| `value` | Pfad zum Wert (siehe unten); ein JSON-`null` ergibt keinen Wert und keine Warnung |
| `const` | fester Wert statt `value`, z. B. `1` für Info-Metriken, die Labels tragen |
| `map` | Text → Zahl, z. B. `{Up: 1, "*": 0}` (`*` = alle anderen Werte); `true`/`false` werden 1/0 |
| `scale` | Faktor, z. B. `1000` für kbit/s → bit/s oder `0.1` für Zehntel |
| `timestamp` | `true`: der Wert ist ein Datum oder Datum mit Uhrzeit (`2026-12-31`, `2026-12-31 14:00:00`, RFC 3339; ohne Zeitzone UTC) und wird als Unix-Zeit in Sekunden gespeichert – z. B. ergibt `snipeit_license_expires_timestamp_seconds - time()` die verbleibende Zeit. Ein leerer Wert oder `null` ergibt keinen Wert |
| `optional` | `true`: ein fehlendes Feld in `value` ergibt keinen Wert und keine Warnung – für APIs, die leere Felder weglassen statt `null` zu senden, oder Felder, die nur neuere Versionen haben. Ohne diese Angabe wird ein fehlendes Feld als Warnung gemeldet, damit ein vertippter Pfad im Verbindungstest auffällt |
| `labels` | zusätzliche Labels: `Labelname: Pfad` |
| `each` | Pfad zu einer Liste oder einem Objekt – eine Zeitreihe je Element; Pfade in `value`/`labels` gelten relativ zum Element |
| `regex` | nur `text`: regulärer Ausdruck mit der benannten Gruppe `(?P<value>…)`; weitere benannte Gruppen werden Labels |

**Pfade:**
- JSON: `status.health`, `nodes[0].name`, `$.a.b`. Bei `each` über ein Objekt ist `$key` der Schlüssel des Elements.
  `liste.#` ist die Anzahl der Elemente einer Liste (bzw. der Schlüssel eines Objekts), z. B. `partitions.#`.
- XML: `NewUpTime` (erstes Element dieses Namens, Namensräume werden ignoriert), `Eltern/Kind`, `@attribut`.

Jede Zeitreihe bekommt automatisch die Labels `tenant`, `site`, `host` (Name der Instanz), `os` und
`extension`; sie lassen sich nicht überschreiben. Zusätzlich schreibt jede Abfrage `up` (1 = alle
Pflicht-Anfragen erfolgreich), `ironwatch_extension_duration_seconds` und `ironwatch_extension_interval_seconds`
(Abfrageintervall). Ein Gerät gilt bis zu seiner nächsten fälligen Abfrage als erreichbar: Bei einem Intervall
von 5 Minuten erscheint es zwischen zwei Abfragen nicht als offline und löst keinen Alarm *System nicht
erreichbar* aus.

### Syslog-Regeln

Netzwerkgeräte melden Ereignisse oft nur per Syslog. `device.syslog` macht aus diesen Zeilen durchsuchbare
Felder. Die Collectoren wenden die Regeln auf Syslog-Zeilen der Instanzen des Pakets an. Eine Zeile gilt als
Zeile einer Instanz, wenn ihr Host der Name der Instanz ist. Bei `network`-Paketen gilt sie das auch, wenn sie von
der IP-Adresse der Instanz kommt (Einstellung `address`), denn der Collector ordnet diese Adresse dem Namen der
Instanz zu.

```yaml
device:
  syslog:
    - id: on_battery
      match: "(?i)on battery power"           # nur passende Zeilen
      fields: {event: on_battery}             # feste Felder
      level: warning                          # ersetzt die Syslog-Stufe
    - id: login
      pattern: "(?i)user '(?P<user>[^']+)' logged (?P<action>in|out)"   # benannte Gruppen werden Felder
      fields: {event: login}
```

| Feld | Bedeutung |
|---|---|
| `id` | eindeutiger Name |
| `match` | regulärer Ausdruck; die Regel gilt nur für passende Zeilen |
| `pattern` | regulärer Ausdruck mit benannten Gruppen `(?P<name>…)`; jede Gruppe wird ein Feld |
| `fields` | feste Felder, z. B. `event: login_failed` (Buchstaben, Ziffern, Leerzeichen und `_.:/-`) |
| `level` | `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `informational` oder `debug` |

Mindestens eines von `pattern`, `fields` oder `level` ist nötig. Feste Felder und die Stufe werden nur bei Zeilen
gesetzt, die zu `match` und `pattern` passen. Für Feldnamen gelten die Regeln aus *Einstellungen →
Log-Verarbeitung* (Kleinbuchstaben, nicht `host`, `level` …). Die Regeln laufen nach den Maskierungsregeln der
Installation. Unter *Logs* lassen sich die Felder durchsuchen und filtern, z. B. `event:on_battery`.

Geräte schicken Syslog an den Collector, der sie abfragt (UDP oder TCP Port 514; siehe
[Anbinden](connecting.md#syslog)). Überwachen zwei Pakete dieselbe Adresse (z. B. *UPS-MIB* und *APC* auf einer
Netzwerkkarte), tragen die Zeilen den Namen einer der beiden Instanzen; die Regeln beider Pakete gelten trotzdem.

### Anzeigen

Abfragen sind PromQL/MetricsQL. Auf der Detailseite werden sie automatisch auf die Instanz eingeschränkt, in
Dashboards auf die Mandanten, die der Betrachter sehen darf. `$window` wird durch einen passenden Zeitraum für
`rate()` ersetzt.

| Element | Felder |
|---|---|
| Kennzahl (fact) | `label`, `query`, `field` (dieses Label statt des Werts anzeigen), `unit` |
| Diagramm (chart) | `id`, `title`, `unit`, `series: [{name, query, label}]` – `label` zeichnet eine Linie je Wert dieses Labels |

**Einheiten:** `%`, `bps` (Bit/s), `bytes`, `s`, `count`, `duration` (Sekunden als „3 d 4 h"),
`map:0=grün,1=gelb,2=rot` (Zahl → Text) oder beliebiger Text wie `dB`.

### Inventar

`device.inventory` nennt, was auf einem Gerät läuft – für die Prüfung der Geräte-Firmware auf der Seite *Sicherheit*.
Jeder Eintrag nimmt eine Info-Metrik des Pakets; jedes Sample davon wird bei einer Abfrage zu einem Inventareintrag der
Instanz (ein Controller wie eine UniFi-Konsole meldet so seine verwalteten Geräte). Die Felder sind Vorlagen:
`{label}` wird durch das Label des Samples ersetzt, anderer Text bleibt stehen.

| Feld | Bedeutung |
|---|---|
| `metric` | Name einer Metrik des Pakets, z. B. `apc_ups_info` |
| `where` | optional: nur Samples, deren Labels zu diesen regulären Ausdrücken passen, z. B. `{type: BMC}` |
| `kind` | `firmware` (Standard), `os`, `bios`, `bmc` oder `software` |
| `component` | unterscheidet mehrere Einträge einer Instanz, z. B. `"BMC {manager}"` (leer = das Gerät selbst) |
| `vendor`, `product`, `model` | Hersteller, Firmware- oder Softwareprodukt (z. B. `FRITZ!OS`) und Hardwaremodell |
| `version` | Pflicht, z. B. `"{firmware}"`; Samples ohne Version werden übergangen |
| `versionPattern` | optional regulärer Ausdruck: nur der passende Teil bleibt (seine Gruppe `version`, falls vorhanden), z. B. das Release aus einem ganzen `sysDescr`; Samples ohne Treffer werden übergangen |
| `serial`, `hardware` | Seriennummer und Hardware-Revision |
| `cpe` | optional NVD-Produkt ohne Version, `cpe:2.3:<part>:<vendor>:<product>`, z. B. `cpe:2.3:o:avm:fritz\!os` |

```yaml
  inventory:
    - {metric: apc_ups_info, vendor: APC, product: UPS firmware, model: "{model}", serial: "{serial}", version: "{firmware}"}
```

Ohne `cpe` entscheidet die gepflegte Zuordnung von Ironwatch, welches NVD-Produkt passt (nach Paket, Hersteller,
Produkt, Modell und Version); Einträge ohne Treffer erscheinen als *nicht bewertet*. Höchstens 20 Einträge je Paket
und 2.000 Einträge je Instanz.

### Alarmregeln

| Feld | Bedeutung |
|---|---|
| `id`, `name` | Kennung und Anzeigename der Regel |
| `message` | Meldungstext mit `{host}`, `{subject}`, `{value}` |
| `query` | PromQL; das Ergebnis muss die Labels `tenant`, `site`, `host` behalten (z. B. `max by (tenant, site, host) (…)`) |
| `subject` | optionales Label als Betreff, z. B. ein Knoten oder Laufwerk |
| `condition`, `threshold` | `above` (über) oder `below` (unter) der Schwelle |
| `unit` | Einheit von Schwelle/Wert in Meldungen |
| `severity` | `info`, `warning` (Standard), `critical` |
| `for` | wie lange die Bedingung bestehen muss, z. B. `5m` |
| `disabled` | `true` = Regel wird ausgeschaltet angelegt |

### Dashboards

```yaml
dashboards:
  - id: overview
    title: {en: Routers, de: Router}
    panels:
      - {title: Online, type: stat, unit: count, query: "sum(fritzbox_wan_connected)"}
      - title: Router
        type: table
        width: 2                       # 1 oder 2 Spalten breit
        query: max by (tenant, host, model) (fritzbox_info)
        columns:
          - {label: Router, field: host}
          - {label: Modell, field: model}
          - {label: Status, field: value, map: {"1": online, "0": offline}}
      - title: Download
        type: chart
        unit: bps
        series: [{query: "max by (host) (fritzbox_receive_rate_bps)", label: host}]
```

Panel-Typen: `stat` (eine Zahl), `table` (eine Zeile je Zeitreihe; Spalten sind Labels oder `value`), `chart`.

In der Weboberfläche gebaute Dashboards nutzen dieselben Panels: **Exportieren** an einem solchen Dashboard
schreibt ein Paket nur mit `dashboards`, **Importieren** unter *Dashboards* übernimmt die Dashboards eines Pakets –
siehe [Bedienung → Dashboards](using.md#export-und-import).

### Grenzen

Paket max. 256 KB, 20 Anfragen, 300 Metrik-Definitionen, Anfrage-Inhalt 64 KB, Antwort 4 MB, 10.000 Zeitreihen
je Prometheus-Anfrage, 10.000 Zeilen je SNMP-Tabelle, 50 Syslog-Regeln. 6 `follow`-Schritte und 200 verfolgte Dokumente je Anfrage. Weiterleitungen werden nicht verfolgt; nur `http`-/`https`-Adressen sind erlaubt. Zentrale
Anfragen erreichen weder den Ironwatch-Server noch sein Stack-Netz (siehe [oben](#erweiterungen-nutzen));
HTTP-Proxys aus der Umgebung werden für sie nicht verwendet.

## Pakete veröffentlichen

Die Pakete des offiziellen Katalogs liegen im Ordner [`extensions/`](../../extensions/) des Repositorys und
sind in `extensions/index.json` aufgeführt:

```json
{
  "ironwatch": 1,
  "extensions": [
    {"id": "meine-app", "name": {"en": "My App", "de": "Meine App"}, "description": {"de": "…"}, "version": "1.0.0", "category": "service", "file": "meine-app.yaml",
     "sha256": "<SHA-256 der Datei meine-app.yaml, hexadezimal>"}
  ]
}
```

`file` ist relativ zu `index.json`. Partner können einen eigenen Katalog mit demselben Aufbau bereitstellen
(beliebiger Webserver oder Git-Hosting) und dessen Adresse unter *Katalog-Quelle* eintragen. Ironwatch
installiert ein Paket aus einem Katalog nur, wenn

- der Katalog über `https://` abgerufen wird (auch Weiterleitungen bleiben auf `https://`),
- die Datei auf demselben Server liegt wie `index.json` (gleicher Host und Port),
- ihre SHA-256-Summe dem Feld `sha256` entspricht (`sha256sum meine-app.yaml`) und
- die Signatur des Katalogs nicht ungültig ist (siehe [Signierte Kataloge](#signierte-kataloge)).

Pull Requests mit neuen Paketen sind willkommen – die Backend-Tests prüfen jedes Paket im Ordner und die
Prüfsummen in `index.json`. Nach einer Änderung an einem Paket aktualisiert
`IRONWATCH_UPDATE_CATALOG=1 go test -count=1 -p 1 ./internal/extensions ./internal/catalog` (im Ordner `backend/`) die
Summen und die in Ironwatch eingebaute Kopie des Katalogs.

### Signierte Kataloge

Ein Katalog-Herausgeber kann `index.json` mit einem **Ed25519**-Schlüssel signieren. Die Signatur ist eine eigene
Datei `index.json.sig` neben dem Index (eine Base64-Signatur pro Zeile; mehrere Zeilen während eines
Schlüsselwechsels). Da der Index die SHA-256-Summe jedes Pakets enthält, deckt die Signatur auch die Pakete ab.

In Ironwatch trägt der Administrator den öffentlichen Schlüssel des Herausgebers unter *Einstellungen →
Erweiterungen → Katalog und Netzzugriff → Vertrauenswürdige Herausgeber-Schlüssel* ein, einen pro Zeile:
`ed25519:<Schlüssel> Name` (der Name erscheint als *Verifizierter Herausgeber*). Ironwatch lädt dann mit dem
Katalog auch `index.json.sig` und zeigt:

| Kennzeichnung | Bedeutung | Installieren / Aktualisieren |
|---|---|---|
| *In diese Version eingebaut* | der Standardkatalog, Teil des Ironwatch-Programms | erlaubt |
| *Verifizierter Herausgeber: Name* | mit einem vertrauenswürdigen Schlüssel signiert | erlaubt |
| *Unsigniert* | keine `index.json.sig` oder kein vertrauenswürdiger Schlüssel eingetragen | erlaubt – blockiert, wenn *Gültige Signatur verlangen* an ist |
| *Signatur ungültig* | Signaturdatei vorhanden, aber für keinen vertrauenswürdigen Schlüssel gültig (falscher Schlüssel, geänderter Index, fehlerhafte oder nicht abrufbare Signaturdatei) | **immer blockiert** |

Mit *Gültige Signatur verlangen* wird auch ein unsignierter Katalog blockiert (mindestens ein vertrauenswürdiger
Schlüssel ist dafür nötig). **Ohne diese Option kennzeichnet ein Schlüssel den Katalog nur:** Entfernt jemand
`index.json.sig`, lassen sich Pakete weiterhin installieren – als *Unsigniert*. Ein blockierter Katalog meldet auch
keine Updates. Von Hand hochgeladene Pakete sind nicht betroffen.

**Alte Indizes (Rollback):** Eine gültige Signatur sagt nichts darüber, wie aktuell ein Index ist – wer den Server
des Katalogs (oder einen Spiegel) kontrolliert, könnte einen älteren, gültig signierten Index ausliefern. Ironwatch

- installiert aus dem Katalog nie eine ältere Version über eine neuere installierte (*Downgrade* abgelehnt; eine
  ältere Version lässt sich weiterhin von Hand hochladen) und
- prüft das optionale Feld `"serial"` eines signierten Index: Ironwatch merkt sich je Katalog und
  Herausgeber-Schlüssel die höchste gesehene Nummer und behandelt eine niedrigere als *Signatur ungültig*.
  `"serial": 1` in `index.json` aufnehmen und bei jeder signierten Veröffentlichung erhöhen (das Signierwerkzeug
  weist auf ein fehlendes Feld hin). Ein neuer Herausgeber-Schlüssel beginnt mit eigener Nummer.

Nicht erkannt wird ein **eingefrorener** Index (der Server liefert weiter den letzten signierten Stand samt
Signatur aus und hält so neue Versionen zurück). Signaturen haben kein Ablaufdatum; wer das ausschließen muss,
gleicht den Katalog mit den Release-Notes des Herausgebers ab.

**Schlüssel und Signieren** – mit dem Werkzeug `ironwatch-catalog-sign` (im Ordner `backend/`, braucht Go):

```sh
# einmalig: Schlüsselpaar erzeugen; die Datei mit dem privaten Schlüssel bekommt die Rechte 0600 und wird nie überschrieben
go run ./cmd/ironwatch-catalog-sign keygen -out ~/catalog-signing.key
# gibt den öffentlichen Schlüssel (ed25519:…) aus – den bekommen die Administratoren, die den Katalog nutzen

# nach jeder Änderung an index.json (und nach dem Aktualisieren der Prüfsummen)
go run ./cmd/ironwatch-catalog-sign sign -key ~/catalog-signing.key pfad/zu/index.json   # schreibt index.json.sig
go run ./cmd/ironwatch-catalog-sign verify -pub ed25519:… pfad/zu/index.json
```

In CI kann der private Schlüssel statt über `-key` aus der Umgebungsvariable `IRONWATCH_CATALOG_KEY` kommen. Der
private Schlüssel gehört nicht ins Repository (`*.key`-Dateien ignoriert git) – wer ihn hat, kann Pakete
veröffentlichen, denen Ironwatch-Installationen vertrauen. Für einen Schlüsselwechsel mit altem und neuem Schlüssel
signieren (`sign -out neu.sig`, dann dessen Zeile an `index.json.sig` anhängen), die Administratoren den neuen
öffentlichen Schlüssel eintragen lassen und den alten später entfernen.

## Beispiele

- [avm-fritzbox.yaml](../../extensions/avm-fritzbox.yaml) – SOAP mit Digest-Anmeldung, optionale Anfragen,
  Wert-Zuordnungen, Kennzahlen, Diagramme, Alarme, ein Dashboard.
- [elasticsearch.yaml](../../extensions/elasticsearch.yaml) – JSON, `each` über ein Objekt mit Knoten, Labels je
  Knoten, Alarme mit Betreff.
- [kibana.yaml](../../extensions/kibana.yaml) – JSON-Status-API, Skalierung, `rate()` mit `$window`.
- [mediawiki.yaml](../../extensions/mediawiki.yaml) – öffentliche JSON-API ohne Anmeldung, optionale
  Basic-Anmeldung, Verfügbarkeitsalarm über `up`.
- [proxmox-backup-server.yaml](../../extensions/proxmox-backup-server.yaml) – Betriebsüberwachung: Info-Metrik,
  deren Label nur bei einem Fehler gefüllt ist, mehrere Joblisten in einem Alarm mit `label_replace` und `or`,
  Prognosen und Alter im Vergleich mit `time()`.
- [veeam-backup.yaml](../../extensions/veeam-backup.yaml) – Anmeldung mit Sitzungs-Token (`collect.login`,
  OAuth2-Passwort-Flow) und Abmeldung, eine Reihe je Sitzung, verknüpft zur neuesten je Job, Prognose aus dem Trend
  des freien Platzes mit `deriv()`, Zustands-Zuordnungen in Groß- und Kleinschreibung für mehrere API-Versionen.
- [proxmox-ve.yaml](../../extensions/proxmox-ve.yaml) – API-Token im Header, `each` über Listen, eine Abfrage je
  Objekttyp, Alarme auf Zustandswechsel, eine Dashboard-Tabelle.
- [vmware-vsphere.yaml](../../extensions/vmware-vsphere.yaml) – liest einen Prometheus-Exporter (`format: prometheus`
  mit `include`), Zustände als Labels, Alarme mit `and`/`unless` über Zustände hinweg.
- [rabbitmq.yaml](../../extensions/rabbitmq.yaml) – JSON-Listen auf oberster Ebene (`each: "$"`), `columns` in der
  URL für kleine Antworten, Länge einer Liste mit `#`, Werte, die nur laufende Knoten haben (`optional`), Alarme mit
  `and` über zwei Metriken.
- [kafka.yaml](../../extensions/kafka.yaml) – Prometheus-Exporter, fehlende Zeitreihen als Signal (Partitionen ohne
  Leader) mit `or … * 0`, Vergleich mit dem Höchstwert der letzten Stunden (`max_over_time`).
- [ups-mib.yaml](../../extensions/ups-mib.yaml) – SNMP mit den Standard-Einstellungen, Tabellen je Phase,
  Statuscodes als Kennzahlen.
- [apc-ups.yaml](../../extensions/apc-ups.yaml) – SNMP mit Hersteller-MIB, TimeTicks in Sekunden, Syslog-Regeln.
- [synology-dsm.yaml](../../extensions/synology-dsm.yaml) – SNMP-Tabellen für Festplatten und Volumes,
  Counter64-Größen, Label-Filter in Abfragen.
- [truenas.yaml](../../extensions/truenas.yaml) – Bearer-Token, `each` über eine Liste auf oberster Ebene (`$`),
  POST-Anfragen, `$key`/`$value` eines Objekts, JSON-`null` (wird übersprungen).
- [opnsense.yaml](../../extensions/opnsense.yaml) – Basic Auth mit API-Key und Secret, je Recht eine
  `optional`-Anfrage, eine `text`-Anfrage mit `regex` über eine JSON-Antwort (Werte wie `"1.2 ms"`), `changes()`
  für Failover.
- [unifi-network.yaml](../../extensions/unifi-network.yaml) – API-Key in einem eigenen Header (`headers`), Filter
  in der URL, nur `totalCount` einer Liste lesen (`limit=1`), mehrere `map`s über dasselbe Statusfeld.
- [mantisbt.yaml](../../extensions/mantisbt.yaml) – Betriebsüberwachung: Textabfrage mit `regex` und `const`
  (Fehlerseite mit HTTP 200 erkennen), Token im `Authorization`-Header, Alarm auf ungewöhnliche Antwortzeiten
  mit `quantile_over_time`.
- [snipe-it.yaml](../../extensions/snipe-it.yaml) – Bearer-Token mit `Accept`-Header, Listensummen (`total`),
  Datumswerte mit `timestamp` und Ablauf-Abfragen mit `time()`, `optional`-Anfragen für ältere Versionen.
- [nut-ups.yaml](../../extensions/nut-ups.yaml) – `format: nut` mit den Standard-Einstellungen, Status-Flags als
  Metriken, ein aus zwei Flags berechneter Kennwert.
- [eastron-sdm630.yaml](../../extensions/eastron-sdm630.yaml) – `format: modbus` mit float32-Input-Registern in
  mehreren Blöcken, festen `phase`-Labels und einer Pause für langsame Gateways.
- [dse-genset.yaml](../../extensions/dse-genset.yaml) – `format: modbus` mit Holding-Registern, `bits` eines
  Statusregisters, 32-Bit-Werten, Platzhalterwerten, die Bereichsfilter in PromQL auslassen, und einem Alarm auf dem
  Verlauf eines Zählers (`tlast_change_over_time`, `lifetime`).
- [eaton-ups.yaml](../../extensions/eaton-ups.yaml) – SNMP-Alarmtabelle, deren Zeilen auf bekannte Alarm-OIDs zeigen,
  eine Metrik je Alarm mit `map` und `optional`-Walks.
- [bacnet-cooling.yaml](../../extensions/bacnet-cooling.yaml) – `format: bacnet` mit den Objekten als Einstellungen
  (leere Einstellungen lassen einen Wert aus), ein Flag aus `status-flags`, das Device-Objekt in einer `optional`-Anfrage.
- [mqtt-sensors.yaml](../../extensions/mqtt-sensors.yaml) – `format: mqtt` mit Einstellungen für TLS und
  Client-Zertifikat, eine Reihe je Topic mit `$topic`, `$age` und `$stale`, ein Alarm, der nur Sensoren mit Messwerten zählt.
- [entity-sensor.yaml](../../extensions/entity-sensor.yaml) – SNMP-Tabelle mit Labels aus einer anderen MIB (gleicher
  Index), Festkommawerte, deren Skalierung und Genauigkeit eigene Spalten sind, in PromQL mit `10 ^` verrechnet.
- [apc-rpdu.yaml](../../extensions/apc-rpdu.yaml) – YAML-Anker für gemeinsame Label-Sätze, ein Verhältnis zweier
  Tabellen, verknüpft `on` ein Label, eindeutige Alarm-Betreffe mit `label_join`, eine Regel, die mit
  `max_over_time` 7 Tage zurückblickt.
- [power-room.yaml](../../extensions/power-room.yaml) – ein Paket nur mit Dashboards, das die Metriken mehrerer
  Pakete zusammenführt; [power-supply.yaml](../../extensions/power-supply.yaml) ebenso mit `{__name__=~"…"}`.
- [guacamole.yaml](../../extensions/guacamole.yaml) – Anmeldung mit Formular-Body, Token in einem eigenen Header
  (`login.header`), Abmeldung mit `DELETE`, `each` über ein Objekt mit Kennungen als Schlüssel und `$key`.
- [step-ca.yaml](../../extensions/step-ca.yaml) – öffentlicher Health-Endpunkt mit `map`, `optional`-Anfragen.
- [gitlab.yaml](../../extensions/gitlab.yaml) – Versionsnummern mit verschachtelten `regex`-Gruppen in
  Major/Minor/Patch zerlegt und in PromQL mit einer öffentlichen Release-Liste verglichen; ein Check, der im
  Fehlerfall mit HTTP 503 antwortet.
- [gitea.yaml](../../extensions/gitea.yaml) – eine `text`-Anfrage, deren `regex` zwei unterschiedlich aufgebaute
  Antworten liest (Gitea und Forgejo), `$value[0]` eines Objekts aus Listen, ein optionales Bearer-Token.
- [redfish-bmc.yaml](../../extensions/redfish-bmc.yaml) – `follow` durch verknüpfte Dokumente (Redfish-Sammlungen),
  Labels über `$parent`, Alarme, die einen Messwert mit einer Schwelle aus derselben Antwort vergleichen (`>= bool`).
- [keycloak.yaml](../../extensions/keycloak.yaml) – `collect.login` mit OAuth2 Client Credentials Grant, Health und
  Prometheus-Metriken an einer zweiten Adresse ohne Zugangsdaten.
- [nextcloud.yaml](../../extensions/nextcloud.yaml) – eine öffentliche Statusabfrage entscheidet über die
  Erreichbarkeit, eine zweite optionale Abfrage mit Token-Header *oder* Basic Auth (je nachdem, was ausgefüllt ist),
  `$key`/`$value` eines Objekts mit App-Updates, Füllstände in PromQL aus mehreren Bytewerten berechnet.

### FRITZ!Box einrichten

1. In der FRITZ!Box unter *System → FRITZ!Box-Benutzer* einen eigenen Benutzer für die Überwachung anlegen, mit
   dem Recht **FRITZ!Box Einstellungen**.
2. *Heimnetz → Netzwerk → Netzwerkeinstellungen*: **Zugriff für Anwendungen zulassen** (TR-064) aktivieren; für
   die aktuellen Übertragungsraten zusätzlich **Statusinformationen über UPnP übertragen**.
3. In Ironwatch das Paket *AVM FRITZ!Box* installieren, *Gerät hinzufügen*, unter *Abfrage durch* den Collector im
   Netz der FRITZ!Box wählen (oder *Zentral*, wenn Ironwatch im selben Netz läuft), als Adresse die **IP-Adresse oder
   `fritz.box`** eintragen (andere Hostnamen lehnt die FRITZ!Box als Schutz vor DNS-Rebinding ab), Benutzer und
   Passwort angeben, **Verbindung testen**.

### Proxmox VE einrichten

Das Paket liest einen Proxmox-VE-Host oder einen ganzen Cluster über die API: Knoten, virtuelle Maschinen,
LXC-Container und Storage – Status, CPU, Arbeitsspeicher, Netzwerk, Speicherbelegung und welche Gäste in keinem
Backup-Job enthalten sind. Der Host erscheint als ein System (Detailseite mit Kennzahlen und Diagrammen); alle
Gäste stehen im Dashboard *Proxmox-VMs und -Container*. Gäste mit eigenem Ironwatch-Agenten erscheinen zusätzlich
als eigene Systeme.

1. Auf einem Proxmox-Knoten (Shell als root) einen Benutzer mit Leserechten und ein API-Token anlegen:

   ```bash
   pveum user add ironwatch@pve --comment "Ironwatch monitoring"
   pveum acl modify / --users ironwatch@pve --roles PVEAuditor
   pveum user token add ironwatch@pve monitoring --privsep 0
   ```

   Der letzte Befehl zeigt das Token-Secret **nur einmal** an. `PVEAuditor` darf alles lesen, aber nichts ändern.
2. In Ironwatch das Paket *Proxmox VE* installieren, *Gerät hinzufügen*, die Adresse eines beliebigen Knotens
   (`https://pve01.example.local:8006`), die Token-ID `ironwatch@pve!monitoring` und das Secret eintragen,
   **Verbindung testen**. *Selbstsigniertes Zertifikat akzeptieren* eingeschaltet lassen, solange der Knoten kein
   vertrauenswürdiges Zertifikat hat.

Alarme: *Knoten offline*, *Storage fast voll* (85 %), *Arbeitsspeicher des Knotens hoch* (90 %),
*VM/Container gestoppt* – ein Gast, der in den letzten 24 Stunden lief und jetzt gestoppt ist; Gäste, die immer
aus sind, zählen nicht. *Gast ohne Backup* wird ausgeschaltet angelegt – unter *Einstellungen → Alarmregeln*
einschalten, wenn jeder Gast gesichert sein soll.

### Proxmox Backup Server einrichten

Das Paket *Proxmox Backup Server* überwacht den Betrieb eines PBS, nicht seinen Inhalt: ob die API antwortet,
die Datastores (Belegung, Prognose des PBS, wann sie voll sind, Fehler), fehlgeschlagene Backups, das Alter des
letzten Backups jeder Backup-Gruppe, den letzten Lauf von Garbage Collection, Verify-, Sync- und Prune-Jobs sowie
das Zertifikat. Es fragt alle 5 Minuten ab.

1. Auf dem PBS (Shell als root) einen Benutzer ohne Passwort und ein API-Token anlegen und beiden die Rolle
   **Audit** geben (alles lesen, nichts ändern). Ein Token hat im PBS nur die Rechte, die Benutzer und Token
   gemeinsam haben:

   ```bash
   proxmox-backup-manager user create ironwatch@pbs --comment "Ironwatch monitoring"
   proxmox-backup-manager user generate-token ironwatch@pbs monitoring
   proxmox-backup-manager acl update / Audit --auth-id ironwatch@pbs
   proxmox-backup-manager acl update / Audit --auth-id 'ironwatch@pbs!monitoring'
   ```

   `generate-token` zeigt das Secret **nur einmal** an. In der Weboberfläche: *Konfiguration → Zugriffssteuerung
   → Benutzerverwaltung / API-Token / Berechtigungen*.
2. In Ironwatch das Paket *Proxmox Backup Server* installieren, *Dienst hinzufügen*, die Adresse
   (`https://pbs.example.local:8007`), die Token-ID `ironwatch@pbs!monitoring`, das Secret und den **Datastore**
   eintragen, dessen Backup-Gruppen auf ihr Alter geprüft werden, **Verbindung testen**. *Selbstsigniertes
   Zertifikat akzeptieren* eingeschaltet lassen, solange der PBS kein vertrauenswürdiges Zertifikat hat.

Alarme:

- *PBS nicht erreichbar* (kritisch, nach 10 Minuten): die API antwortet nicht oder lehnt das Token ab.
- *Datastore nicht verfügbar* (kritisch): der PBS kann einen Datastore nicht öffnen (z. B. fehlt die Platte oder
  die NFS-Freigabe). Nicht eingehängte Wechsel-Datastores zählen nicht.
- *Datastore fast voll* (85 %) und *Datastore bald voll* (die Prognose des PBS sagt voll in unter 14 Tagen).
- *Backup fehlgeschlagen*: ein Backup-Task endete in den letzten 24 Stunden mit Fehler oder Warnungen (Betreff:
  Datastore und Gruppe, z. B. `backup01:vm/100`). Gilt für alle Namespaces und Datastores.
- *Backup zu alt*: das letzte Backup einer Gruppe im gewählten Datastore ist älter als 26 Stunden. Gruppen ohne
  Backup seit 30 Tagen gelten als stillgelegt (z. B. eine gelöschte VM) und alarmieren nicht mehr – ihre alten
  Snapshots im PBS entfernen. Geprüft wird nur der Root-Namespace; bei wöchentlichen Backups die Schwelle unter
  *Einstellungen → Alarmregeln* anpassen.
- *Job fehlgeschlagen*: der letzte Lauf der Garbage Collection (`GC <Datastore>`) oder eines Verify-, Sync- oder
  Prune-Jobs war nicht `OK` (Fehler oder Warnungen); endet mit dem nächsten erfolgreichen Lauf.
- *Job überfällig*: ein geplanter Job hätte vor mehr als 2 Stunden starten sollen – der Scheduler des PBS führt
  keine Jobs aus.
- *Zertifikat läuft ab*: das Zertifikat der Weboberfläche läuft in unter 14 Tagen ab.

Hinweise: Der Status der Garbage Collection braucht PBS 3.3 oder neuer (`/admin/gc`); ältere Versionen zeigen die
Abfrage *gc* als fehlgeschlagen, alles andere funktioniert. Gelesen werden nur Pull-Sync-Jobs. Ein Datastore, den
der PBS nicht öffnen kann, und ein nicht eingehängter Wechsel-Datastore haben keine Größe; der Verbindungstest zeigt
das als Warnung der Abfrage *datastores*. Jobs, die noch nie liefen, haben keinen Status und werden nicht bewertet.

### Veeam Backup & Replication einrichten

Das Paket *Veeam Backup & Replication* liest die REST-API des Backup-Servers (Port 9419, Veeam Backup & Replication
12 und 13): das Ergebnis des letzten Laufs jedes Jobs, das Alter des letzten erfolgreichen Laufs je Job, die
Repositories (Belegung, offline, Prognose, wann sie voll sind), die Backup-Proxies und die Lizenz. Es fragt alle
5 Minuten ab; bei jedem Durchlauf meldet es sich mit Benutzer und Passwort an und danach wieder ab.

1. Auf dem Backup-Server einen lokalen oder Domänen-Benutzer für die Überwachung anlegen und ihm unter *Menü →
   Users and Roles* eine Rolle geben:
   - **Backup Viewer** reicht für Jobs, Sitzungen, Repositories und Proxies;
   - Lizenz und Version (*server info*) sind nur mit **Backup Administrator** lesbar. Mit Backup Viewer schlagen
     diese beiden Abfragen im Verbindungstest fehl, alles andere funktioniert.

   Prüfen, dass der Dienst der REST-API (*Veeam Backup Server RESTful API*) läuft und Port 9419 von Ironwatch (oder
   vom Standort-Collector) erreichbar ist.
2. In Ironwatch das Paket *Veeam Backup & Replication* installieren, *Dienst hinzufügen* wählen und Adresse
   (`https://vbr.example.local:9419`), Benutzer (z. B. `EXAMPLE\ironwatch`) und Passwort eintragen. Die zum Server
   passende **Version der REST-API** wählen: `1.1-rev0` für 12.0/12.1, `1.2-rev0` für 12.2/12.3 (Standard),
   `1.3-rev0` für 13. **Verbindung testen** klicken. *Selbstsigniertes Zertifikat akzeptieren* eingeschaltet lassen,
   solange die REST-API kein vertrauenswürdiges Zertifikat hat.

Alarme:

- *Backup-Server nicht erreichbar* (kritisch, nach 10 Minuten): die REST-API antwortet nicht oder lehnt die
  Anmeldung ab.
- *Job fehlgeschlagen* (kritisch) und *Job mit Warnung*: der letzte Lauf eines Jobs endete mit Fehler oder mit
  Warnungen; der Alarm endet mit dem nächsten erfolgreichen Lauf. Deaktivierte Jobs bleiben außen vor. Während ein
  Job läuft, meldet Veeam kein Ergebnis.
- *Backup zu alt*: der letzte Lauf eines Jobs mit Erfolg oder Warnungen endete vor mehr als 26 Stunden.
  Deaktivierte Jobs und Jobs ohne erfolgreichen Lauf seit 30 Tagen (stillgelegt, nur von Hand gestartet) bleiben
  außen vor; bei wöchentlichen Jobs die Schwelle unter *Einstellungen → Alarmregeln* anpassen.
- *Repository offline* (kritisch), *Repository fast voll* (85 %) und *Repository bald voll*: beim Trend des freien
  Platzes der letzten 7 Tage ist das Repository in unter 14 Tagen voll.
- *Proxy offline*: ein nicht deaktivierter Backup-Proxy ist offline (nur Veeam Backup & Replication 13).
- *Lizenz ungültig* (kritisch), *Lizenz läuft ab* (in unter 30 Tagen), *Supportvertrag läuft ab* (Info) und
  *Lizenzinstanzen aufgebraucht* (95 % der lizenzierten Instanzen).

Hinweise: Das Alter des letzten erfolgreichen Laufs ist das jüngere von zwei Quellen – das Ende einer erfolgreichen
Sitzung unter den letzten 500 beendeten Job-Sitzungen und der Start des letzten erfolgreichen Laufs, den Ironwatch
in den letzten 30 Tagen in den Job-Zuständen gesehen hat. Ein Job, der dauerhaft fehlschlägt, alarmiert daher auch
dann, wenn sein letzter Erfolg aus der Sitzungsliste gefallen ist (auf vollen Servern decken 500 Sitzungen weniger
als einen Tag ab); unbekannt ist nur ein Erfolg aus der Zeit, bevor Ironwatch den Server überwachte – dann deckt der
Alarm *Job fehlgeschlagen* den Job ab. Der Proxy-Zustand braucht API 1.3 (Veeam Backup & Replication 13), die Lizenz API 1.2; bei
älteren Versionen schlagen diese Abfragen im Verbindungstest fehl, ohne dass der Server als nicht erreichbar gilt.
Die Größen der Repositories sind die, die Veeam meldet (in GB); Object-Storage-Repositories ohne Kapazität bleiben
bei den Belegungs-Alarmen außen vor. Das Paket ist noch nicht gegen einen echten Backup-Server getestet, nur gegen
die Beispiele der offiziellen API-Referenz.

### VMware vSphere einrichten

Das Paket zeigt ESXi-Hosts, virtuelle Maschinen und Datastores eines vCenters oder eines einzelnen ESXi-Hosts –
Verbindungs- und Betriebszustand, CPU, Arbeitsspeicher und Datastore-Belegung. Das vCenter (bzw. der ESXi-Host)
erscheint als ein System (Detailseite mit Kennzahlen und Diagrammen); alle VMs stehen im Dashboard *vSphere-VMs*.

vCenter verlangt eine Anmelde-Sitzung und liefert über seine REST-API kaum Leistungsdaten. Deshalb fragt Ironwatch
vCenter nicht direkt ab, sondern liest einen kleinen Exporter:
[govc_exporter](https://github.com/Intrinsec/govc_exporter) (Apache 2.0, Image `intrinsec/govc-exporter:1.2.0`).
Er meldet sich mit einem **Benutzer mit Leserechten** an und stellt die Werte im Prometheus-Format bereit. Je
vCenter bzw. einzelnem ESXi-Host gibt es einen Exporter und ein Gerät. ESXi-Hosts, die ein vCenter verwaltet,
nicht zusätzlich einzeln anlegen.

1. **Benutzer mit Leserechten anlegen.**
   - *vCenter:* im vSphere Client unter *Administration → Single Sign-On → Benutzer und Gruppen → vsphere.local*
     den Benutzer `ironwatch-monitor` anlegen. Dann oben im Inventar das vCenter wählen, *Berechtigungen →
     Hinzufügen*, diesen Benutzer, die Rolle **Nur Lesen** (*Read-only*) und *An untergeordnete Objekte
     weitergeben* wählen.
   - *Einzelner ESXi-Host (ohne vCenter):* im ESXi Host Client unter *Verwalten → Sicherheit und Benutzer →
     Benutzer* einen Benutzer anlegen und ihm unter *Host → Berechtigungen* die Rolle **Nur Lesen** geben. Oder
     per SSH-Shell als root:

     ```bash
     esxcli system account add -i ironwatch-monitor -d "Ironwatch monitoring" -p '<passwort>' -c '<passwort>'
     esxcli system permission set -i ironwatch-monitor -r ReadOnly
     ```

   *Nur Lesen* sieht Inventar und Zustände, kann aber nichts ändern und keine Konsole öffnen.
2. **Exporter starten** – dort, von wo aus das vCenter erreichbar ist:
   - *Im Ironwatch-Stack* (das vCenter ist vom Ironwatch-Server aus erreichbar): im Ordner `deploy` das Passwort
     als Secret-Datei ablegen. Es steht nie in `.env` oder in Git, und lesen kann es nur der Exporter (Benutzer
     `nobody`, UID 65534):

     ```bash
     mkdir -p secrets
     read -rsp 'vCenter-Passwort: ' PW; printf '%s' "$PW" > secrets/vsphere-password; unset PW
     sudo chown 65534 secrets/vsphere-password && sudo chmod 400 secrets/vsphere-password
     ```

     In `.env` das Profil sowie Adresse und Benutzer ergänzen, dann `docker compose up -d`:

     ```bash
     COMPOSE_PROFILES=security,vsphere          # oder nur vsphere
     VSPHERE_URL=https://vcenter.example.local/sdk
     VSPHERE_USER=ironwatch-monitor@vsphere.local
     ```

     Der Exporter ist nur im Stack-Netz erreichbar, als `http://vsphere-exporter:9752`. Diese Adresse steht ab
     Werk auf der Liste der erlaubten internen Ziele (*Einstellungen → Erweiterungen → Katalog und Netzzugriff*);
     wurde sie entfernt, `vsphere-exporter:9752` wieder eintragen. Mit
     `VSPHERE_INSECURE=false` prüft er das vCenter-Zertifikat gegen die System-CAs; standardmäßig akzeptiert er
     das selbstsignierte Zertifikat.
   - *Neben einem Standort-Collector* (das vCenter steht in einem Kundennetz) – auf dem Collector-Rechner:

     ```bash
     sudo install -d -m 755 /etc/ironwatch
     read -rsp 'vCenter-Passwort: ' PW; printf '%s' "$PW" | sudo tee /etc/ironwatch/vsphere-password >/dev/null; unset PW
     sudo chown 65534 /etc/ironwatch/vsphere-password && sudo chmod 400 /etc/ironwatch/vsphere-password
     docker run -d --name ironwatch-vsphere-exporter --restart unless-stopped -p 127.0.0.1:9752:9752 \
       -e VC_URL=https://vcenter.example.local/sdk -e VC_USERNAME=ironwatch-monitor@vsphere.local -e VC_INSECURE=true \
       -v /etc/ironwatch/vsphere-password:/run/secrets/vsphere_password:ro \
       --entrypoint /bin/sh intrinsec/govc-exporter:1.2.0 -c \
       'VC_PASSWORD="$(cat /run/secrets/vsphere_password)" && export VC_PASSWORD && exec /bin/govc_exporter --web.disable-exporter-metrics --no-collector.respool --no-collector.spod'
     ```

     Der Port ist nur an `127.0.0.1` gebunden. Der Runner nutzt das Host-Netz und erreicht den Exporter unter
     `http://127.0.0.1:9752`.

   Bei einem einzelnen ESXi-Host lautet die Adresse `https://esxi01.example.local/sdk`, der Benutzer ist der
   lokale Benutzer (ohne `@vsphere.local`). In `docker logs` des Exporters darf kein `Login failure` stehen.
3. In Ironwatch das Paket *VMware vSphere* installieren und *Dienst hinzufügen* wählen. Die Adresse des Exporters
   eintragen (`http://vsphere-exporter:9752` mit *Abfrage durch* *Zentral*, bzw. `http://127.0.0.1:9752` mit dem
   Standort-Collector), dann **Verbindung testen**: Jede Abfrage sollte OK sein, und die Werte sollten Hosts, VMs
   und Datastores enthalten.

Alarme: *ESXi-Host nicht verbunden* (getrennt oder antwortet nicht), *VM ausgeschaltet* (eine VM, die in den
letzten 24 Stunden eingeschaltet war und jetzt aus oder angehalten ist; VMs, die immer aus sind, zählen nicht),
*Datastore fast voll* (85 %), *Datastore nicht erreichbar*, *Arbeitsspeicher des ESXi-Hosts hoch* (90 %). Dazu
kommt *Exporter kann vCenter nicht lesen*: Er schlägt bei falschem Passwort, gesperrtem Benutzer oder fehlenden
Rechten an, die sonst nur als fehlende Werte auffallen würden. Die CPU der VMs wird in MHz angezeigt, so wie
vCenter sie meldet.

### RabbitMQ einrichten

Das Paket überwacht einen RabbitMQ-Cluster (3.12 bis 4.x) über die HTTP-API des Management-Plugins. Es zeigt Speicher-
und Plattenalarme, Knoten, die nicht laufen, Netzwerkpartitionen, Dateideskriptoren sowie bereite und unbestätigte
Nachrichten je Queue. Dazu kommen Queues ohne Consumer. Ein Gerät steht für den ganzen Cluster, denn jeder Knoten
antwortet für alle. Alle Queues stehen im Dashboard *RabbitMQ-Queues*.

Warum die Management-API und nicht der Prometheus-Endpunkt (`rabbitmq_prometheus`, Port 15692)? Der
Prometheus-Endpunkt beschreibt nur den Knoten, den man abfragt. Er kennt weder Partitionen noch Knoten, die nicht
laufen. Einzelne Queues liefert er nur über den teuren Endpunkt `/metrics/per-object`. Die Management-API zeigt den
ganzen Cluster in drei kleinen Abfragen. Ironwatch liest dabei nur die Spalten, die das Paket braucht (`columns=…`).

1. **Monitoring-Benutzer anlegen.** Auf einem Knoten:

   ```bash
   rabbitmqctl add_user ironwatch          # fragt das Passwort ab, es landet nicht in der Shell-History
   rabbitmqctl set_user_tags ironwatch monitoring
   # je virtuellem Host: Zugriff ohne Rechte – nötig, damit die API dessen Queues zeigt
   rabbitmqctl set_permissions --vhost / ironwatch '^$' '^$' '^$'
   rabbitmqctl set_permissions --vhost billing ironwatch '^$' '^$' '^$'
   ```

   Das Tag `monitoring` erlaubt das Lesen von Knoten-, Verbindungs- und Queue-Daten. Die leeren Rechte (`'^$'` für
   configure, write und read) lassen den Benutzer **keine Nachricht veröffentlichen, lesen oder löschen** und nichts
   anlegen. Nicht den Administrator oder das Tag `administrator` verwenden. Neue virtuelle Hosts brauchen dieselbe
   `set_permissions`-Zeile, sonst fehlen ihre Queues.
2. Das Management-Plugin muss laufen (`rabbitmq-plugins enable rabbitmq_management`). Port 15672 (HTTP) bzw. 15671
   (TLS) muss vom Ironwatch-Server oder vom Standort-Collector aus erreichbar sein. Wenn möglich TLS verwenden, denn
   das Passwort geht per Basic Auth mit.
3. In Ironwatch das Paket *RabbitMQ* installieren und *Dienst hinzufügen* wählen. Die Adresse eines Knotens, den
   Benutzer und das Passwort eintragen, dann **Verbindung testen**. Die Abfragen *overview*, *nodes* und *queues*
   sollten OK sein.

Alarme:

- *Knoten läuft nicht* (2 min, kritisch).
- *Speicheralarm* und *Plattenalarm* (kritisch): RabbitMQ blockiert dann alle Publisher.
- *Netzwerkpartition* (kritisch).
- *Speicher nahe am Grenzwert*: 90 % von `vm_memory_high_watermark`.
- *Dateideskriptoren werden knapp*: 80 %.
- *Queue nicht verfügbar* (kritisch): ausgefallen, abgestürzt, oder eine Quorum-Queue ohne Mehrheit.
- *Queue-Rückstau*: mehr als 10.000 bereite Nachrichten für 15 Minuten.
- *Queue wächst stetig*: in einer Stunde um mehr als 1.000 Nachrichten gewachsen und wächst noch.
- *Viele unbestätigte Nachrichten*: mehr als 5.000. Das heißt meist, dass ein Consumer hängt oder nicht bestätigt.
- *Queue ohne Consumer*: Nachrichten warten seit 10 Minuten. Leere Queues ohne Consumer zählen nicht.

Die Schwellen für Rückstau und unbestätigte Nachrichten hängen von der Anwendung ab. In den Alarmregeln lassen sie sich
anpassen.

### Apache Kafka einrichten

Kafka spricht kein HTTP. Ironwatch liest deshalb einen Exporter:
[kafka_exporter](https://github.com/danielqsj/kafka_exporter) (Apache 2.0, Image `danielqsj/kafka-exporter:v1.11.0`).
Er verbindet sich wie ein normaler Client mit den Brokern und stellt die Metadaten des Clusters im Prometheus-Format
bereit. Das Paket zeigt Broker, unterreplizierte und Offline-Partitionen, den Consumer-Lag je Gruppe und Topic und
Consumer-Gruppen ohne Mitglieder. Ein Exporter und ein Gerät stehen für einen Cluster.

Warum dieser Weg? Der JMX-Exporter läuft als Java-Agent in jedem Broker. Er bräuchte ein Gerät je Broker, und seine
Metriknamen hängen von der jeweiligen Regeldatei ab. Den Consumer-Lag liefert er gar nicht. Die REST-APIs von
Redpanda oder Strimzi gibt es nur in diesen Umgebungen. kafka_exporter funktioniert mit jedem Kafka (ZooKeeper oder
KRaft, auch Redpanda und Amazon MSK) und braucht nur Leserechte auf Metadaten.

**Grenzen:** kafka_exporter kennt den **aktiven Controller** nicht (JMX `ActiveControllerCount`). Das Paket erkennt
stattdessen seine Folgen: Partitionen ohne Leader zählen als *offline*, und ein Broker, der aus dem Cluster fällt,
löst *Broker fehlt* aus. Wer den Controller selbst überwachen will, braucht zusätzlich den JMX-Exporter auf den
Controllern. Das übernimmt dieses Paket nicht.

1. **Benutzer mit Leserechten anlegen.** Das ist nur bei Clustern mit Anmeldung (SASL) und ACLs nötig. Beispiel für
   SCRAM:

   ```bash
   kafka-configs.sh --bootstrap-server kafka-1:9093 --command-config admin.properties \
     --alter --add-config 'SCRAM-SHA-512=[password=<passwort>]' --entity-type users --entity-name ironwatch
   for res in "--cluster" "--topic *" "--group *"; do
     kafka-acls.sh --bootstrap-server kafka-1:9093 --command-config admin.properties \
       --add --allow-principal User:ironwatch --operation Describe $res
   done
   ```

   `Describe` auf Cluster, Topics und Gruppen reicht für Metadaten, Offsets und Lag. Der Benutzer bekommt **kein**
   `Read` oder `Write`: Er kann keine Nachrichten lesen oder schreiben und keine Offsets ändern.
2. **Exporter starten**, auf einem Rechner, der die Broker erreicht. Am einfachsten geht das neben dem
   Standort-Collector:

   ```bash
   sudo install -d -m 755 /etc/ironwatch
   read -rsp 'Kafka-Passwort: ' PW; printf 'SASL_USER_PASSWORD=%s\n' "$PW" | sudo tee /etc/ironwatch/kafka-exporter.env >/dev/null; unset PW
   sudo chmod 600 /etc/ironwatch/kafka-exporter.env
   docker run -d --name ironwatch-kafka-exporter --restart unless-stopped -p 127.0.0.1:9308:9308 \
     --env-file /etc/ironwatch/kafka-exporter.env danielqsj/kafka-exporter:v1.11.0 \
     --kafka.server=kafka-1.example.local:9093 --kafka.server=kafka-2.example.local:9093 \
     --sasl.enabled --sasl.mechanism=scram-sha512 --sasl.username=ironwatch \
     --tls.enabled --tls.ca-file=/etc/ssl/certs/ca-certificates.crt
   ```

   Ohne Anmeldung entfallen die `--sasl.*`-Optionen und die Env-Datei, ohne TLS die `--tls.*`-Optionen. Das Passwort
   steht nur in der Env-Datei, nicht in der Kommandozeile oder in `ps`. Der Port ist nur an `127.0.0.1` gebunden. Der
   Exporter hat keine eigene Anmeldung, daher seinen Port nicht ins Netz freigeben. Bei sehr vielen Topics mit
   `--topic.exclude` bzw. `--group.exclude` filtern, denn eine Abfrage liest höchstens 10.000 Zeitreihen (etwa zwei je
   Partition).
3. In Ironwatch das Paket *Apache Kafka* installieren und *Dienst hinzufügen* wählen. `http://127.0.0.1:9308` mit
   dem Standort-Collector unter *Abfrage durch* eintragen, dann **Verbindung testen**. Die Werte sollten
   `kafka_brokers` und `kafka_topic_partitions` enthalten. In `docker logs ironwatch-kafka-exporter` darf kein
   Anmeldefehler stehen.

Alarme:

- *Offline-Partitionen* (kritisch): Partitionen ohne Leader. Niemand kann sie schreiben oder lesen.
- *Partitionen unterrepliziert*: 10 Minuten. Kurze Phasen bei Neustarts oder Umverteilungen sind normal.
- *Broker fehlt* (kritisch): weniger Broker als in den letzten 6 Stunden. Nach einem gewollten Verkleinern endet der
  Alarm nach 6 Stunden.
- *Consumer-Lag hoch*: mehr als 10.000 Nachrichten für 15 Minuten.
- *Consumer-Lag wächst stetig*: in einer Stunde um mehr als 1.000 Nachrichten gewachsen und wächst noch.
- *Consumer-Gruppe ohne Mitglieder*: Lag, aber kein Consumer. Verlassene Gruppen löscht
  `kafka-consumer-groups.sh --delete --group <name>`.

### USV einrichten

Drei Pakete decken die meisten USV-Anlagen mit Netzwerkkarte ab:

- *USV (Standard-UPS-MIB)* für Geräte mit RFC 1628 – Riello (NetMan), Socomec (NET VISION), Generex CS141, Eaton
  und die Netzwerkkarten vieler anderer Hersteller.
- *APC UPS* für APC/Schneider Electric mit Netzwerkkarte (PowerNet-MIB). Es wertet auch die Syslog-Meldungen der
  Karte aus: Batteriebetrieb, Netz wieder da, Selbsttest, Batterietausch, Anmeldungen.
- *Eaton-USV (XUPS-MIB)* für Eaton und Powerware mit Netzwerkkarte (Network-M2/M3, Network-MS, ConnectUPS): die
  Hersteller-MIB ergänzt die Flags Batteriefehler, Batterie gealtert und Batterietest, die Seriennummer und das
  Datum des letzten Batterietauschs.

1. Auf der Netzwerkkarte SNMP einschalten – am besten SNMPv3 mit einem Nur-Lese-Benutzer (APC: *Configuration →
   Network → SNMPv3 → User Profiles* und *Access Control*), sonst v1/v2c mit einer Lese-Community. Zugriff von der
   Adresse des Collectors erlauben.
2. Für die Syslog-Regeln von APC: *Configuration → Logs → Syslog*, Server = Adresse des Standort-Collectors,
   Port 514.
3. In Ironwatch das Paket installieren, *Gerät hinzufügen*, unter *Abfrage durch* den Collector im Netz der USV
   wählen, Adresse, SNMP-Version und Community bzw. v3-Benutzer eintragen und **Verbindung testen**.

![Detailseite einer USV](../images/de/ups.png)

Alarme: *USV im Batteriebetrieb* und *USV-Batterie schwach* (kritisch), *USV überlastet* (kritisch, über 90 % für
2 Minuten), *Geringe USV-Ladung* (unter 50 % für 5 Minuten), *Hohe USV-Last* (über 80 % für 10 Minuten), *Kurze
USV-Restlaufzeit* (unter 10 Minuten für 2 Minuten), *USV im Bypass* (2 Minuten), *USV-Batterie tauschen* (APC:
Tauschanzeige; UPS-MIB: Alarm *Batterie defekt*; Eaton: Batterie gealtert oder Alarm *Batterie defekt*),
*Selbsttest fehlgeschlagen*, *Hohe USV-Batterietemperatur* (über 40 °C für 10 Minuten; APC und UPS-MIB, ein
fehlender Fühler löst keinen Alarm aus), *USV-Alarm* (UPS-MIB und Eaton: aktive Alarme), *USV-Selbsttest
abgeschaltet* (APC: automatischer Test auf *nie*) und für Eaton *USV-Batteriefehler*, *USV-Temperaturalarm* und
*USV-Störung* (intern, Wechselrichter oder Ladegerät). Antwortet die Karte nicht, meldet sich *Netzwerkgerät
antwortet nicht*.

Datum des Selbsttests: Nur APC-Karten melden ein Kalenderdatum (angezeigt als *Letzter Selbsttest*). Die UPS-MIB
kennt nur die Laufzeit der Karte beim letzten Test – nach einem Neustart der Karte verloren, und viele Karten melden
nur über SNMP gestartete Tests –, die XUPS-MIB gar kein Datum; daher gibt es keine Regel „Selbsttest überfällig“.
Maßgeblich ist der automatische Selbsttest-Zeitplan der USV (APC: *USV-Selbsttest abgeschaltet* prüft ihn). Das
Datum des Batterietauschs (APC, Eaton) ist Freitext auf der Karte und wird nur angezeigt.

### USV mit Network UPS Tools einrichten

USV-Anlagen ohne Netzwerkkarte – meist per USB angeschlossen – verwaltet [Network UPS Tools](https://networkupstools.org)
(NUT) auf dem Server, an dem sie hängen; Synology, QNAP, TrueNAS, OPNsense, pfSense und Proxmox-Hosts mit dem Paket
`nut` betreiben denselben Server. Das Paket *USV (Network UPS Tools)* liest je Gerät eine USV über das NUT-Protokoll
(TCP 3493, nur lesend, ohne Anmeldung): Zustand (Netzbetrieb, Batteriebetrieb, Batterie schwach, Batterie tauschen,
Überlast), Ladung, Restlaufzeit, Last, Ein- und Ausgangsspannung, Batteriespannung und -temperatur sowie Modell,
Firmware und Treiber.

1. upsd Verbindungen aus dem Netz annehmen lassen: in der `upsd.conf` `LISTEN 0.0.0.0 3493` (oder die eigene Adresse
   des Servers) eintragen und upsd neu starten; ab Werk lauscht er nur auf localhost. In der Firewall TCP 3493 von
   der Adresse des Collectors erlauben. Zum Lesen ist kein Benutzer in der `upsd.users` nötig.
   - Synology DSM: *Systemsteuerung → Hardware & Energie → USV*, *Netzwerk-USV-Server aktivieren* einschalten und
     unter *Zugelassene DiskStation-Geräte* die Adresse des Collectors eintragen. Der USV-Name ist `ups`.
2. Den USV-Namen auf dem NUT-Server ermitteln: `upsc -l` (z. B. `ups`); `upsc <Name>` zeigt die Werte.
3. In Ironwatch das Paket installieren, *Gerät hinzufügen*, unter *Abfrage durch* den Collector im Netz des Servers
   wählen, die Adresse des NUT-Servers und den USV-Namen eintragen und **Verbindung testen**. Ein falscher Name zeigt
   *the NUT server does not know the UPS*, ein Treiber ohne Verbindung zur USV *DATA-STALE*.

Nicht jede USV meldet jeden Wert – eine APC Back-UPS etwa hat keine Ausgangsspannung; fehlende Werte entfallen.
Alarme: *USV im Batteriebetrieb*, *USV-Batterie schwach* und *USV überlastet* (kritisch), *USV-Batterie tauschen*,
*Kurze USV-Restlaufzeit* (unter 10 Minuten für 2 Minuten), *Hohe USV-Last* (über 80 % für 10 Minuten), *USV im
Bypass* (2 Minuten) und *Hohe USV-Batterietemperatur* (über 40 °C für 10 Minuten). Das Ergebnis des letzten
Selbsttests (`ups.test.result`) meldet NUT als je Treiber verschiedenen Freitext; es wird daher nicht ausgewertet.
Antwortet der NUT-Server nicht, meldet sich *Netzwerkgerät antwortet nicht*.

### Energiezähler Eastron SDM630 einrichten

Das Paket *Energiezähler Eastron SDM630 (Modbus)* liest einen dreiphasigen SDM630 (auch SDM630-Modbus V2) über
Modbus TCP: Spannung, Strom, Wirkleistung und Leistungsfaktor je Phase, gesamte Wirk- und Scheinleistung,
Gesamt-Leistungsfaktor, Frequenz sowie bezogene, gelieferte und gesamte Energie. Es liest nur Input Register
(Funktionscode 4). Der Zähler selbst spricht Modbus RTU über RS485 und wird deshalb über ein Modbus-TCP-Gateway
(RS485 auf Ethernet; am Zähler standardmäßig 9600 Baud, 8N1) angebunden.

1. Zähler mit dem Gateway verbinden und das Gateway als Modbus-TCP-Server auf Port 502 einstellen. Die
   Modbus-Adresse des Zählers notieren (Standard 1).
2. In Ironwatch das Paket installieren, *Gerät hinzufügen*, unter *Abgefragt von* den Collector im Netz des Zählers
   wählen, Adresse des Gateways und die Zähleradresse als *Unit-ID* eintragen, dann **Verbindung testen**. Das
   Ergebnis listet jedes Register mit seinem Rohwert. *Gateway target device failed to respond* bedeutet eine
   falsche Unit-ID oder Baudrate.

Energie wird in Wh gespeichert (`sdm630_import_energy_wh` usw.). Alarme: *Phasenspannung fehlt* (kritisch, unter
50 V), *Niedrige Phasenspannung* (unter 207 V für 5 Minuten), *Hohe Phasenspannung* (über 253 V für 5 Minuten) und
*Netzfrequenz außerhalb des Bereichs* (mehr als 0,5 Hz von 50 Hz entfernt für 2 Minuten). Antwortet das Gateway
nicht, meldet sich *Netzwerkgerät antwortet nicht*. Weitere Zähler lassen sich mit demselben Anfragetyp als eigene
Pakete ergänzen, siehe [Modbus-Anfragen](#modbus-anfragen).

### Generator-Steuerung (Deep Sea Electronics) einrichten

Das Paket *Generator-Steuerung Deep Sea Electronics (Modbus)* liest eine DSE-Steuerung einer Netzersatzanlage über
Modbus TCP – Steuerungen mit Ethernet-Anschluss oder RS485-Steuerungen hinter einem Modbus-TCP-Gateway. Es verwendet die
Registertabelle des DSE-Standards *GenComm* (Version 2.228) und liest nur Holding-Register (Funktionscode 3):
Betriebsart-Tasten und die Systemsteuerungs-Seite werden nie angesprochen.

1. In der Konfiguration der Steuerung Modbus TCP einschalten (oder den RS485-Anschluss und das Gateway), die Slave-ID
   notieren und eine feste Adresse vergeben. TCP 502 nur vom Standort-Collector erlauben – Modbus kennt keine Anmeldung, die
   Steuerung bleibt also im Gebäudetechnik-Netz und ein Standort-Collector dort fragt sie ab.
2. In Ironwatch das Paket installieren, *Gerät hinzufügen*, unter *Abfrage durch* den Standort-Collector wählen,
   Adresse und Slave-ID als *Unit* eintragen und **Verbindung testen**. Der Test listet jedes Register mit Rohwert;
   Register, die die Steuerung nicht kennt, zeigen den GenComm-Wert „nicht implementiert“ (z. B. `0xFFFF`) und
   fehlen in Fakten, Diagrammen und Alarmen.

Werte: Betriebsart, Flags für Abschaltalarm, kontrollierte Abschaltung, elektrische Auslösung und Warnalarm, Motordrehzahl,
Kühlmitteltemperatur, Öldruck, Tankfüllstand, Spannung der Starterbatterie, Generator- und Netzspannung (L-N je
Phase) und -frequenz, Generatorleistung sowie (Seite 7 der Familien 8xxx/7xxx/6xxx/L40x/4xxx) Betriebsstunden, Anzahl
der Starts und die Zeit bis zur nächsten Wartung. Die Familien 3xx und Exxx belegen Seite 7 anders: Dort sind
Betriebsstunden, Starts, *Generator-Wartung fällig* und *Generator-Probelauf überfällig* nicht gültig – diese beiden
Regeln für solche Steuerungen unter *Einstellungen → Alarmregeln* abschalten.

Alarme: *Generator nicht in AUTO* (kritisch, 15 Minuten in STOP, OFF, MANUELL, Test ohne Last oder
Konfigurationsmodus – der klassische Fehler nach einer Wartung; *AUTO mit manueller Rückschaltung* zählt als
automatisch, und *Test mit Last* löst nicht aus, weil der monatliche Lasttest in dieser Betriebsart mit Personal vor
Ort läuft; ein vergessener Test zeigt sich als *Generator läuft*), *Generator-Abschaltalarm* (kritisch:
Abschaltalarm, kontrollierte Abschaltung, elektrische Auslösung oder Steuerungsfehler – ein Startversagen erscheint
hier als der Abschaltalarm, den die Steuerung auslöst), *Netzausfall am Generator* (kritisch, eine Netzphase eine Minute unter
80 V; es zählen nur Phasen, die in den letzten 7 Tagen über 150 V hatten – einphasige oder nicht angeschlossene
Netzmessung löst keinen Alarm aus), *Generator läuft* (der Motor dreht eine Minute – bei Netzausfall und bei
geplanten Probeläufen in AUTO; nicht in den manuellen Testbetriebsarten *Test mit Last* und *Test ohne Last*), *Generator-Warnalarm*, *Generator-Kraftstoff niedrig* (unter 30 %), *Generator-Starterbatterie
schwach* (unter 12 V je 12 V für 10 Minuten; eine Batterie, die in den letzten 7 Tagen über 18 V hatte, gilt
als 24-V-Batterie), *Generator-Wartung
fällig* und *Generator-Probelauf überfällig* (die Motorlaufzeit ist seit mehr als 30 Tagen nicht gewachsen; der
Schwellwert lässt sich bis 45 Tage, das Fenster der Regel, erhöhen; ein neues Gerät zählt nur die Tage, die
Ironwatch es kennt).

Nicht im Standard und daher nicht gelesen: das Datum des letzten Probelaufs (der Verlauf der Motorlaufzeit ersetzt
es), Flags für „Netz vorhanden“ und „Generator auf Last“ (Netzspannung und Motordrehzahl ersetzen sie) und die
einzelnen benannten Alarme (Startversagen, Öldruck niedrig, …) – ihre Registerposition unterscheidet sich je
Steuerungsfamilie; welcher Alarm hinter *Abschaltalarm* steckt, zeigen Display oder Ereignisprotokoll der Steuerung.
Steuerungen von ComAp, DEIF und Woodward sind noch nicht abgedeckt. Das Paket wurde gegen aus dem Standard gebaute
Registerabbilder getestet, nicht gegen eine echte Steuerung – vor dem Verlass auf die Alarme die Werte in
**Verbindung testen** prüfen.

### Klimagerät (BACnet) einrichten

Das Paket *Klimagerät (BACnet/IP)* liest ein Präzisionsklimagerät (Umluftkühlgerät, Reihenkühler) über BACnet/IP:
Zuluft- und Rücklufttemperatur, Zuluft- und Rückluft-Sollwert, Rückluftfeuchte, Verdichter läuft, Sammelstörung und
Filterwechsel fällig, dazu Hersteller, Modell, Firmware und Systemzustand des Reglers. Es liest nur.

1. BACnet/IP am Gerät oder an seiner BACnet-Karte aktivieren (UDP 47808) und die Datenpunktliste (BACnet-Objektliste,
   PICS) aus der Herstellerdokumentation oder der Weboberfläche des Geräts besorgen. Geräte an BACnet MS/TP werden
   über einen BACnet-Router erreicht.
2. In Ironwatch das Paket installieren, *Gerät hinzufügen*, unter *Abgefragt von* den Collector im Gebäudenetz
   wählen, die Adresse des Geräts und, falls bekannt, seine Geräteinstanz eintragen. Die BACnet-Objekte der
   Datenpunkte wie in der Datenpunktliste eintragen, z. B. `analog-input:1` oder `ai:1`. Nur die Zulufttemperatur
   ist Pflicht (Standard `analog-input:1`); die übrigen Datenpunkte haben bewusst keinen Standard – ein geratenes
   Objekt könnte einen Fehlalarm auslösen – und werden nicht gelesen, solange sie leer sind. Dann **Verbindung
   testen**: Das Ergebnis listet jedes Objekt mit seinem Wert; *unknown
   object* bedeutet eine falsche Objektnummer.

Binärobjekte lesen 1 für *aktiv* – das Paket erwartet, dass *aktiv* Störung, Verdichter läuft und Filter verschmutzt
bedeutet. Temperaturen werden in °C erwartet (Eigenschaft `units` = 62). Für ein Gerät hinter einem BACnet-Router
oder um das Gerät per *Who-Is* zu finden, das Paket kopieren und `network`/`mac` bzw. `discover` setzen, siehe
[BACnet-Anfragen](#bacnet-anfragen).

Alarme: *Störung Klimagerät* (kritisch, Sammelstörung aktiv), *Zulufttemperatur hoch* (über 27 °C für 5 Minuten, die
Obergrenze des von ASHRAE empfohlenen Zuluftbereichs), *Zuluft über Sollwert* (mehr als 3 K für 15 Minuten),
*Zuluftfühler gestört* (Fault-Flag der Zulufttemperatur), *Klimagerät nicht betriebsbereit* (kritisch, Systemzustand
*non-operational*) und *Filterwechsel fällig* (Info). Antwortet das Gerät nicht, meldet sich *Netzwerkgerät antwortet
nicht*.

### MQTT-Sensoren einrichten

Das Paket *MQTT-Temperatur- und Feuchtesensoren* abonniert Sensoren, die flaches JSON per MQTT veröffentlichen, etwa
Zigbee-Sensoren über [Zigbee2MQTT](https://www.zigbee2mqtt.io/) (`zigbee2mqtt/<name>` →
`{"temperature": 21.4, "humidity": 48, "battery": 91, "linkquality": 120}`). Eine Instanz ist eine Verbindung zum
Broker; jedes Topic unterhalb des Topic-Filters wird zu einem Sensor mit dem Label `topic`. Gelesen werden
Temperatur, Luftfeuchte, Luftdruck, Batterie und Funkqualität sowie die Zeit seit der letzten Nachricht jedes
Sensors.

1. Auf dem Broker einen Benutzer anlegen, der die Sensor-Topics nur **lesen** (abonnieren) darf – in Mosquitto etwa
   per ACL `topic read zigbee2mqtt/#`. Ironwatch veröffentlicht nie; die ACL stellt das auch auf Seite des Brokers
   sicher.
2. In Ironwatch das Paket installieren, *Gerät hinzufügen* und unter *Abgefragt von* den Collector wählen, der den
   Broker erreicht (oder *Zentral*). Broker-Adresse, Benutzer und Passwort, den Topic-Filter (Standard
   `zigbee2mqtt/+`) und nach wie vielen Minuten ohne Nachricht ein Sensor als veraltet gilt (Standard 90 – viele
   Batteriesensoren melden nur bei Änderung, mindestens einmal pro Stunde) eintragen. Für TLS *TLS* einschalten und bei
   Bedarf das CA-Zertifikat und ein Client-Zertifikat mit Schlüssel einfügen. Dann **Verbindung testen**: Das Ergebnis
   listet die Topics mit ihrer letzten Nachricht.

Alarme: *Sensor veraltet* (ein Sensor, der in den letzten 7 Tagen eine Temperatur oder Luftfeuchte gemeldet hat,
schickt länger als die eingestellte Zeit keinen Messwert – beurteilt anhand der gespeicherten Historie, also auch
für einen Sensor, der vor einem Neustart von Ironwatch oder des Collectors verstummt ist; nicht, solange der Broker
nicht erreichbar ist, und nicht für gelöschte oder deaktivierte Instanzen), *Sensortemperatur hoch* (über 30 °C für 10 Minuten),
*Sensor-Luftfeuchte hoch* (über 70 % für 15 Minuten), *Sensor-Luftfeuchte niedrig* (unter 20 % für 30 Minuten) und
*Sensor-Batterie schwach* (Info, unter 15 % für eine Stunde). Ist der Broker nicht erreichbar, meldet sich *System
nicht erreichbar*. Sensoren mit anderen Nachrichten (z. B. Tasmota `tele/<gerät>/SENSOR` mit verschachtelten
Objekten) lassen sich als eigene Pakete ergänzen, siehe [MQTT-Anfragen](#mqtt-anfragen).

### Raumsensoren einrichten

Hitze, Wasser und offene Türen legen Serverräume und Netzwerkschränke öfter lahm als Software. Zwei Pakete lesen
Raumsensoren über SNMP:

- *Sensoren (Standard-ENTITY-SENSOR-MIB)* für jedes Gerät mit der ENTITY-SENSOR-MIB (RFC 3433) – Sensor-Boxen und
  Gateways, aber auch Switches, Router und PDUs. Es liest jeden Sensor mit seinem Namen: Temperatur, Luftfeuchte,
  Luftstrom, Spannung, Strom, Leistung und Kontaktsensoren (wahr/falsch), und rechnet die Festkommawerte mit der
  Skalierung und Genauigkeit um, die das Gerät meldet.
- *APC-Umgebungssensoren* für die Temperatur-/Feuchtefühler (AP9335T, AP9335TH) und Kontakte (AP9810) an den
  Universal-I/O-Ports von APC-/Schneider-Electric-Netzwerkkarten (NMC 2 und 3, z. B. in USV-Anlagen).

APC-Rack-PDUs melden eigene Fühler sowie Tür-, Rauch- und Leckagesensoren, siehe [Rack-PDUs](#rack-pdus-einrichten).

1. Am Gerät SNMP aktivieren – am besten SNMPv3 mit einem Nur-Lese-Benutzer, sonst v1/v2c mit einer Lese-Community –
   und den Zugriff von der Adresse des Collectors erlauben.
2. Die Kontaktsensoren so benennen, dass man sieht, was sie sind: Die MIBs kennen nur „Kontakt“ und „wahr/falsch“,
   deshalb erkennen die Regeln für Wasser, Rauch und Tür einen Sensor an einem ganzen Wort im Namen – *Wasser*,
   *Wassermelder*, *Leck*, *Leckage* (auch *water*, *leak*, *leakage*, *flood*); *Rauch*, *Rauchmelder*, *Brandmelder*
   (*smoke*, *fire alarm*); *Tür*, *Türkontakt* (*door*). „Firewall“ oder „Schranklüfter“ zählen nicht. Bei
   APC-Karten zusätzlich den Normalzustand jedes Kontakts einstellen; die Karte meldet Alarm, wenn der Kontakt ihn
   verlässt.
3. In Ironwatch das Paket installieren, *Gerät hinzufügen*, unter *Abgefragt von* den Collector im Netz des Geräts
   wählen, Adresse, SNMP-Version und Community bzw. v3-Benutzer eintragen, dann **Verbindung testen**.

Alarme: *Raumtemperatur hoch* (über 30 °C für 5 Minuten) und *kritisch* (über 35 °C für 2 Minuten), *Luftfeuchte
hoch* bzw. *niedrig* (über 80 % bzw. unter 20 % für 10 Minuten), *Wasser erkannt* und *Rauch erkannt* (kritisch,
sofort), *Tür offen* (für 10 Minuten), *Kontakt im Alarm* (APC, übrige Kontakte) und *Sensor antwortet nicht* (das
Gerät hat keinen Messwert oder den Fühler verloren, für 5 Minuten). Antwortet das Gerät selbst nicht, meldet sich
*Netzwerkgerät antwortet nicht*. Schwellen und Dauern lassen sich in den Alarmregeln ändern.

Bei der ENTITY-SENSOR-MIB zählen Messwerte nur, solange das Gerät den Sensor als in Ordnung meldet; ein nicht
verfügbarer oder defekter Sensor löst *Sensor antwortet nicht* statt eines falschen Messwerts aus. Switches und Router
führen ihre internen Sensoren (CPU, ASIC, Transceiver) in derselben Tabelle, und die sind deutlich wärmer als der Raum.
Die Regeln für die Raumtemperatur und das Dashboard *Strom & Raum* nehmen deshalb nur Sensoren, deren Name sie als
Raumsensor ausweist: ein Wort wie *Raum*, *Serverraum*, *Umgebung*, *Fühler*, *Rack* (*room*, *ambient*,
*environment*, *probe*) oder ein Name, der nur *Temperature 2* oder *Sensor 1* lautet – die Vorgabe vieler
Sensor-Boxen. Die Detailseite zeigt weiterhin alle Temperaturen.

### Rack-PDUs einrichten

Zwei Pakete lesen gemessene und schaltbare Rack-PDUs über SNMP – **nur lesend**: Sie schalten weder Steckdosen noch
Sicherungen.

- *APC-Rack-PDU* für APC-/Schneider-Electric-Rack-PDUs mit rPDU2-Firmware (PowerNet-MIB): Leistung, Scheinleistung,
  Leistungsfaktor und Energie je PDU, Strom, Spannung und Leistung je Phase, Strom je Bank mit der Absicherung,
  Steckdosenzustände, Strom und Energie je Steckdose (Modelle mit Messung je Steckdose) sowie die Fühler und Tür-,
  Rauch-, Leckage-, Bewegungs- und Vibrationssensoren am Sensor-Port. Kaskadierte PDUs erscheinen mit ihrer Nummer in
  der Kette.
- *Eaton ePDU* für Eaton ePDU G3/G4 (EATON-EPDU-MIB): Spannung, Strom, Nennstrom und Last je Eingangsphase, Leistung,
  Scheinleistung, Leistungsfaktor, Frequenz und Energie je Eingang, Strom, Last und Zustand je Sicherungsgruppe,
  Steckdosenzustände, Strom, Leistung und Energie je Steckdose. Kaskadierte Einheiten erscheinen mit ihrem
  Strapping-Index im Label `row` (z. B. `0.1.3` = Einheit 0, Eingang 1, Zeile 3).

1. SNMP an der Netzwerkschnittstelle der PDU aktivieren (SNMPv3 mit Nur-Lese-Benutzer oder v1/v2c mit
   Lese-Community) und den Zugriff von der Adresse des Collectors erlauben. Ein Nur-Lese-Benutzer genügt; die Pakete
   schreiben nie.
2. In Ironwatch das Paket installieren, *Gerät hinzufügen*, unter *Abgefragt von* den Collector im Netz der PDU
   wählen, Adresse und SNMP-Zugang eintragen, dann **Verbindung testen**. Tabellen, die ein Modell nicht hat (Bänke,
   Messung je Steckdose, schaltbare Steckdosen, Sensoren), sind optional und markieren die PDU nicht als gestört.

Alarme:

- *PDU-Phase nahe der Absicherung*: Der Strom einer Phase liegt 5 Minuten über 80 % ihres Nennstroms – bei dieser
  Last löst eine beidseitig versorgte PDU aus, wenn die andere Seite ausfällt. APC vergleicht mit dem Nennstrom je
  Phase der PDU, Eaton mit dem Nennstrom des Eingangs (Prozentwert der PDU).
- *PDU-Bank nahe der Absicherung* (APC) und *PDU-Sicherung nahe ihrem Nennstrom* (Eaton): dasselbe für Bänke und
  Sicherungsgruppen.
- *PDU-Überlast* (APC, kritisch): Eine Phase oder Bank meldet Überlast nach den Schwellen der PDU. *PDU-Sicherung
  ausgelöst* (Eaton, kritisch): Eine Sicherung ist aus.
- *PDU-Phasen ungleich belastet*: (höchster − niedrigster Phasenstrom) / Mittelwert über 50 % für 15 Minuten, ab 2 A
  mittlerer Last.
- *PDU-Steckdose abgeschaltet*: Eine Steckdose ist aus, war aber in den letzten 7 Tagen irgendwann an. Nie genutzte
  Steckdosen bleiben still; der Alarm endet, wenn die Steckdose wieder an ist, spätestens nach 7 Tagen.
- APC-Sensoren: Raumtemperatur, Luftfeuchte, Wasser, Rauch, Tür und Sensorverbindung wie bei den
  [Raumsensoren](#raumsensoren-einrichten), nach dem Sensortyp, den die PDU meldet. Eaton: *PDU-Einheit antwortet
  nicht*, wenn das Netzwerkmodul eine kaskadierte Einheit verliert.

Antwortet die PDU nicht, meldet sich *Netzwerkgerät antwortet nicht*. Energie wird in Wh gespeichert
(`apc_rpdu_energy_wh`, `eaton_epdu_energy_wh`, auch je Steckdose); die PDUs erlauben das Zurücksetzen der Zähler, was
`increase()` berücksichtigt.

Raritan-PDUs (PDU2-MIB) sind noch nicht abgedeckt: Sie führen alle Messwerte in einer Tabelle, indiziert nach
Sensortyp, und geben die Nachkommastellen in einer eigenen Tabelle an – das kann die Anfrage-Engine noch nicht
zusammenführen.

### Das Dashboard „Strom & Raum“

Das Paket *Dashboard Strom & Raum* ergänzt das Dashboard *Strom & Raum* für die Sensor-, PDU- und USV-Pakete:
Sensoren über 30 °C, Kontakte im Alarm, USV im Batteriebetrieb, ausgelöste Sicherungen, die höchste Temperatur je
Standort, alle Kontakte mit Zustand, die höchste Phasenlast je PDU, die Leistung je Standort und die PDU-Energie der
letzten 30 Tage je Mandant und Standort – eine Grundlage für die Verteilung der Stromkosten. Es hat keine eigenen
Geräte; Felder von Paketen, die nicht installiert sind, bleiben leer.

### Das Dashboard „Stromversorgung“

Das Paket *Dashboard Stromversorgung* ergänzt das Dashboard *Stromversorgung* für die USV- und Generator-Pakete
(UPS-MIB, APC, Eaton, NUT, DSE): USV im Batteriebetrieb und im Bypass, Generatoren nicht in AUTO und laufende
Generatoren, Stromquelle und Restlaufzeit jeder USV, Betriebsart und Tage seit dem letzten Motorlauf jedes
Generators, Batterieladung und Tankfüllstand im Verlauf. Es hat keine eigenen Geräte; Felder von Paketen, die nicht
installiert sind, bleiben leer.

### Synology-NAS einrichten

Das Paket *Synology DSM* liest DSM 6 und 7 über SNMP: System, Netzteil und Lüfter, Temperatur, jede Festplatte
(Zustand, Gesundheit ab DSM 7, Temperatur, defekte Sektoren, Restlebensdauer von SSDs), Speicherpools und Volumes
(Zustand, Belegung, Prognose bis voll, laufende Datenbereinigung), CPU, Arbeitsspeicher, Netzwerk und ob ein
DSM-Update verfügbar ist. Snapshots, Replikation und der Zeitpunkt der letzten Datenbereinigung stehen nicht in den
SNMP-MIBs von Synology; die DSM-Web-API bräuchte eine Sitzungs-ID in der Adresse, die Pakete aus Sicherheitsgründen
nicht unterstützen.

1. In DSM *Systemsteuerung → Terminal & SNMP → SNMP* öffnen und den SNMP-Dienst aktivieren – am besten **SNMPv3**
   mit Benutzer, Authentifizierung (SHA) und Verschlüsselung (AES), sonst SNMPv1/v2c mit einer anderen Community
   als `public`.
2. Ist die DSM-Firewall aktiv, UDP-Port 161 von der Adresse des Collectors erlauben.
3. In Ironwatch das Paket *Synology DSM* installieren, *Gerät hinzufügen*, unter *Abfrage durch* den Collector im
   Netz des NAS wählen, Adresse, SNMP-Version und Community bzw. v3-Benutzer eintragen und **Verbindung testen**.
   Unter DSM 6 meldet die Anfrage *disk_health* eine Warnung, weil es den Wert erst ab DSM 7 gibt.

![Detailseite eines Synology-NAS](../images/de/synology.png)

Alarme: *Synology-Systemfehler*, *Synology-Netzteil ausgefallen*, *Volume beeinträchtigt oder abgestürzt* und
*Festplatte ausgefallen* (kritisch), *Festplattengesundheit kritisch* (DSM 7: kritisch oder fällt aus),
*Synology-Lüfter ausgefallen*, *Volume fast voll* (85 % für 15 Minuten), *Volume bald voll* (beim Wachstum der
letzten 3 Tage in weniger als 14 Tagen voll; erst nach 12 Stunden Daten), *Neue defekte Sektoren* (Zuwachs in
24 Stunden), *SSD verschlissen* (DSM 7: weniger als 10 % Restlebensdauer), *Synology-Systemtemperatur hoch* (60 °C
für 10 Minuten), *Festplattentemperatur hoch* (55 °C für 10 Minuten) und *DSM-Update verfügbar* (Info). Die
Belegung wird nur für Volumes angezeigt: Der freie Platz eines Speicherpools ist der noch nicht an Volumes vergebene
Platz und liegt meist nahe null.

### TrueNAS einrichten

Das Paket *TrueNAS* liest TrueNAS SCALE (und CORE) über die REST-API: Pools (Zustand, Gesundheit, Belegung,
Prognose bis voll, letzter Scrub bzw. Resilver mit Fehlerzahl), Festplatten und ihre Temperatur, periodische
Snapshot-Aufgaben, Replikations- und Cloud-Sync-Aufgaben (Zustand des letzten Laufs), die Meldungen, die TrueNAS
selbst anzeigt, Arbeitsspeicher, Last und verfügbare Updates.

1. In TrueNAS einen API-Schlüssel anlegen: Benutzermenü (oben rechts) → *API Keys* → *Add*. Ab TrueNAS 24.04 lässt
   sich der Schlüssel für einen Benutzer mit der Rolle *Read-only administrator* anlegen; ältere Versionen kennen nur
   Schlüssel mit vollem Zugriff. Den Schlüssel kopieren – TrueNAS zeigt ihn nur einmal.
2. In Ironwatch das Paket *TrueNAS* installieren, *Gerät hinzufügen*, Adresse (`https://truenas.example.local`) und
   Schlüssel eintragen und **Verbindung testen**. *Selbstsigniertes Zertifikat akzeptieren* eingeschaltet lassen,
   solange TrueNAS kein vertrauenswürdiges Zertifikat hat.

![Detailseite eines TrueNAS](../images/de/truenas.png)

Alarme: *Pool beeinträchtigt oder offline* und *Kritische TrueNAS-Meldung* (aktive, nicht verworfene Meldungen der
Stufen kritisch, Alarm und Notfall in der TrueNAS-Oberfläche) sind kritisch. Dazu *Pool fast voll* (80 % für
15 Minuten – ab hier wird ZFS langsamer), *Pool bald voll* (beim Wachstum der letzten 3 Tage in weniger als 14 Tagen
voll; erst nach 12 Stunden Daten), *Scrub hat Fehler gefunden*, *Lange kein Scrub* (letzter Scrub älter als
45 Tage; TrueNAS prüft standardmäßig alle 35 Tage), *Snapshot-Aufgabe fehlgeschlagen*, *Replikation
fehlgeschlagen* und *Cloud-Sync fehlgeschlagen* (nur aktivierte Aufgaben), *TrueNAS-Meldung* (Stufen Warnung und
Fehler), *Festplattentemperatur hoch* (55 °C) und *TrueNAS-Update verfügbar* (Info). Ein Pool, der nie geprüft
wurde oder dessen letzter Lauf ein Resilver war, hat kein Scrub-Datum und löst *Lange kein Scrub* nicht aus.
SMART-Fehler meldet TrueNAS selbst; sie kommen als *TrueNAS-Meldung* an. TrueNAS 25.04 kennzeichnet die
REST-API als veraltet zugunsten einer WebSocket-API; das Paket funktioniert, solange TrueNAS sie noch anbietet.

### Server-Hardware (Redfish) einrichten

Das Paket *Server-Hardware (Redfish)* liest den Baseboard Management Controller (BMC) eines Servers über die
DMTF-Redfish-API – Dell iDRAC 8/9, HPE iLO 4/5/6, Lenovo XClarity Controller, Supermicro, Fujitsu iRMC, OpenBMC und
andere. Es sieht, was das Betriebssystem nicht sieht: Gesamtzustand und Einschaltstatus, Netzteile und ihre
Redundanz, Leistungsaufnahme, Temperaturen mit den im BMC eingestellten Schwellen, Lüfter und Lüfter-Redundanz,
RAID- und NVMe-Controller, Laufwerke (Zustand, vorhergesagter Ausfall, Restlebensdauer von SSDs) und Volumes
(virtuelle Laufwerke), Speicher- und Prozessorzustand sowie als Inventar Hersteller, Modell, Seriennummer, BIOS und
BMC-Firmware. Es deckt auch Hosts ohne Ironwatch-Agent ab (ESXi-Hosts, Appliances). Die Ressourcen-Pfade
unterscheiden sich je Hersteller; das Paket beginnt bei den Redfish-Sammlungen und folgt deren Verweisen, daher
genügt die BMC-Adresse.

1. Auf dem BMC einen **Benutzer nur mit Leserechten** anlegen:
   - **Dell iDRAC 9:** *iDRAC Settings → Users → Local Users → Add*, Rolle *Read Only*. Redfish ist standardmäßig
     eingeschaltet (*iDRAC Settings → Services → Redfish*). iDRAC 8 braucht eine aktuelle Firmware.
   - **HPE iLO 5/6:** *Administration → User Administration → New*, keine Rechte außer *Login*. iLO 4 braucht eine
     aktuelle Firmware (Storage-Angaben können dort fehlen).
   - **Lenovo XClarity Controller:** *BMC Configuration → User/LDAP → Create*, Rolle *Read-only*.
   - **Supermicro:** *Configuration → Users → Add User*, Recht *User* (oder *Operator*). Je nach Board brauchen
     Storage-Angaben über Redfish eine Zusatzlizenz; der Rest funktioniert ohne.
   - **Fujitsu iRMC:** *User Management → New User*, Recht *User*, Redfish-Rolle *ReadOnly*.
   - **OpenBMC:** ein Benutzer mit der Rolle *ReadOnly*.
2. In Ironwatch das Paket installieren, *Gerät hinzufügen*, BMC-Adresse (`https://bmc-srv01.example.local`),
   Benutzer und Passwort eintragen und **Verbindung testen**. BMC-Netze sind meist getrennt: unter *Abgefragt von*
   den Standort-Collector dieses Netzes wählen. *Selbstsigniertes Zertifikat akzeptieren* eingeschaltet lassen,
   solange der BMC kein vertrauenswürdiges Zertifikat hat.

Das Paket meldet sich bei jeder Anfrage mit HTTP Basic Authentication an (unterstützen alle Redfish-Dienste);
Redfish-Sitzungen (`X-Auth-Token`) werden noch nicht genutzt. Ein Durchlauf liest 20–60 Dokumente und läuft alle
3 Minuten; BMCs antworten langsam, daher beträgt das Zeitlimit 90 Sekunden.

Alarme: *Server-Hardware kritisch* (Gesamtzustand des Systems), *Netzteil ausgefallen*, *Netzteil-Redundanz
verloren* (nur Redundanzgruppen im Zustand `Enabled`), *Lüfter defekt* (Zustand kritisch oder Drehzahl eines
vorhandenen Lüfters an oder unter der unteren kritischen Schwelle des BMC; nicht bei ausgeschaltetem Server),
*Temperatur kritisch* (Zustand kritisch oder Messwert an oder über der oberen bzw. an oder unter der unteren
kritischen Schwelle des BMC), *Laufwerk ausgefallen* und *Volume beeinträchtigt* (beeinträchtigtes oder ausgefallenes
virtuelles Laufwerk) sind kritisch. Dazu *Netzteil mit Warnung* (10 Minuten, z. B. keine Eingangsspannung),
*Lüfter-Redundanz verloren* (Gruppen im Zustand `Enabled`), *Temperatur hoch* (10 Minuten über der Warnschwelle des BMC), *Laufwerk beeinträchtigt
oder Ausfall vorhergesagt*, *Speicher-Controller nicht in Ordnung* und *Arbeitsspeicher nicht in Ordnung*. Ein BMC,
der nicht antwortet, löst die allgemeine Regel *Gerät antwortet nicht* aus. Leere Schächte (Zustand `Absent`)
werden ignoriert.

Nicht enthalten: das Ereignisprotokoll (Pfade und Größe unterscheiden sich je Hersteller, und die Einträge zeigen
sich bereits in den Zuständen), Garantiedaten und die neueren Ressourcen `PowerSubsystem`/`ThermalSubsystem` (das
Paket nutzt `Power` und `Thermal`, die alle verbreiteten BMCs anbieten). Ältere Firmware, die Lüfter mit `FanName`
statt `Name` benennt, zeigt Lüfter ohne Namen. IPMI wird nicht unterstützt: BMCs bieten Redfish seit etwa 2016 (iDRAC 8,
iLO 4, Supermicro X10), und IPMI bräuchte einen eigenen Anfrage-Typ.

### OPNsense einrichten

Das Paket *OPNsense* überwacht den Betrieb einer OPNsense-Firewall über ihre REST-API: Gateways (ausgefallen,
Latenz, Paketverlust), aktivierte Dienste, verfügbare Firmware-Updates, CPU, Arbeitsspeicher, Platte,
State-Tabelle, CARP, VPN-Tunnel (IPsec, WireGuard, OpenVPN) und Interfaces (Link, Fehler, Datenverkehr). Grundlage
ist OPNsense 25.7.

1. Unter *System → Zugang → Gruppen* eine Gruppe fürs Monitoring mit nur den folgenden Rechten anlegen und darin
   einen Benutzer (*System → Zugang → Benutzer*, ohne Shell, langes Zufallspasswort). Nötig: **Lobby: Dashboard**
   (System, Updates, Arbeitsspeicher, Platte, State-Tabelle) und **System: Gateways**. Optional, je für eine
   Anfrage: **Status: Services**, **Reporting: Traffic** (Interfaces), **Interfaces: Virtual IPs: Status** (CARP),
   **Status: IPsec**, **VPN: WireGuard: Status**, **Status: OpenVPN** und **Diagnostics: System Activity** (CPU).
   Fehlt ein Recht, meldet die Anfrage im Testergebnis *login refused*; das Gerät bleibt erreichbar.
   Manche Rechte gibt es in OPNsense nicht als reine Leserechte: *System: Gateways* erlaubt auch das Ändern von
   Gateways, *Status: Services* und *Status: OpenVPN* das Starten und Stoppen von Diensten, *VPN: WireGuard: Status*
   das Neuladen von WireGuard. Was nicht gebraucht wird, weglassen.
2. In den Einstellungen des Benutzers einen **API-Key** anlegen (*API-Keys → +*); OPNsense lädt eine Datei mit `key`
   und `secret` herunter. Die Sprache des Benutzers auf der Voreinstellung (Englisch) lassen: Der Update-Stand wird
   aus einem Text des Dashboards gelesen.
3. In Ironwatch das Paket *OPNsense* installieren, *Gerät hinzufügen*, Adresse der Weboberfläche
   (`https://fw01.example.local`, mit Port, wenn die Oberfläche nicht 443 nutzt), Key und Secret eintragen und
   **Verbindung testen**. *Selbstsigniertes Zertifikat akzeptieren* eingeschaltet lassen, solange die Firewall kein
   vertrauenswürdiges Zertifikat hat. Die Oberfläche lauscht nur auf den unter *System → Einstellungen → Verwaltung*
   erlaubten Interfaces; die Adresse des Collectors dort und in den Firewall-Regeln zulassen.

Alarme: *Gateway ausgefallen* (kritisch, 2 Minuten; von Hand gesetztes *force down* zählt nicht), *Gateway mit
Latenz oder Paketverlust* (das Gateway liegt über den in OPNsense dafür eingestellten Schwellen, 5 Minuten), *Dienst
gestoppt*, *State-Tabelle fast voll* (80 %), *Platte fast voll* (85 %), *Arbeitsspeicher hoch* (90 % ohne
ZFS-Cache), *CPU hoch* (90 % für 15 Minuten), *CARP-Rolle gewechselt* (Failover), *CARP herabgestuft* (nicht im
Wartungsmodus), *IPsec-Tunnel getrennt* und *OpenVPN-Client-Verbindung getrennt* (in den letzten 24 Stunden
verbunden), *Interface ohne Link* (hatte in den letzten 24 Stunden Link), *Interface-Fehler* (mehr als 10 in
15 Minuten) und *Update verfügbar* (Info). *WireGuard-Peer offline* wird ausgeschaltet angelegt, weil
Road-Warrior-Peers ständig offline gehen; für Standortverbindungen mit Keepalive einschalten. Antwortet die API
nicht, meldet sich *Netzwerkgerät antwortet nicht*.

Der Update-Stand ist das Ergebnis der letzten Update-Prüfung (Dashboard oder *System → Firmware → Status → Auf
Updates prüfen*); Ironwatch startet selbst keine Prüfung. Die Anfrage *zfs_arc* meldet bei Installationen mit UFS
eine Warnung, weil es den ARC-Cache nur bei ZFS gibt. Gateways ohne Überwachung (*Gateway-Überwachung
deaktivieren*) liefern keine Latenz; ist kein Gateway überwacht, meldet die Anfrage *gateway_quality* eine Warnung.

### pfSense einrichten

pfSense hat ohne Zusatzpaket keine REST-API, deshalb nutzt das Paket *pfSense* SNMP mit den Modulen des
eingebauten SNMP-Dienstes: Paketfilter aktiv, State-Tabelle, CPU, Dateisysteme, Laufzeit und Interfaces (Link,
Fehler, Datenverkehr). Gateways, VPN-Tunnel, CARP und Updates gibt es über SNMP nicht; dafür die Benachrichtigungen
von pfSense selbst nutzen.

1. In pfSense *Services → SNMP* öffnen, den SNMP-Dienst aktivieren, eine Lese-Community ungleich `public` setzen und
   ihn an das Interface binden, über das der Collector kommt (*Interface Binding*). Unter *Modules* **MibII**,
   **PF** und **Host Resources** eingeschaltet lassen. Der Dienst von pfSense kennt nur SNMPv1/v2c.
2. In den Firewall-Regeln dieses Interfaces UDP-Port 161 von der Adresse des Collectors erlauben.
3. In Ironwatch das Paket *pfSense* installieren, *Gerät hinzufügen*, unter *Abfrage durch* den Collector im Netz
   der Firewall wählen, Adresse, Version `2c` und Community eintragen und **Verbindung testen**.

Alarme: *Paketfilter ausgeschaltet* (kritisch), *State-Tabelle fast voll* (80 %), *CPU hoch* (90 % für
15 Minuten), *Platte fast voll* (85 %), *Interface ohne Link* (hatte in den letzten 24 Stunden Link),
*Interface-Fehler* (mehr als 10 in 15 Minuten) und *pfSense neu gestartet* (Info). Arbeitsspeicher wird nicht
angezeigt: Der SNMP-Dienst zählt ihn so, dass daraus nicht hervorgeht, wie viel wirklich frei ist. Antwortet die
Firewall nicht auf SNMP, meldet sich *Netzwerkgerät antwortet nicht*.

### UniFi Network einrichten

Das Paket *UniFi Network* überwacht einen Standort (Site) der UniFi-Network-Anwendung über die offizielle
Network-API mit einem API-Key: Geräte offline, getrennt oder hängend, verfügbare Firmware-Updates, Clients (gesamt,
WLAN, Kabel), Geräte, die auf Übernahme warten, und – wenn eingetragen – Laufzeit, CPU, Arbeitsspeicher und
WAN-Durchsatz des Gateways. WAN- und Internet-Status, Provider und Internet-Latenz kommen aus der Site-Übersicht der
klassischen Controller-API (siehe unten). Grundlage ist die API-Beschreibung von Network 11.0 auf developer.ui.com;
die API gibt es ab Network 9.0. Für jede Site eine eigene Instanz anlegen.

1. In der Network-Anwendung unter *Einstellungen → Control Plane → Integrationen* einen **API-Key** erstellen und
   kopieren (er wird nur einmal angezeigt). Der Key hat die Rechte des Kontos, mit dem er erstellt wird, und die
   API kann auch Einstellungen ändern – den Key wie ein Passwort behandeln.
2. Die **Site-ID** ermitteln: Die API kennt Sites nur über ihre UUID. Am einfachsten von einem Rechner im Netz der
   Konsole:

   ```sh
   curl -k -H "X-API-KEY: <Key>" https://192.168.1.1/proxy/network/integration/v1/sites
   ```

   Die Antwort nennt je Site `id` (die Site-ID) und `internalReference` (den internen Namen, die erste Site heißt
   `default`). Nach dem ersten Abruf zeigt Ironwatch alle Sites der Konsole auch als Metrik `unifi_site_info`.
3. Optional die **Geräte-ID des Gateways** ermitteln (`…/integration/v1/sites/<Site-ID>/devices`, Feld `id` des
   Geräts mit `"gateway"` unter `features`). Ohne sie fehlen Laufzeit, CPU, Arbeitsspeicher und Durchsatz des
   Gateways; die Anfrage *gateway* meldet dann im Testergebnis HTTP 404, das Gerät bleibt erreichbar.
4. In Ironwatch das Paket *UniFi Network* installieren, *Gerät hinzufügen*, unter *Abfrage durch* den Collector im
   Netz der Konsole wählen und eintragen: Adresse **mit dem Pfad `/proxy/network`**
   (`https://udm.example.local/proxy/network`), API-Key, Site-ID, internen Site-Namen und gegebenenfalls die
   Gateway-ID; dann **Verbindung testen**. *Selbstsigniertes Zertifikat akzeptieren* eingeschaltet lassen, solange
   die Konsole kein vertrauenswürdiges Zertifikat hat.

Alarme: *Gerät offline* und *Gerät getrennt* (Verbindung zur Konsole unterbrochen oder isoliert, je 5 Minuten),
*Gerät hängt* (seit 30 Minuten in Update, Bereitstellung oder Übernahme), *Firmware-Update verfügbar* (Info, je
Gerät), *WAN ausgefallen* und *Internet nicht erreichbar* (kritisch, 2 Minuten), *WAN oder Internet beeinträchtigt*
(Warnung der Konsole, 15 Minuten), *Internet-Latenz hoch* (über 100 ms für 15 Minuten), *Gateway neu gestartet*
(Info), *Gateway-CPU hoch* und *Gateway-Arbeitsspeicher hoch* (90 % für 15 Minuten). *Clients stark gesunken* (mehr
als 50 % weniger als in der letzten Stunde, ab 10 Clients) wird ausgeschaltet angelegt, weil die Zahl in Büros jeden
Abend so fällt. Antwortet die API nicht, meldet sich *Netzwerkgerät antwortet nicht*.

Hinweise:

- **Anmeldung:** Das Paket nutzt nur den API-Key im Header `X-API-KEY`. Die klassische Anmeldung mit Benutzer und
  Passwort (`/api/auth/login`) braucht ein Sitzungs-Cookie und ein CSRF-Token aus der Login-Antwort; die
  Paket-Engine schickt aber jede Anfrage einzeln und merkt sich keine Sitzung. Network-Versionen vor 9.0 und
  Installationen ohne API-Key werden deshalb nicht unterstützt.
- **WAN und Internet:** Die offizielle API kennt keinen WAN-Status. Die Anfragen *health* und *health_wan* lesen
  deshalb `/api/s/<interner Site-Name>/stat/health` der klassischen API, die UniFi-OS-Konsolen auch mit dem API-Key
  beantworten. Ubiquiti dokumentiert diesen Endpunkt nicht; er kann sich mit jeder Network-Version ändern. Antwortet
  er nicht, fehlen nur WAN, Internet, Provider und Latenz. Ohne UniFi-Gateway gibt es keinen WAN-Status.
- **Selbst betriebene Network-Anwendung** (ohne UniFi OS): Adresse ohne `/proxy/network` eintragen, z. B.
  `https://unifi.example.local:8443`. Diese Variante ist nicht an echten Installationen geprüft.
- **Über die Cloud** (UniFi Connector, ohne VPN): Als Adresse
  `https://api.ui.com/v1/connector/consoles/<Konsolen-ID>/proxy/network` mit einem API-Key aus unifi.ui.com
  eintragen und den Collector der Zentrale wählen; laut Ubiquiti ab Konsolen-Firmware 5.0.3. Nicht geprüft, ebenso
  wenig, ob der Connector die klassische Site-Übersicht weiterreicht.
- **Grenzen:** Die Geräteliste wird mit bis zu 200 Geräten je Site gelesen. Clients je SSID und die Laufzeit
  einzelner Access Points und Switches liefert die offizielle API nicht ohne eine Anfrage je Gerät; das Paket zeigt
  Clients je Site nach Art (WLAN, Kabel) und die Laufzeit des Gateways. *Warten auf Übernahme* zählt alle Sites der
  Konsole.

### Mantis Bug Tracker einrichten

Das Paket *Mantis Bug Tracker* überwacht den Betrieb von MantisBT 2.x, nicht dessen Inhalt: Es liest keine
Einträge. Jede Minute prüft es

- die **Weboberfläche**: Die Anmeldeseite (`login_page.php`) muss das Anmeldeformular zeigen. Eine Fehlerseite –
  etwa *APPLICATION ERROR* bei fehlender Datenbankverbindung, die MantisBT mit HTTP 200 ausliefert – zählt als
  Ausfall;
- die **REST-API** mit dem API-Token (`/api/rest/users/me`, liest das Konto aus der Datenbank);
- die **Antwortzeit** beider Abfragen zusammen und vergleicht sie mit dem Median der letzten 24 Stunden.

1. In MantisBT unter *Verwaltung → Benutzer → Neues Konto erstellen* ein eigenes Konto anlegen, z. B. `ironwatch`,
   mit der Zugangsberechtigung **Betrachter** und der Option *Änderungsgeschützt* (das Konto kann seine
   Einstellungen nicht ändern). Projekte muss es nicht sehen.
2. Mit diesem Konto anmelden und unter *Konto → API-Token* ein Token erzeugen. Das Token kopieren – MantisBT zeigt
   es nur einmal. Die REST-API muss eingeschaltet sein (Vorgabe, `$g_webservice_rest_enabled = ON`).
3. In Ironwatch das Paket *Mantis Bug Tracker* installieren, *Gerät hinzufügen*, die Adresse der Installation
   (`https://bugs.example.com` oder `https://www.example.com/mantisbt`) und das Token eintragen und
   **Verbindung testen**.

Alarme:

- *Mantis funktioniert nicht* (kritisch, nach 3 Minuten): Weboberfläche ohne Anmeldeformular, REST-API nicht
  erreichbar oder Token abgelehnt.
- *Mantis fällt zeitweise aus* (Warnung): mehr als zwei fehlgeschlagene Prüfungen in einer Stunde, auch wenn
  keine davon lange genug dauert.
- *Mantis ungewöhnlich langsam* (Warnung, nach 10 Minuten): mindestens dreimal so langsam wie der Median der
  letzten 24 Stunden und über 0,5 s.
- *Mantis langsam* (Warnung, nach 5 Minuten): über 5 s.

Webserver und Datenbank dahinter überwacht der Agent auf dem Mantis-Server (Module *Apache* bzw. *nginx* und
*MySQL/MariaDB*, siehe [Anbinden](connecting.md)).

Bis Version 1.x zählte das Paket offene Einträge je Projekt und Schweregrad. Wer das braucht, kann die Version 1.0.0
aus dem Git-Verlauf als eigenes Paket hochladen.
### Snipe-IT einrichten

Das Paket *Snipe-IT* liest die Inventarverwaltung [Snipe-IT](https://snipeitapp.com) über ihre REST-API: Assets
gesamt, herausgegeben, einsatzbereit, ausstehend, nicht einsetzbar und archiviert (je Statusbezeichnung), fällige und
überfällige Audits, Lizenzen mit ihren Plätzen und Ablaufdaten sowie Assets, deren Garantie bald endet.

1. In Snipe-IT einen **eigenen Benutzer** für die Überwachung anlegen (*Benutzer → Erstellen*), z. B. `ironwatch`,
   mit eingeschaltetem *Login aktiviert* und ohne Gruppe. Unter *Berechtigungen* nur erlauben:
   - *Assets Anzeigen*, *Lizenzen Ansehen* und *Statusbezeichnungen Anzeigen* (alles, was das Paket liest),
   - unter *Benutzerkonten*: *API-Schlüssel Verwalten* (`self.api`), damit der Benutzer ein Token anlegen darf.

   Alle anderen Berechtigungen auf *Nicht erlauben* lassen, insbesondere *Super Benutzer*, *Admin-Zugriff* und
   *Lizenzschlüssel Verwalten* – das Paket braucht keine Produktschlüssel. Ist *Volle Mehrmandanten-Unterstützung für
   Firmen* eingeschaltet, zählt der Benutzer nur, was seine Firma sehen darf.
2. Als dieser Benutzer anmelden, Benutzermenü (oben rechts) → *API-Schlüssel verwalten*, ein neues Token z. B. namens
   `Ironwatch` erstellen und kopieren – Snipe-IT zeigt es nur einmal. Die Seite zeigt auch, wie lange Tokens gültig
   sind (`API_TOKEN_EXPIRATION_YEARS`). Administratoren können das Token stattdessen auf der Kommandozeile anlegen:
   `php artisan snipeit:make-api-key --user_id=<ID> --name=Ironwatch`.
3. In Ironwatch das Paket *Snipe-IT* installieren, *Dienst hinzufügen*, die Adresse von Snipe-IT (ihre `APP_URL`,
   z. B. `https://assets.example.com`) und das Token eintragen und **Verbindung testen**. Fehlen dem Token Rechte,
   zeigt die betroffene Anfrage *HTTP 403 – login refused*.

Das Paket fragt alle 5 Minuten ab. Ablaufdaten (Lizenzen, Garantien) werden in den Abfragen mit der aktuellen Zeit
verglichen, die Zahlen stimmen also auch ohne neue Abfrage. Hinweise:

- **Garantien:** Snipe-IT berechnet das Garantieende aus Kaufdatum und Garantiemonaten und kann nicht danach
  filtern. Das Paket liest deshalb die 500 zuletzt gekauften Assets (das API-Maximum je Seite) und übernimmt jeweils
  das Garantieende; in größeren Beständen bleiben ältere Käufe unberücksichtigt – deren Garantie ist meist schon
  abgelaufen. Archivierte Assets zählen nur mit, wenn Snipe-IT sie in der Asset-Liste zeigt (*Einstellungen →
  Allgemein*, *Archivierte Assets*).
- **Lizenzen:** ablaufende und abgelaufene Lizenzen werden über das Ablaufdatum gezählt. Snipe-IT ab 8.3.2 führt
  abgelaufene Lizenzen getrennt (`status=inactive`); das Paket liest beide Listen, ältere Versionen funktionieren
  also ebenso. Gelesen werden bis zu 500 Lizenzen.
- **Audits:** *fällig* heißt, das nächste Audit-Datum liegt innerhalb der *Audit-Warnschwelle* der Snipe-IT-
  Einstellungen (*Einstellungen → Benachrichtigungen*), *überfällig*, dass es verstrichen ist.

Alarme: *Snipe-IT nicht erreichbar* (kritisch, auch wenn das Token abgelehnt wird), *Lizenz läuft ab* (Ablauf
innerhalb von 30 Tagen), *Lizenz abgelaufen* (in den letzten 30 Tagen abgelaufen – ältere Lizenzen sind
Vergangenheit), *Audits überfällig* (mindestens ein Asset seit einer Stunde) und *Garantie läuft ab* (Info, innerhalb
von 30 Tagen, wird ausgeschaltet angelegt). Die Schwellen (Tage) lassen sich unter *Einstellungen → Alarmregeln*
ändern. Das Dashboard *Snipe-IT-Abläufe* listet Lizenzen und Garantien, die innerhalb von 90 Tagen enden, über alle
Snipe-IT-Instanzen.

**Ältere Versionen:** Das Paket funktioniert auch mit Snipe-IT 5.x (getestet mit 5.1.5). Zwei Dinge brauchen 6.4 oder
neuer: Audits (fällig/überfällig – vor 6.4 hat Snipe-IT keine solchen API-Routen, daher bleiben die Audit-Werte leer und
der Alarm *Audits überfällig* löst nicht aus) und die Version (`/api/v1/version`). Lizenzen, Assets und Garantien sind
vollständig.

### step-ca einrichten

Das Paket *step-ca* überwacht eine Zertifizierungsstelle mit [smallstep step-ca](https://smallstep.com/docs/step-ca/)
über ihre HTTPS-API: `/health`, die Version und die Provisioner. Diese Endpunkte brauchen keine Anmeldung.

1. In Ironwatch das Paket installieren, *Dienst hinzufügen* und die Adresse der CA mit dem Port aus `"address"` in der
   `ca.json` eintragen, z. B. `https://ca.example.local:9000`.
2. *Zertifikat der eigenen CA akzeptieren* eingeschaltet lassen: step-ca nutzt ein Zertifikat der eigenen Root-CA, dem
   Ironwatch sonst nicht vertraut. Dann **Verbindung testen**.

Alarme: *step-ca nicht erreichbar* und *step-ca nicht in Ordnung* (kritisch). Den Ablauf des Root- und des
Zwischenzertifikats zeigt das Paket nicht: step-ca gibt sie nur als PEM heraus, das die Abfrage-Engine nicht liest, und
das quelloffene step-ca hat keinen Metrik-Endpunkt.

### Apache Guacamole einrichten

Das Paket *Apache Guacamole* liest die REST-API eines [Guacamole](https://guacamole.apache.org)-Gateways: ob es antwortet
und die Anmeldung annimmt, und die aktiven Remote-Desktop-Verbindungen mit Benutzer und Verbindung. Ironwatch meldet
sich bei jedem Durchlauf an (`POST /api/tokens`), sendet das Token im Header `Guacamole-Token` und beendet die Sitzung
danach wieder (`DELETE /api/session`), damit sich keine Sitzungen ansammeln.

1. In Guacamole einen Benutzer für die Überwachung in der Datenbank-Anmeldung anlegen (*Einstellungen → Benutzer → Neuer
   Benutzer*), z. B. `ironwatch`, mit Passwort und ohne Zwei-Faktor-Anmeldung. Nur mit der Berechtigung *System
   verwalten* listet Guacamole alle aktiven Verbindungen; ohne sie ist die Liste unvollständig. Guacamole kennt keine
   lesende Administratorrolle, das Passwort also nur in Ironwatch hinterlegen.
2. In Ironwatch das Paket installieren, *Dienst hinzufügen*, die Adresse der Webanwendung (z. B.
   `https://remote.example.local/guacamole`), Benutzer, Passwort und das Datenbank-Backend (`postgresql`, `mysql` oder
   `sqlserver`) eintragen und **Verbindung testen**.

Alarm: *Guacamole nicht erreichbar* (kritisch, auch wenn die Anmeldung abgelehnt wird). Die Kennwerte zeigen aktive
Verbindungen, aktive Benutzer und die am längsten laufende Verbindung.

### GitLab einrichten

Das Paket *GitLab* überwacht alle zwei Minuten den Betrieb eines selbst betriebenen GitLab (Omnibus, Docker oder Helm,
CE oder EE):

- **Bereitschaft** (`/-/readiness?all=1`): Rails, Datenbank, Redis und Gitaly. Schlägt ein Check fehl (HTTP 503),
  gilt GitLab als ausgefallen.
- **Version** und **verfügbare Updates**: Die installierte Version (`/api/v4/version`) wird mit den veröffentlichten
  Versionen auf gitlab.com verglichen (Tags von `gitlab-org/gitlab`, öffentlich, ohne Token).
- **CI/CD-Runner** der ganzen Instanz: online, offline, veraltet.
- **Sidekiq**: Wartezeit und Rückstand je Queue, laufende Prozesse, wartende und tote Jobs.

1. **Ironwatch den Health-Check erlauben.** GitLab beantwortet `/-/readiness` nur für Adressen aus seiner
   Monitoring-Allowlist (ab Werk nur localhost; andere Adressen bekommen HTTP 404). Die Adresse, von der Ironwatch
   abfragt – der Ironwatch-Server oder der unter *Abfrage durch* gewählte Collector –, in `/etc/gitlab/gitlab.rb`
   eintragen und `gitlab-ctl reconfigure` ausführen:

   ```ruby
   gitlab_rails['monitoring_whitelist'] = ['127.0.0.0/8', '::1/128', '192.0.2.10/32']
   ```

   Helm-Chart: `gitlab.webservice.monitoring.ipWhitelist`; Docker: dieselbe Zeile in `GITLAB_OMNIBUS_CONFIG`.
2. **Token anlegen.** Ein eigenes Konto verwenden, z. B. `ironwatch`, und unter *Benutzereinstellungen →
   Zugriffstoken* ein persönliches Zugriffstoken **nur mit dem Scope `read_api`** und Ablaufdatum anlegen. Welche
   Rechte das Konto braucht, hängt davon ab, was man sehen will:

   | Konto | Bereitschaft, Version, Updates | Runner | Sidekiq |
   |---|---|---|---|
   | normaler Benutzer | ja | – | – |
   | Auditor (GitLab EE) | ja | ja | – |
   | Administrator | ja | ja | ja |

   Bei eingeschaltetem **Admin-Modus** (*Admin → Einstellungen → Allgemein → Anmeldebeschränkungen*) braucht das Token
   eines Administrators zusätzlich den Scope `admin_mode`. `read_api` liest nur: Das Token kann weder Einstellungen
   ändern noch Code pushen. Abfragen, die das Token nicht darf, schlagen als *optional* mit HTTP 403 fehl und lassen
   GitLab nicht als ausgefallen gelten.
3. In Ironwatch das Paket *GitLab* installieren, *Dienst hinzufügen* wählen, die `external_url` von GitLab und das
   Token eintragen und **Verbindung testen** klicken.

**Update-Prüfung:** Die Einstellung *Release-Liste für die Update-Prüfung* zeigt auf
`https://gitlab.com/api/v4/projects/gitlab-org%2Fgitlab/repository/tags` (die 50 neuesten Versionen; Release
Candidates werden übersprungen). Darf Ironwatch oder der Collector nicht ins Internet, das Feld leeren – dann schlägt
nur diese Abfrage fehl. Verglichen werden nur Versionsnummern; die sind für CE und EE gleich.

**Zertifikat:** Den Ablauf des GitLab-Zertifikats liest das Paket nicht. Dafür eine Prüfung *Webseite (HTTP/HTTPS)*
für die GitLab-Adresse anlegen (siehe [Systeme anbinden](connecting.md)); sie meldet die Tage bis zum Ablauf und
alarmiert mit der Regel *Zertifikat läuft ab*.

Alarme:

- *GitLab nicht bereit* (kritisch, nach 5 Minuten): keine Antwort, ein Bereitschafts-Check schlägt fehl oder das
  Token wird abgelehnt.
- *GitLab-Patch-Release verfügbar* (Warnung, nach 1 Stunde): Es gibt ein neueres Patch-Release der installierten
  Minor-Version, z. B. 17.5.2 für 17.5.1. GitLab veröffentlicht Sicherheitskorrekturen als Patch-Releases.
- *GitLab-Version nicht mehr gepflegt* (Warnung): Es gibt drei oder mehr neuere Minor-Versionen; GitLab liefert
  Sicherheitskorrekturen nur für die aktuelle und die zwei vorherigen.
- *GitLab-Update verfügbar* (Info, ausgeschaltet): jede neuere Minor-Version – GitLab veröffentlicht jeden Monat eine.
- *GitLab-Runner offline* (Warnung, nach 15 Minuten): Ein nicht pausierter Runner hat sich seit über zwei Stunden
  nicht bei GitLab gemeldet. Veraltete Runner (seit Monaten nicht gesehen) erscheinen nur in den Kennzahlen.
- *GitLab-Sidekiq-Queue verzögert* (Warnung): Jobs einer Queue warten seit 10 Minuten länger als 5 Minuten.
- *GitLab-Sidekiq läuft nicht* (kritisch, nach 5 Minuten): kein Sidekiq-Prozess – Mails, Pipelines und Webhooks
  stehen still.
- *GitLab-Sidekiq-Jobs scheitern* (Warnung): Mehr als 10 Jobs sind innerhalb einer Stunde gestorben (alle
  Wiederholungen aufgebraucht).

Gelesen werden bis zu 100 Runner. Den Server selbst (CPU, Platten, PostgreSQL) überwacht der Agent auf dem GitLab-Host.

### Gitea und Forgejo einrichten

Das Paket *Gitea / Forgejo* funktioniert mit beiden, weil Forgejo die API von Gitea beibehält. Jede Minute liest es

- den **Health-Check** `/api/healthz` (Datenbank und Cache, ab Gitea 1.17): *fail* (HTTP 424) lässt den Server als
  ausgefallen gelten, *warn* wird gesondert gemeldet;
- die **Version** (`/api/v1/version`, bei Forgejo z. B. `11.0.1+gitea-1.22.0`);
- die **Actions-Runner** des ganzen Servers: online, offline und ausgelastet. Das braucht Gitea 1.24 oder Forgejo 15
  und das Token eines Administrators; ältere Versionen antworten mit HTTP 404 – die Abfrage ist optional;
- bei eingeschaltetem Metrik-Endpunkt: Benutzer, Repositories, Organisationen, offene und geschlossene Issues.

1. Zustand und Version brauchen kein Token. Für die Runner als **Site-Administrator** anmelden (ein eigenes Konto,
   z. B. `ironwatch`) und unter *Einstellungen → Anwendungen → Neuen Token erstellen* ein Token mit dem einzigen Scope
   **`read:admin`** auf *Lesen* anlegen, alle anderen Scopes auf *Kein Zugriff*. Das Token kann administrative Listen
   lesen, aber nichts ändern.
2. Optional – Metriken: in der `app.ini`

   ```ini
   [metrics]
   ENABLED = true
   TOKEN = <ein langer Zufallswert>
   ```

   setzen und Gitea/Forgejo neu starten. Ohne `TOKEN` ist der Endpunkt öffentlich; mit `TOKEN` den Wert als
   *Metrik-Token* eintragen.
3. In Ironwatch das Paket *Gitea / Forgejo* installieren, *Dienst hinzufügen* wählen, die `ROOT_URL` und die Tokens
   eintragen und **Verbindung testen** klicken.

Alarme: *Gitea/Forgejo gestört* (kritisch, nach 3 Minuten – keine Antwort oder ein fehlgeschlagener Check),
*Zustand mit Warnung* (Warnung, nach 10 Minuten), *Runner offline* (Warnung, nach 15 Minuten) und *Runner alle
ausgelastet* (Info: alle Runner sind seit 30 Minuten mit Jobs belegt, neue Jobs warten). Gelesen werden bis zu 50
Runner. Für das Zertifikat eine Prüfung *Webseite (HTTP/HTTPS)* anlegen wie bei GitLab beschrieben.

### Keycloak einrichten

Das Paket *Keycloak* überwacht Keycloak ab Version 25 (die Quarkus-Distribution mit der Management-Schnittstelle auf
Port 9000). Jede Minute liest es

- die **Bereitschaft** `/health/ready` am Management-Port: Datenbankverbindungen, Cluster, Herunterfahren. *DOWN*
  (HTTP 503) lässt Keycloak als ausgefallen gelten;
- die **User-Event-Metriken** am Management-Port: erfolgreiche und fehlgeschlagene Logins je Realm, Client und Grund
  (`invalid_user_credentials`, `user_not_found`, `user_temporarily_disabled` …), dazu wartende
  Datenbankverbindungen und Java-Heap;
- über die **Admin-API** mit einem Service-Account: ob die **Brute-Force-Erkennung** eingeschaltet ist, ob im Realm
  Events gespeichert werden, und die **Version**.

1. **Health und Metriken einschalten** (Optionen von `kc.sh start` oder Umgebungsvariablen `KC_…`):

   ```
   --health-enabled=true --metrics-enabled=true --event-metrics-user-enabled=true
   ```

   User-Event-Metriken gibt es ab Keycloak 26.2 (in 26.1 als Vorschau-Feature `user-event-metrics`). Ohne sie
   funktioniert alles andere; nur die fehlgeschlagenen Logins bleiben leer. Ironwatch (oder der Collector) muss
   Port 9000 erreichen; diesen Port nicht ins Internet freigeben.
2. **Service-Account anlegen** im Realm, der überwacht werden soll: *Clients → Client erstellen*, Client-ID
   `ironwatch`, *Client-Authentifizierung* an, unter *Authentifizierungsablauf* nur **Service-Accounts-Rollen**
   (*Standard-Ablauf* und *Direkte Zugriffsberechtigungen* aus). Im Reiter *Service-Accounts-Rollen* des Clients
   *Rolle zuweisen → Nach Clients filtern* wählen und **`realm-management` → `view-realm`** hinzufügen – sonst nichts.
   Das Secret aus dem Reiter *Anmeldedaten* kopieren.
3. In Ironwatch das Paket *Keycloak* installieren, *Dienst hinzufügen* wählen und die öffentliche Adresse, die
   Management-Schnittstelle (z. B. `https://sso.example.com:9000`), den Realm, Client-ID und Secret eintragen, dann
   **Verbindung testen** klicken. Für mehrere Realms je Realm einen Dienst anlegen.

**Version:** Keycloak zeigt seine Version nur manchen Konten: bis 26.3 jedem Service-Account mit einer Admin-Rolle, in
26.4 nur im Master-Realm, ab 26.5 nur mit `manage-realm` (oder im Master-Realm). Ironwatch verlangt `manage-realm`
nicht, weil diese Rolle den Realm ändern darf. Ohne sie bleibt die Kennzahl *Version* leer; alles andere funktioniert.

**Gesperrte Benutzer:** Keycloak hat keine öffentliche API, die die von der Brute-Force-Erkennung gesperrten Benutzer
auflistet. Das Paket meldet deshalb die fehlgeschlagenen Logins und ob die Erkennung eingeschaltet ist, nicht einzelne
Benutzer.

Alarme:

- *Keycloak nicht bereit* (kritisch, nach 3 Minuten): Bereitschaft DOWN, Management-Port nicht erreichbar oder der
  Service-Account wird abgelehnt.
- *Keycloak viele fehlgeschlagene Logins* (Warnung): mehr als 50 fehlgeschlagene Logins in einem Realm innerhalb von
  15 Minuten – ein Passwort-Rateangriff oder ein Client mit alten Zugangsdaten. Die Schwelle an die Größe des Realms
  anpassen.
- *Keycloak-Brute-Force-Schutz aus* (Warnung, nach 1 Stunde): *Realm-Einstellungen → Sicherheitsabwehr →
  Brute-Force-Erkennung* ist ausgeschaltet.
- *Keycloak wartet auf Datenbankverbindungen* (Warnung, nach 5 Minuten): Anfragen warten auf eine freie Verbindung –
  der Pool (`db-pool-max-size`) ist zu klein oder die Datenbank langsam.
- *Keycloak neu gestartet* (Info).

Für das Zertifikat der öffentlichen Adresse eine Prüfung *Webseite (HTTP/HTTPS)* anlegen.

### Nextcloud einrichten

Das Paket *Nextcloud* liest jede Minute zwei Endpunkte:

- **`status.php`** (öffentlich, ohne Anmeldung): Version, **Wartungsmodus** und ob ein **Datenbank-Upgrade**
  aussteht. Der Endpunkt antwortet auch im Wartungsmodus und entscheidet deshalb, ob Nextcloud als erreichbar gilt.
- die **Serverinfo-API** `/ocs/v2.php/apps/serverinfo/api/v1/info` der App *Monitoring* (`serverinfo`, mit Nextcloud
  ausgeliefert): freier Speicher des Datenverzeichnisses, Benutzer, Dateien, Freigaben, aktive Benutzer der letzten
  5 Minuten, Stunde und 24 Stunden, installierte Apps und **Apps mit Updates**, ein verfügbares **Nextcloud-Update**,
  PHP- und Datenbankversion, **Datenbankgröße**, Füllstand von PHP-**OPcache** und **APCu**, CPU-Last und
  Arbeitsspeicher des Servers.

1. **Token (empfohlen).** Auf dem Nextcloud-Server als Webserver-Benutzer ein langes Zufallstoken setzen:

   ```
   sudo -u www-data php occ config:app:set serverinfo token --value "$(openssl rand -hex 32)"
   sudo -u www-data php occ config:app:get serverinfo token
   ```

   Das Token liest nur die Serverinformationen; es ist kein Benutzerkonto. Als *Serverinfo-Token* eintragen.
2. **Ohne Token:** ein Konto in der Gruppe *admin* anlegen (z. B. `ironwatch`), als dieses Konto anmelden und unter
   *Persönliche Einstellungen → Sicherheit → Geräte & Sitzungen* ein **App-Passwort** erzeugen. Konto und App-Passwort
   eintragen, das Token leer lassen. Besser das Token nehmen: Ein Administratorkonto kann alles ändern.
3. In Ironwatch das Paket *Nextcloud* installieren, *Dienst hinzufügen* wählen, die Adresse (z. B.
   `https://cloud.example.org`, mit Pfad, wenn Nextcloud in einem Unterverzeichnis läuft) und Token oder Konto
   eintragen und **Verbindung testen** klicken.

Falsche Tokens und Passwörter zählen für den Brute-Force-Schutz von Nextcloud als fehlgeschlagene Anmeldungen; er
verlangsamt danach die Anfragen von der Adresse von Ironwatch. Den Verbindungstest prüfen, bevor der Dienst
dauerhaft läuft.

**Updates:** Das Paket fragt Apps und Updates mit ab (`skipApps=false`, `skipUpdate=false`). Nextcloud antwortet aus
den Ergebnissen seiner eigenen Update-Prüfung, die in den Hintergrundjobs läuft; mit `'updatechecker' => false` in
der `config.php` wird nichts gemeldet. Fehlgeschlagene App-Updates liefert die API nicht.

**Cron:** Nextcloud meldet den Zeitpunkt des letzten Hintergrundjobs (Cron) über keine API. Das Paket zeigt
stattdessen den Zeitpunkt der letzten **Update-Prüfung**, die Nextcloud etwa einmal am Tag in einem Hintergrundjob
macht. Der Alarm *Nextcloud-Update-Prüfung veraltet* (älter als 72 Stunden) ist ein Hinweis, dass Cron nicht läuft,
schlägt aber auch an, wenn der Server den Update-Server nicht erreicht oder die Update-Prüfung abgeschaltet ist, und
ist deshalb **abgeschaltet**. Zuverlässig lässt sich Cron prüfen durch einen
Blick in *Verwaltungseinstellungen → Grundeinstellungen → Hintergrund-Aufgaben* oder auf dem Server durch einen
Vergleich von `occ config:app:get core lastcron` (Unix-Zeit) mit der aktuellen Zeit.

Alarme:

- *Nextcloud nicht erreichbar* (kritisch, nach 3 Minuten): `status.php` antwortet nicht.
- *Nextcloud im Wartungsmodus* (Warnung, nach 15 Minuten).
- *Nextcloud-Datenbank-Upgrade nötig* (kritisch, nach 5 Minuten): Der Code ist neuer als die Datenbank,
  `occ upgrade` ausführen.
- *Nextcloud-Serverinformationen nicht lesbar* (Warnung, nach 15 Minuten, außerhalb des Wartungsmodus): Die
  Serverinfo-API lehnt Token oder App-Passwort ab, oder die App *Monitoring* ist abgeschaltet.
- *Nextcloud-Speicher fast voll* (Warnung): weniger als 10 GiB frei im Datenverzeichnis. Für manche Speicher (z. B.
  Objektspeicher als primärer Speicher) meldet Nextcloud keinen freien Platz; dann bleibt der Alarm stumm.
- *Nextcloud-OPcache fast voll* (Warnung, nach 30 Minuten): mehr als 90 % belegt oder OPcache meldet *cache full* –
  `opcache.memory_consumption` erhöhen (und `opcache.interned_strings_buffer`, wenn die Linie der Strings im Diagramm
  voll ist).
- *Nextcloud-Update verfügbar* und *Nextcloud-App-Updates verfügbar* (Info, nach 1 Stunde).
- *Nextcloud-Update-Prüfung veraltet* (Warnung, abgeschaltet, siehe oben).

Für das Zertifikat eine Prüfung *Webseite (HTTP/HTTPS)* anlegen.
