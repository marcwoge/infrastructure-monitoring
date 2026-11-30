# Bedienung

[Handbuch](README.md) · [English](../en/using.md)

Das Hauptmenü hat die Bereiche **Übersicht**, **Alarme**, **Logs**, **Checks & Geräte**, **Dashboards** und – für Administratoren – **Einstellungen**. Sprache (Deutsch/Englisch) und Hell/Dunkel lassen sich oben rechts
umschalten; die Wahl wird pro Browser gespeichert.

Benutzer, die auf bestimmte Mandanten beschränkt sind (siehe [Verwaltung](administration.md#sichtbare-mandanten)),
sehen überall nur deren Daten.

## Zeiträume

Die meisten Seiten bieten **1 Std., 6 Std., 24 Std., 7 Tage, 30 Tage**. Alle Diagramme einer Seite teilen sich
die Zeitachse; beim Überfahren mit der Maus erscheinen die Werte aller Linien zu diesem Zeitpunkt. Bereich im
Diagramm ziehen = hineinzoomen, Doppelklick = zurücksetzen.

## Übersicht

![Übersicht](../images/de/overview.png)

| Bereich | Zeigt |
|---|---|
| Kacheln | aktive Alarme (davon kritisch), Systeme online, Netzwerkgeräte erreichbar, Checks in Ordnung, **Fehler in Logs** im gewählten Zeitraum (plus Warnungen), **ausgelöste Alarme** im Zeitraum, Plattform-Komponenten, verbundene Wazuh-Agenten |
| Status der Systeme | eine Ampel je System, gruppiert nach Mandant und Standort (Standorte mit Problemen zuerst): **rot** = nicht erreichbar oder ein kritischer Alarm, **gelb** = eine Warnung, **blau** = im Wartungsfenster, **grün** = in Ordnung. Die Zahl am System nennt die offenen Alarme, beim Darüberfahren erscheint ihr Text, ein Klick öffnet die Detailseite. *Nur Probleme* blendet Grün und Blau aus |
| Auslastung aller Systeme | CPU, Arbeitsspeicher und Laufwerke *aktuell* als **Median** (das typische System), **Durchschnitt** und **Maximum** (das am stärksten ausgelastete System), dazu der Verlauf von Median und Maximum |
| Ausgelöste Alarme | Anzahl neu ausgelöster Alarme je Zeitabschnitt, gestapelt nach Schwere |
| Fehler und Warnungen in Logs | Logzeilen der Klassen Fehler/Warnung je Zeitabschnitt. Bereich im Diagramm markieren öffnet genau diese Zeilen im Log-Explorer |
| Höchste Auslastung (Top 5) | am stärksten ausgelastete Systeme für CPU, RAM und Laufwerke – Klick öffnet das System |
| Laufwerke laufen voll | Laufwerke, die beim Wachstum der letzten 6 Stunden in den nächsten 30 Tagen voll sind |
| Plattform-Zustand | Zustand der Ironwatch-Komponenten |
| Überwachte Systeme | alle Systeme mit Status, Balken für CPU/RAM/Laufwerk, Betriebssystem, Mandant, Standort, letztem Kontakt. Ab 6 Systemen mit Filterfeld. Klick auf den Namen öffnet die Detailseite |

Balken und Werte werden ab 80 % gelb und ab 90 % rot.

## Detailseite eines Systems

![Detailseite](../images/de/host-detail.png)

Klick auf einen Systemnamen (Systemliste, Top 5, Prognose, Alarme).

- **Eckdaten:** Betriebssystem, Version/Kernel, Laufzeit, CPU-Kerne, Arbeitsspeicher, Last (Linux).
- **Offene Alarme** dieses Systems.
- **Diagramme:** CPU, Arbeitsspeicher, Laufwerke (eine Linie je Laufwerk) und Netzwerk (empfangen/gesendet).
- **Laufwerke:** belegt, frei, Größe und „voll in" (Prognose).
- **Dienste:** Linux – fehlgeschlagene systemd-Dienste; Windows – Dienste mit Starttyp *Automatisch*, die nicht laufen.
- **Datenbanken** aus Profilen mit ihrer Erreichbarkeit.
- Bei **Netzwerkgeräten:** Datenverkehr ein-/ausgehend je Schnittstelle (die 8 aktivsten), SNMP-Antwortzeit
  und eine Schnittstellentabelle (Status, Beschreibung, Datenverkehr, Geschwindigkeit).
- Reiter **Webserver** (nur Systeme mit dem Modul Apache, nginx, HAProxy, Traefik oder Caddy): siehe [Webserver](#webserver).
- Reiter **Logs:** der Log-Explorer, bereits auf dieses System gefiltert.

### Webserver

![Webserver-Reiter](../images/de/webserver.png)

Für Systeme mit dem Modul [Apache oder nginx](connecting.md#webserver-apache-nginx) im gewählten Zeitraum (der Reiter
*Übersicht* zeigt eine Karte mit Zustand, Anfragen, Anteil 5xx/4xx und Clients und führt hierher):

- **Webserver-Status** (Apache über mod_status, nginx über den Exporter): erreichbar, Version, MPM, Laufzeit sowie
  Diagramme für Anfragen pro Sekunde, belegte/freie Worker, Verbindungen und gesendete Daten.
- **Reverse Proxys** ([HAProxy, Traefik, Caddy](connecting.md#reverse-proxys-haproxy-traefik-caddy), aus ihren eigenen
  Metriken): erreichbar, Laufzeit, Version (HAProxy); Diagramme für Anfragen und Serverfehler (5xx) pro Sekunde und
  offene Verbindungen; die **Server hinter dem Proxy** mit ihrem Zustand (ausgefallene zuerst). Die Karte der Übersicht
  zeigt Anfragen, Anteil der Serverfehler, offene Verbindungen und verfügbare Server. Eine Zugriffsstatistik gibt es
  für die Proxys nicht.
- **Zugriffsstatistik** aus den Access-Logs: Anfragen insgesamt und pro Sekunde, Anteil der Server- (5xx) und
  Client-Fehler (4xx), gesendete Daten, verschiedene Clients; Anfragen nach Statusklasse und gesendete Daten über die
  Zeit.
- **Statuscodes** und Ranglisten: meistaufgerufene Pfade, häufigste 404- und 5xx-Pfade, Top-Clients, verweisende
  Seiten, User-Agents und – falls vorhanden – virtuelle Hosts. Ein Klick auf einen Eintrag öffnet die passenden
  Zeilen im Log-Explorer.

Im Log-Explorer lassen sich die Felder direkt durchsuchen, z. B. `status:5*`, `path:"/login"` oder `bytes:>1000000`.

## Log-Explorer

![Log-Explorer](../images/de/logs.png)

*Logs* durchsucht alle gesammelten Logs: Windows-Ereignisprotokolle, systemd-Journal, Logdateien, Syslog von
Geräten und die Container von Ironwatch selbst.

**Suchfeld** (Groß-/Kleinschreibung egal, alle Begriffe müssen vorkommen):

| Eingabe | Findet |
|---|---|
| `timeout` | Zeilen mit diesem Wort |
| `"disk full"` | genau diese Phrase |
| `conn*` | Wörter, die mit `conn` beginnen |
| `unit:ssh*` | Feld `unit` beginnt mit `ssh` (beliebiger Feldname) |
| `duration_ms:>500` | Zahlenfeld größer als 500, ebenso `>=`, `<`, `<=` (Felder aus JSON-Zeilen oder der [Log-Verarbeitung](administration.md#log-verarbeitung)) |
| `-cron` | schließt Zeilen mit `cron` aus |

**Filter** links: Mandant, System, Quelle (`eventlog`, `journal`, `syslog`, `file`, `container`) und Schweregrad.
Der Schweregrad wird über alle Quellen vereinheitlicht: **Fehler** (emerg, alert, crit, err, error, fatal …),
**Warnung** (warn, warning) und **Info** (alles andere). Die Zahlen zeigen die Treffer im aktuellen Zeitraum.

- **Histogramm:** Treffer über die Zeit nach Schweregrad. Bereich markieren = hineinzoomen; *×* neben dem
  Zeitraum setzt zurück.
- **Live:** lädt alle 5 Sekunden neu.
- **Details:** Klick auf eine Zeile zeigt alle Felder; **Kontext anzeigen** listet die Zeilen davor und danach aus
  derselben Quelle (gleiche Datei, gleiches Ereignisprotokoll …).
- **Ältere laden:** Ergebnisse kommen in Seiten zu 200, neueste zuerst.
- **Gespeicherte Suchen:** *Suche speichern* legt Suchtext, Filter und Zeitraum unter einem Namen ab (pro Benutzer).
- **Als Alarmregel** (Administratoren) macht aus der Suche eine [Log-Regel](administration.md#log-regeln), die
  alarmiert, sobald die Suche zu viele Treffer findet.
- **Abfrage anzeigen** zeigt die erzeugte LogsQL-Abfrage (für Fortgeschrittene).

Die Adresse in der Browserzeile enthält die aktuelle Suche – als Lesezeichen speichern oder an Kollegen schicken.

## Dienste

*Dienste* zeigt die Dienste aller Systeme – systemd-Units unter Linux, Windows-Dienste – mit ihrem Status; die
Detailseite eines Systems zeigt dieselbe Liste für dieses System. Standardmäßig stehen nur die **Probleme** da,
*Laufend* und *Alle* zeigen den Rest; Suche nach Dienst oder System.

- **Ausgefallen** ist ein fehlgeschlagener Linux-Dienst oder ein Windows-Dienst mit automatischem Start, der
  normalerweise läuft (in den letzten 7 Tagen mindestens die Hälfte der Zeit) und jetzt gestoppt ist. Windows-Dienste,
  die nur bei Bedarf starten (z. B. RemoteRegistry), zählen nicht.
- **Nicht gestartet** ist normal: einmalige Aufgaben, Timer-Dienste, manuell gestartete oder deaktivierte Dienste.
- **Ignorieren** (Operatoren und Administratoren): ein Dienst, der auf einem System ausfallen darf – typisch
  `networking.service` in einem Proxmox-Container, dessen Netzwerk Proxmox einrichtet. Er bleibt sichtbar, zählt aber
  nicht als Problem und löst keinen Alarm aus.
- Ironwatch ignoriert von sich aus Units, die beim Start nur auf das Netzwerk warten
  (`systemd-networkd-wait-online.service`, `NetworkManager-wait-online.service`): Sie schlagen in Containern fehl,
  deren Netzwerk sie nicht verwalten, ohne dass etwas kaputt ist.
- Die Alarmregel **Dienst läuft nicht** meldet ausgefallene Dienste nach 5 Minuten.

Fehlen auf einem Linux-System alle Dienste, ist dort meist `dbus` nicht installiert (z. B. in minimalen
Container-Vorlagen); der Agent liest die Dienste über dbus.

## Checks & Geräte

![Checks und Geräte](../images/de/checks.png)

- **Web- und Port-Checks:** Status, Antwortzeit, Verlauf, Verfügbarkeit im Zeitraum, HTTP-Status und Tage bis
  zum Ablauf des Zertifikats (gelb unter 21, rot unter 7 Tagen).
- **Netzwerkgeräte:** Erreichbarkeit, SNMP-Antwortzeit, Datenverkehr ein-/ausgehend, Verlauf, aktive Ports und
  Verfügbarkeit. Klick auf ein Gerät öffnet seine Detailseite.

## Sicherheit

Mit dem Security-Modul (Wazuh) erscheint im Menü **Sicherheit**. Sichtbar sind nur die Systeme der eigenen
Mandanten; ein Wazuh-Agent gehört zu dem Ironwatch-System mit demselben Hostnamen.

- **Kennzahlen:** aktiv ausgenutzte Schwachstellen (mit Threat Intelligence), Sicherheitsereignisse im Zeitraum
  (davon hoch oder kritisch), kritische und hohe Schwachstellen, verbundene Security-Agenten.
- **Ereignisse nach Stufe** und **häufigste Ereignisse.** Wazuh bewertet jedes Ereignis von 0 bis 15: 0–6 niedrig,
  7–11 mittel (z. B. fehlgeschlagene Anmeldungen, Härtungsbefunde), 12–14 hoch (z. B. Angriffe, Rootkits),
  15 kritisch.
- **Systeme:** Status und Version des Wazuh-Agenten, Schwachstellen (kritisch · hoch · mittel · niedrig) und
  Ereignisse je System. Klick auf die Schwachstellen filtert die Liste darunter.
- **Schwachstellen:** CVEs der installierten Pakete mit CVSS-Wert, Paketen und betroffenen Systemen; Filter nach
  Schwere, System, CVE oder Paket. Die CVE verlinkt auf ihre Sicherheitsmeldung. Nach Updates sinken die Zahlen,
  sobald der Agent sein Paket-Inventar neu meldet (stündlich).
- **Priorität (Threat Intelligence):** Von Hunderten CVEs werden nur wenige tatsächlich angegriffen. Ironwatch
  markiert Lücken aus dem CISA-Katalog aktiv ausgenutzter Schwachstellen mit **KEV** (und **Ransomware**, wenn sie
  in Ransomware-Kampagnen genutzt werden) und zeigt den **EPSS**-Wert – die Wahrscheinlichkeit einer Ausnutzung in
  den nächsten 30 Tagen. Sortierung *nach Priorität* (Standard): erst KEV, dann EPSS, dann Schwere; *nach Schwere*
  wie im Wazuh-Index. Der Filter **nur aktiv ausgenutzte** zeigt, was zuerst aktualisiert werden sollte – unabhängig
  von der CVSS-Schwere.
- **Fix:** ob es schon eine korrigierte Version gibt – **Fix verfügbar** (mit der Version, auf die aktualisiert
  werden muss; beim Kernel danach neu starten), **kein Fix** (ein Update hilft derzeit nicht) oder **unklar**. Für
  Debian-Systeme stammt die Angabe aus dem Debian Security Tracker, mit Grund (z. B. *zurückgestellt*) und dem Status
  **nicht betroffen** (vermutlich ein Fehlalarm). Für alle anderen Systeme – Ubuntu, RHEL-Familie, SUSE, Alpine,
  Windows und Programme unter Windows – kommt sie aus den Schwachstellendaten von Wazuh (Daten der Hersteller bzw.
  der NVD); die Maus über dem Status zeigt die Angabe je Paket.
- **Support-Ende:** Betriebssysteme und Programme, die keine Sicherheitsupdates mehr bekommen oder in den nächsten
  180 Tagen keine mehr bekommen werden (Daten von [endoflife.date](https://endoflife.date)) – z. B. Debian 11,
  Windows 10, .NET 6. Erkannt werden das Betriebssystem jedes Systems (Linux-Distributionen, Windows mit Version und
  Edition, Windows Server, macOS), Windows-Software (.NET, Python, Node.js, PostgreSQL, SQL Server, Office, …) und
  Herstellerpakete unter Linux (Docker, Proxmox VE/Backup Server, Elastic, MongoDB, Grafana, GitLab, Zabbix, …).
  Pakete der Linux-Distribution selbst zählen zum Betriebssystem: Die Distribution versorgt sie, solange sie
  unterstützt wird. Standardmäßig sind nur Einträge mit Handlungsbedarf zu sehen, **alle anzeigen** listet auch die
  unterstützten. Die Kachel **Ohne Herstellersupport** zählt die betroffenen Systeme.
- **Sicherheitsereignisse:** Wazuhs Meldungen über verwundbare Pakete zählen nicht dazu – sie stehen ausführlicher
  unter *Schwachstellen* und würden die Liste sonst mit einer Zeile je CVE und Paket überfluten. Neueste zuerst, ab einer Mindeststufe, je System oder per Textsuche; Klick auf eine
  Zeile zeigt Regel, Quelle und die ursprüngliche Logzeile. MITRE-ATT&CK-Techniken verlinken auf ihre Beschreibung.

Auch die Detailseite eines Systems zeigt Agent, Schwachstellen, Support-Ende von Betriebssystem und Software,
aktiv ausgenutzte CVEs und letzte Ereignisse. Die Alarmregeln **Sicherheitsereignis** (ab Stufe 12), **Aktiv
ausgenutzte Schwachstelle** und **Ohne Herstellersupport** benachrichtigen über die eingerichteten Kanäle. Alle weiteren Details –
Härtungsprüfung, Dateiintegrität, Inventar – bleiben im Wazuh-Dashboard.

**Container-Images:** Mit dem Agent-Modul *Container-Image-Prüfung* (Trivy auf den Servern, siehe
[Anbinden → Container-Images prüfen](connecting.md#container-images-prüfen-trivy)) listet die Karte
**Container-Images** die geprüften Images mit ihren Schwachstellen, den nutzenden Containern und einem SBOM-Download
– Funde mit denselben Schweregraden, KEV/EPSS und derselben Priorität wie oben, dazu Image, Tag, Digest und
korrigierte Version. Karte und Menüpunkt *Sicherheit* erscheinen, sobald ein System Images meldet, auch ohne
Sicherheitsmodul. Die Alarmregel **Verwundbares Container-Image** meldet laufende Container mit aktiv ausgenutzten
oder behebbaren kritischen Schwachstellen.

**Geräte-Firmware:** Erweiterungspakete melden Hersteller, Produkt, Modell und Firmware-Version der überwachten
Geräte (siehe [Erweiterungen → Inventar](extensions.md#inventar)) – FRITZ!Box, Synology, TrueNAS, OPNsense, pfSense,
Proxmox VE/Backup Server, UniFi (Konsole und verwaltete Geräte), Server-BMCs und BIOS über Redfish, USV, PDUs und
Klimageräte. Die Karte **Geräte-Firmware** listet sie mit dem Datum des letzten Firmware-Wechsels und den
Schwachstellen, die die [NVD](https://nvd.nist.gov) für Produkt und Version führt – mit denselben Schweregraden,
KEV/EPSS und derselben Priorität wie oben, dazu die erste korrigierte Version, wenn die NVD sie nennt; Filter nach
Hersteller und Art. Ironwatch ordnet die Geräte über eine gepflegte Liste NVD-Produkten (CPE) zu (FRITZ!OS, DSM,
TrueNAS CORE, OPNsense, pfSense CE/Plus, Proxmox, UniFi Network, Dell iDRAC 8/9/10, HPE iLO 4/5/6) oder nimmt die CPE,
die ein Paket selbst nennt, und vergleicht die Version mit den betroffenen Versionsbereichen. Alles andere erscheint
als **nicht bewertet** (kein NVD-Produkt bekannt, die NVD führt für den Produktnamen überhaupt keine CVE, Version
nicht vergleichbar, Daten noch nicht geladen) – nie als frei von Schwachstellen; **unvollständig** markiert Einträge,
bei denen sich einzelne NVD-Einträge nicht vergleichen ließen, **veraltete Daten** Einträge, deren NVD-Daten älter als
3 Tage sind, weil Abrufe fehlschlagen. Der Abgleich über CPE ist weniger verlässlich als ein Hersteller-Advisory. Führt
die NVD eine Schwachstelle nur für bestimmte Hardwaremodelle (z. B. eine FRITZ!OS-Version auf einem FRITZ!Box-Modell),
entscheidet das Modell des Geräts: ein nicht genanntes Modell derselben Baureihe (z. B. eine FRITZ!Box 7590 bei einer
CVE nur für die 7490) ist nicht betroffen; ist das Modell unbekannt oder anders benannt, erscheint der Fund als
**möglicherweise betroffen** – nicht gezählt, ohne Alarm. Die Detailseite des Geräts zeigt Inventar, Firmware-Wechsel
und Funde. Die Alarmregel **Verwundbare Geräte-Firmware** meldet aktiv ausgenutzte (KEV) oder kritische
Schwachstellen mit Korrektur, nur für Komponenten, die das Gerät aktuell meldet (eine Komponente, die bei drei Abfragen mit Inventar
in Folge fehlt, alarmiert nicht mehr und wird nach 7 Tagen entfernt; abgeschaltete Instanzen
und Pakete behalten Inventar und Firmware-Historie, alarmieren aber nicht). Der Abgleich lässt sich unter *Einstellungen → Integrationen* abschalten (siehe [Verwaltung](administration.md)).

**Netzwerk-Schwachstellenscans:** Mit einer Greenbone-/OpenVAS-Verbindung (siehe
[Anbinden → Netzwerk-Schwachstellenscans](connecting.md#netzwerk-schwachstellenscans-greenbone--openvas)) listet die
Karte **Netzwerk-Schwachstellenscans** die Ergebnisse der letzten Greenbone-Berichte – Fund, Schweregrad, CVSS,
KEV/EPSS, Adresse und Port, das zugehörige überwachte System und die Erkennungsqualität von Greenbone; ein Klick auf
den Fund zeigt Lösung, NVT und Aufgabe. *Systeme* filtert nach Funden auf überwachten Systemen oder auf Adressen ohne
System. Die Alarmregel **Netzwerk-Schwachstelle** meldet hohe, kritische oder aktiv ausgenutzte Funde auf überwachten
Systemen.

### Sicherheitsbewertung und Compliance

**Sicherheit → Sicherheitsbewertung** bewertet jeden Mandanten und jedes seiner Systeme von 0 bis 100 – nur aus Daten,
die Ironwatch ohnehin hat: Schwachstellen (mit KEV und EPSS, aus dem Sicherheitsmodul und Greenbone-Netzwerkscans), Container-Images, Supportende, Wazuh-Konfigurations-Audits
(SCA, z. B. die CIS-Benchmarks, die der Wazuh-Agent standardmäßig prüft), Sicherheitsereignisse, unbestätigte
Sicherheitsalarme und fehlende oder stumme Security-Agents. Sie sehen nur Ihre eigenen Mandanten; die API filtert auf
dem Server.

**Berechnung.** Jedes System startet mit 100 Punkten. Jede Art von Befund zieht pro Befund feste Punkte ab, höchstens
bis zu einer Obergrenze pro System; die Bewertung ist 100 minus alle Abzüge, mindestens 0. Die Bewertung eines
Mandanten ist der Mittelwert seiner Systeme. Netzwerkgeräte und von Erweiterungen abgefragte Dienste werden nicht
bewertet – außer Geräten mit bewerteter Firmware (siehe *Geräte-Firmware* oben), die nach ihren Firmware-Funden
bewertet werden. Dieselben Befunde ergeben immer dieselbe Bewertung. Jede CVE eines Systems zählt einmal, in der ersten
zutreffenden Kategorie: ausgenutzt (KEV), wahrscheinlich ausgenutzt (EPSS), kritisch, hoch. Eine CVE, die sowohl in
den Paketen des Systems als auch in einem seiner Container-Images steckt, zählt bei beiden: Sie wird getrennt behoben.

| Befund | Punkte pro Befund | Obergrenze |
|---|---|---|
| Kein Security-Agent (nur mit Sicherheitsmodul) | 25 | 25 |
| Security-Agent meldet sich nicht | 10 | 10 |
| Aktiv ausgenutzte Schwachstelle (CISA KEV) | 15 | 45 |
| CVE mit EPSS ≥ 10 % (jeder Schweregrad), nicht in KEV | 3 | 15 |
| Andere kritische CVE | 4 | 20 |
| Andere hohe CVE | 1 | 10 |
| Ausgenutzte CVE in einem Image eines laufenden Containers | 10 | 30 |
| Kritische CVE in einem Image eines laufenden Containers | 2 | 10 |
| Ausgenutzte CVE in Geräte-Firmware (nicht „möglicherweise betroffen“) | 10 | 30 |
| Kritische CVE in Geräte-Firmware (nicht „möglicherweise betroffen“) | 2 | 10 |
| Betriebssystem ohne Herstellersupport | 20 | 20 |
| Software-Release ohne Herstellersupport | 5 | 15 |
| Support endet innerhalb von 180 Tagen | 2 | 4 |
| Konfigurations-Audit: pro Prozentpunkt, den der mittlere SCA-Wert unter 100 liegt | 0,3 | 30 |
| Regel mit kritischen Sicherheitsereignissen (Level 15) in den letzten 24 h | 8 | 16 |
| Regel mit hohen Sicherheitsereignissen (Level 12–14) in den letzten 24 h | 3 | 9 |
| Unbestätigter Sicherheitsalarm (Ereignis, ausgenutzte Schwachstelle, Supportende, Container-Image) | 2 | 10 |

**Warum ist meine Bewertung 62?** Neben der Bewertung nennt jede Zeile, was eine Art von Befund vom Mittelwert des
Mandanten abzieht, mit der Zahl der Befunde und einem Link dorthin. Die Zeilen stehen in Zehntelpunkten und sind so
verteilt, dass sie zusammen genau 100 minus die Bewertung ergeben; bei einem System mit mehr als 100 Punkten Abzug werden
diese auf 100 herunterskaliert. Jede Art von Befund wird aufgeführt, auch wenn ihr Anteil auf 0 gerundet ist. Liefert
eine Quelle nur teilweise Daten (z. B. ist das Konfigurations-Audit einiger Agents nicht lesbar) oder erreicht eine
Abfrage ihre Größengrenze, weist die Seite darauf hin. Unter
*Systeme* zeigt jedes System seine eigenen Abzüge mit Beispielen (CVE-IDs, Produkte, Regeln), die Ergebnisse seiner
Konfigurations-Audits und seinen Verlauf. Die Bewertung wird höchstens alle 5 Minuten im Hintergrund neu berechnet; bis dahin wird die vorige gezeigt.

**Verlauf.** Einmal täglich (UTC-Tag) speichert Ironwatch die Bewertung jedes Mandanten und Systems (zwei Jahre lang); das
Diagramm erscheint ab dem zweiten Tag. Eine aus Teildaten berechnete Bewertung wird nicht gespeichert: Ironwatch
versucht es stündlich erneut.

**Compliance-Sicht.** Für die **CIS Controls v8** und eine Auswahl aus **ISO/IEC 27001:2022 Anhang A** listet die
Sicht, welche Ironwatch-Daten zu jeder Maßnahme gehören, und ihren Zustand: **OK** (Daten vorhanden, keine Befunde),
**Befunde**, **Keine Daten** (Ironwatch könnte beitragen, aber die Datenquelle – z. B. Sicherheitsmodul oder
Image-Prüfung – ist nicht eingerichtet, oder kein System des Mandanten hat einen aktiven Security-Agent),
**Teilweise** (ein Teil der zugeordneten Daten zeigt keine Befunde, der Rest fehlt) oder **Nicht abgedeckt** (Ironwatch hat dazu keine Daten, z. B. Datensicherung,
Konten, Schulungen). OK heißt nur, dass die zugeordneten Daten keine Befunde zeigen – nicht, dass die Maßnahme
erfüllt ist. Die Zuordnung steht in der Datei `backend/internal/posture/controls.yaml`.

Ohne Sicherheitsmodul weist die Seite darauf hin: Die Bewertung spiegelt dann nur Container-Images und Alarme wider.

## Dashboards

![Eigenes Dashboard mit Diagramm je System, Zahl und Tabelle](../images/de/custom-dashboard.png)

Unter **Dashboards** finden Sie Ihre eigenen Dashboards, die mit Ihnen geteilten und die von installierten
Erweiterungen (z. B. alle FRITZ!Box-Router mit Internet-Status – siehe [Erweiterungen](extensions.md)).

### Dashboards bauen

Operatoren und Administratoren bauen Dashboards mit **Neues Dashboard**; Betrachter sehen sich die mit ihnen
geteilten Dashboards nur an. Ein Dashboard besteht aus Panels:

- **Diagramm** – Werte über den gewählten Zeitraum,
- **Zahl** – ein Wert (z. B. die höchste Speicherauslastung),
- **Tabelle** – eine Zeile je System oder Zeitreihe.

![Dashboard-Editor](../images/de/dashboard-editor.png)

Jedes Panel wird entweder **geführt** oder als **Abfrage** bearbeitet:

- **Geführt:** Metrik wählen (CPU, Speicher, vollstes Volume, Plattenaktivität, Last, Netzwerk ein/aus, Laufzeit),
  optional die Systeme (keins = alle Systeme, die Sie sehen dürfen) und wie die Systeme zusammengefasst werden – eine
  Linie/Zeile je System oder Durchschnitt, Maximum, Minimum bzw. Summe. Die Abfrage baut Ironwatch.
- **Abfrage:** MetricsQL/PromQL wie in [Erweiterungspaketen](extensions.md#dashboards), mit Einheit, mehreren
  Zeitreihen und Tabellenspalten. `$window` wird durch einen zum Zeitraum passenden Rückblick ersetzt (für `rate()`).
  Wer ein geführtes Panel auf *Abfrage* umstellt, behält die von Ironwatch gebaute Abfrage als Ausgangspunkt.

**Vorschau anzeigen** wertet die Panels vor dem Speichern aus. Panels lassen sich nach oben und unten verschieben
und halb oder ganz breit anzeigen.

### Freigabe und Mandanten

Ein neues Dashboard ist **privat**: Nur Sie sehen es. Mit **Teilen** wird es für andere sichtbar:

- **mit einem Mandanten** (unter *Mandant* gewählt): für alle Benutzer, die diesen Mandanten sehen dürfen; das
  Dashboard zeigt nur dessen Daten,
- **ohne Mandant**: für alle Benutzer (so teilen können nur Benutzer, die nicht auf Mandanten beschränkt sind).

Wer ein Dashboard ansieht, sieht immer nur die Daten seiner eigenen Mandanten – Ironwatch beschränkt jede Abfrage
beim Ausführen, egal was das Panel abfragt. Auf Mandanten beschränkte Benutzer sehen bei Dashboards anderer die
Daten, aber nicht die Abfragen und gewählten Systeme (sie könnten Systeme anderer Mandanten nennen), und können sie
nicht exportieren. Ein geteiltes Dashboard ändern sein Besitzer und Administratoren; andere sehen es nur an. Wird ein
Benutzer gelöscht, werden seine privaten Dashboards mitgelöscht, geteilte bleiben; der erste Administrator, der ein
solches Dashboard bearbeitet, übernimmt es.

### Export und Import

**Exportieren** lädt ein Dashboard als Erweiterungspaket herunter (YAML, dasselbe Format wie die
[Dashboards von Paketen](extensions.md#dashboards)). **Importieren** auf der Übersichtsseite legt private Kopien der
Dashboards eines solchen Pakets an – etwa um ein Dashboard in ein anderes Ironwatch zu übernehmen oder mit dem
Dashboard eines Pakets zu beginnen. Ein im Paket beschriebenes Gerät installiert der Import nicht; solche Pakete
installieren Sie unter *Einstellungen → Erweiterungen*.

## Alarme

![Alarme](../images/de/alerts.png)

*Alarme* zeigt offene Alarme (in Prüfung und aktiv) und die zuletzt behobenen.

- **Wird geprüft:** Das Problem ist erkannt, besteht aber noch nicht so lange wie die *Dauer* der Regel.
- **Aktiv:** Benachrichtigungen wurden verschickt; unbestätigte kritische Alarme werden im eingestellten Abstand
  wiederholt (Warnungen und Hinweise kommen einmal). Wird die Schwere einer Regel geändert, ändert sie sich auch bei
  ihren offenen Alarmen.
- **Behoben:** Das Problem ist weg; Kanäle mit *Auch melden, wenn ein Problem behoben ist* bekommen eine Entwarnung.

Für Webserver gibt es die Regel **Webserver: viele Serverfehler** – mehr als 10 % der Anfragen der letzten
10 Minuten mit Status 5xx (Schwelle unter *Einstellungen → Alarmregeln*).

Operatoren und Administratoren können einen Alarm **bestätigen** – das stoppt die Erinnerungen und weitere
[Eskalationsstufen](administration.md#benachrichtigungen); der Alarm bleibt offen, bis das Problem behoben ist.
Administratoren sehen unter dem Status, welche Kanäle benachrichtigt wurden.

### Vorfälle

Eine Ursache löst oft mehrere Regeln aus – das Laufwerk ist voll, ein Dienst stoppt, seine Prüfung schlägt fehl, die
Log-Fehlerrate steigt. Solche Alarme fasst Ironwatch zu einem **Vorfall** zusammen:

- Alarme **desselben Systems**, die innerhalb des Zeitfensters (Standard 5 Minuten) nach dem letzten Alarm des
  Vorfalls auslösen;
- Alarme **anderer Systeme desselben Standorts** im selben Zeitfenster (dann ist es ein Vorfall des Standorts);
- [Folgefehler](#folgefehler) gehören zum Vorfall ihrer Ursache, auch wenn sie später kommen.

**Benachrichtigung:** Pro Vorfall kommt **eine** Nachricht mit allen Alarmen; Anlass im Titel ist der zuerst
ausgelöste Alarm (bei gleichzeitigen der schwerste), die Schwere ist die des schwersten Alarms. Kommen später weitere
Alarme hinzu, gibt es höchstens alle *Zeitfenster* Minuten **ein gebündeltes Update** („Vorfall srv-01: 2 weitere
Alarme“) statt Einzelnachrichten – ein Alarm, der schwerer ist als alles, was der Kanal zum Vorfall schon bekommen hat,
wartet nicht. Sind alle Alarme behoben, die einen Kanal betreffen, bekommt er **eine Entwarnung** – ein Kanal *nur
kritisch* also auch dann, wenn eine Warnung des Vorfalls noch offen ist.
Ein Vorfall mit nur einem Alarm wird gemeldet wie bisher. Erinnerungen, Eskalationsstufen, Mindestschwere und
Mandant der Kanäle gelten weiter je Alarm – ein Kanal *nur kritisch* sieht die Warnungen eines Vorfalls nicht.

In der Liste der offenen Alarme stehen Vorfälle mit mehreren Alarmen als eine Zeile **Vorfall: …**; ein Klick klappt
die Alarme auf. **Vorfall bestätigen** bestätigt alle seine Alarme. Abschalten oder das Zeitfenster ändern lässt sich
unter [*Einstellungen → Benachrichtigungen*](administration.md#benachrichtigungen).

### Öffentliche Meldungen für Kunden

Operatoren und Administratoren schreiben zu einem offenen Vorfall eine **öffentliche Meldung** (Schaltfläche neben
*Bestätigen*), z. B. „Wir stellen den Bestelldienst wieder her und rechnen innerhalb einer Stunde damit“. Kunden sehen
sie im [Kundenportal](administration.md#kundenportal), Besucher auf jeder [Statusseite](administration.md#statusseiten)
mit einem betroffenen Dienst; ohne Meldung zeigen die Statusseiten einen neutralen Standardtext. Die Meldung ist der
einzige Text eines Vorfalls, der Ironwatch auf diesem Weg verlässt – also für die Öffentlichkeit schreiben. Änderungen
stehen im Audit-Log.

### Folgefehler

Fällt ein System aus, fallen die Systeme, die davon abhängen, meist mit aus – die Container eines Proxmox-Knotens,
die VMs eines ESXi-Hosts, die Geräte, die ein Standort-Collector abfragt. Ironwatch meldet nur die **Ursache**; die
übrigen Alarme stehen mit dem Hinweis **Folgefehler von …** in der Liste und werden weder gemeldet noch wiederholt.
Besteht einer davon noch, wenn die Ursache behoben ist, wird er dann gemeldet. Die Tagesübersicht nennt Folgefehler
mit ihrer Ursache.

![Folgefehler](../images/de/follow-on.png)

Wovon ein System abhängt, erkennt Ironwatch selbst:

- Paket **Proxmox VE:** Container und VMs hängen von ihrem Knoten ab – vom System mit dem Namen des Knotens, wenn
  dort ein Ironwatch-Agent läuft, sonst vom Proxmox-System selbst. Gäste werden Systemen über den Namen zugeordnet
  (auch Kurzname oder FQDN), zuerst im selben Mandanten.
- Paket **VMware vSphere:** VMs hängen von ihrem ESXi-Host ab bzw. vom vCenter-System.
- **Standort-Collectoren:** Netzwerkgeräte und Paket-Geräte, die ein Standort-Collector abfragt, hängen von ihm ab.

Die Detailseite eines Systems zeigt unter dem Namen, wovon es abhängt und welche Systeme von ihm abhängen.
Administratoren können die Abhängigkeit **ändern** – z. B. ein Server hinter einem Switch oder eine Anwendung auf
einem Datenbankserver; ein dort gewähltes System ersetzt die automatische Erkennung, *automatisch erkennen* stellt
sie wieder her. Die [Topologiekarte](#topologiekarte) schlägt Abhängigkeiten von Switches aus LLDP/CDP-Nachbarn vor.

## Topologiekarte

*Topologie* im Hauptmenü zeichnet die Systeme und Geräte der Mandanten, die Sie sehen dürfen, und wie sie verbunden
sind. Knoten haben die Farbe ihres Zustands (OK, Warnung, kritisch, ausgefallen, Wartung; grau = nicht überwacht);
Netzwerkgeräte sind Quadrate. Ein Klick auf ein System öffnet seine Detailseite.

Die Verbindungen kommen aus Daten, die Ironwatch ohnehin hat – an den Geräten wird nichts geändert:

| Linie | Quelle |
|---|---|
| durchgezogen blau | **LLDP/CDP-Nachbarn** von SNMP-Geräten: Alle 30 Minuten liest Ironwatch (Geräte des zentralen Collectors) bzw. der Standort-Collector (seine Geräte) die Nachbartabellen `LLDP-MIB` und `CISCO-CDP-MIB` mit den Lese-Zugangsdaten des Geräts. Nachbarn werden Systemen über den Namen (auch Kurzname oder FQDN), die Management-Adresse oder die Chassis-MAC-Adresse (über die [Netzwerkerkennung](connecting.md#netzwerkerkennung)) zugeordnet – nur im Mandanten des Geräts. Nicht überwachte Nachbarn erscheinen als hohle Knoten. Die Ports beider Enden stehen beim Hineinzoomen an der Linie. |
| gestrichelt mit Pfeil | **Abhängigkeiten** für [Folgefehler](#folgefehler): Gast → Proxmox-Knoten bzw. ESXi-Host, Gerät → Standort-Collector und von Administratoren festgelegte |
| gepunktet grün | **von Hand gezogen** (optional beschriftet) |

Die Tabelle *Nachbarabfragen* unter der Karte zeigt, wann jedes Gerät zuletzt gelesen wurde, und Fehler (z. B. ein
Gerät, das die Abfrage nicht beantwortet).

**Filter** beschränken die Karte auf einen Mandanten, einen Standort oder eine Knotenart. Zoomen mit dem Mausrad oder
den Schaltflächen, Hintergrund ziehen zum Verschieben; *Einpassen* zeigt alles. Die Anordnung wird bei jedem Laden
gleich berechnet, die Karte sieht nach dem Neuladen also gleich aus.

**Bearbeiten** (Operatoren und Administratoren, *Bearbeiten*): Einen Knoten ziehen **heftet** ihn **fest** – die
Position gilt für alle; *Alle gezeigten Positionen festheften* friert die aktuelle Anordnung ein; Knoten wählen und
*Lösen* gibt ihn wieder frei. System wählen, *Verbindung von hier* und ein zweites System anklicken **zieht eine
Verbindung**; eine gezogene Verbindung anklicken löscht sie.

**Vorgeschlagene Abhängigkeiten** (Administratoren): Zeigt LLDP/CDP ein System an einem Netzwerkgerät seines
Mandanten und hängt das System noch von nichts ab, schlägt die Karte den Switch als Abhängigkeit vor. Es ändert sich
nichts, bis Sie *Abhängigkeit festlegen* klicken (wie die Auswahl auf der Detailseite des Systems); *Verwerfen*
blendet den Vorschlag dauerhaft aus. Verbindungen zwischen zwei Switches werden nicht vorgeschlagen – die Richtung
ist unbekannt.

**Mandanten:** Verbindungen zu Systemen von Mandanten, die Sie nicht sehen dürfen, enden an einem anonymen Knoten
*anderer Mandant* – ohne Namen, Zustand, Port oder Beschriftung. Festheften, Verbindungen ziehen und Vorschläge
verwerfen geht nur in Ihren Mandanten.

## Wartungsfenster

![Wartungsfenster](../images/de/maintenance.png)

Geplante Arbeiten wie Updates, Neustarts oder Umzüge würden die Kanäle sonst mit Alarmen fluten. Unter
**Alarme › Wartungsfenster** tragen Operatoren und Administratoren ein Wartungsfenster ein:

- **Bereich:** ein einzelnes System, ein Standort, ein ganzer Mandant oder *Alles* (einschließlich der Plattform).
  Wer auf bestimmte Mandanten beschränkt ist, kann nur für diese Mandanten Wartung eintragen.
- **Beginn und Ende:** sofort oder später, mit fester Dauer oder bis zu einem gewählten Ende (höchstens 31 Tage).
- **Grund:** erscheint in der Liste, im Hinweisbalken und im Audit-Log.

Im Wartungsfenster werden Alarme im gewählten Bereich **erfasst, aber nicht gemeldet** und als *In Wartung*
markiert. Die Übersicht und die Detailseite eines betroffenen Systems zeigen einen Hinweisbalken, die
Systemliste ein Kennzeichen *Wartung*. Besteht ein Problem am Ende des Fensters noch, wird es dann gemeldet.
Probleme, die sich während der Wartung erledigen, werden gar nicht gemeldet; in der Liste der behobenen Alarme
stehen sie als *nicht gemeldet (Wartung)*. Ein aktives Fenster lässt sich vorzeitig beenden, ein geplantes
löschen. Beendete Fenster bleiben 7 Tage sichtbar. Ein Fenster für *Alles* gilt auch für den externen
[Watchdog](operations.md#watchdog). Das ist praktisch, wenn Ironwatch selbst aktualisiert wird.

## Berichte & SLA

Unter **Berichte** berechnet Ironwatch für jeden Mandanten die **Verfügbarkeit** seiner Systeme, Netzwerkgeräte und
Prüfungen, vergleicht sie mit dem **SLA-Ziel** des Mandanten und listet alle **Störungen** mit Beginn, Ende und
Dauer. Jeder sieht nur die Mandanten, für die er freigeschaltet ist; Benutzer ohne Mandanten-Einschränkung können
oben einen einzelnen Mandanten oder alle wählen.

- **Zeitraum:** *Letzter Monat* (Standard), *Dieser Monat* (bis jetzt) oder *Zeitraum wählen* (Von/Bis, je
  einschließlich, höchstens 366 Tage). Monate und Tage gelten in der Zeitzone der Benachrichtigungseinstellungen
  (Standard Europe/Berlin).
- **Kacheln:** Verfügbarkeit des Mandanten (grün = SLA erfüllt, rot = verfehlt), SLA-Ziel, Störungen, angerechnete
  Ausfallzeit, Wartungszeit.
- **Verfügbarkeit pro Tag:** ein Balken je Tag, rot unter dem SLA-Ziel; die gestrichelte Linie ist das Ziel.
- **Systeme, Netzwerkgeräte, Prüfungen:** Verfügbarkeit, Ausfallzeit, Wartung, Störungen und *erfüllt/verfehlt* je
  Objekt.
- **Störungen:** Beginn, Ende (oder *andauernd*), Gesamtdauer und der im Zeitraum angerechnete Teil. Eine Störung,
  die vor dem Zeitraum begann oder danach endet, erscheint vollständig, angerechnet wird nur der Teil im Zeitraum.
- **Wartung:** die Wartungsfenster des Mandanten im Zeitraum.

**PDF herunterladen** erzeugt denselben Bericht als PDF (A4) in der Sprache der Oberfläche, mit Logo, Produkt- und
Firmenname und Farben aus dem [Erscheinungsbild](administration.md). PNG- und WebP-Logos werden eingebettet; ein
SVG-Logo lässt sich nicht in das PDF übernehmen, dann steht dort nur der Produktname. **Drucken** druckt die Seite
ohne Navigation.

### So wird gerechnet

Grundlage ist der **Alarmverlauf** in PostgreSQL, nicht die Metriken: Er wird unbegrenzt aufbewahrt und enthält
Beginn und Ende jeder Störung, während Metriken nach der Aufbewahrungszeit ablaufen (Standard 90 Tage) und während
eines Ausfalls gerade keine Werte haben.

| Objekt | zählt als Ausfall |
|---|---|
| System (Server mit Agent) | Alarm *System nicht erreichbar* (`host_down`), ab dem letzten Lebenszeichen – also einschließlich der Wartezeit der Regel |
| Netzwerkgerät (SNMP) | Alarm *Gerät antwortet nicht* (`device_down`) |
| Prüfung (Web, Port, Ping …) | Alarm *Prüfung fehlgeschlagen* (`check_failed`) |

```
Verfügbarkeit = (überwachte Zeit − Wartung − Ausfallzeit) / (überwachte Zeit − Wartung)
```

- Gezählt werden nur Alarme, die tatsächlich ausgelöst haben. Andere Alarme (Festplatte voll, Dienst gestoppt …)
  sind keine Ausfälle im Sinne des Berichts.
- **Überwachte Zeit** beginnt mit dem ersten Lebenszeichen eines Systems bzw. dem Anlegen eines Geräts oder einer
  Prüfung; im laufenden Monat endet sie jetzt. Ein Objekt ohne überwachte Zeit hat *keine Daten*.
- **Wartung:** Wartungsfenster für den ganzen Mandanten, den Standort oder das System werden aus der Rechnung
  genommen; ein Ausfall während der Wartung zählt **nicht** gegen das SLA und wird separat ausgewiesen. Prüfungen
  gehören zu keinem Standort, für sie gelten nur Fenster des ganzen Mandanten.
- **Mandant:** zeitgewichteter Mittelwert über alle Objekte mit Daten. **SLA erfüllt** heißt Verfügbarkeit ≥ Ziel;
  Werte werden auf drei Nachkommastellen abgeschnitten (99,9996 % erscheint nicht als 100 %).
- Deaktivierte Geräte und Prüfungen sowie entfernte Systeme zählen nicht; ihre Störungen stehen trotzdem in der
  Liste.

### SLA-Ziel und monatlicher Versand

Administratoren stellen unter **Einstellungen → Berichte & SLA** je Mandant ein:

- **SLA-Ziel** in Prozent (Standard 99,9 %).
- **Monatlich senden:** am 1. eines Monats geht der Bericht des Vormonats als PDF-Anhang per E-Mail hinaus. Der
  erste Bericht umfasst den ersten **vollen** Monat nach dem Einschalten (eingeschaltet am 25. November → Bericht
  für Dezember am 1. Januar).
- **E-Mail-Kanal:** SMTP-Server und Absender eines [E-Mail-Kanals](administration.md) werden verwendet.
  **Empfänger** leer = Empfänger des Kanals, sonst die eingetragenen Adressen (höchstens 20) – so erhält der Kunde
  den Bericht, ohne Alarme zu bekommen.
- **Sprache** von PDF und E-Mail (Deutsch/Englisch); **Letzter Versand** zeigt Monat und Ergebnis.
- **Jetzt senden** schickt den Bericht des Vormonats sofort (zum Testen); der monatliche Versand bleibt unberührt.

Fällige Berichte werden alle 10 Minuten geprüft. Jeder Monat wird vor dem Senden in der Datenbank reserviert, ein
Bericht geht deshalb **höchstens einmal** hinaus – auch nach einem Neustart oder mit mehreren Core-Instanzen; lief
der Core am 1. nicht, wird im Lauf des Monats nachgeholt. Ein fehlgeschlagener Versand wird nach einer Stunde
wiederholt, höchstens dreimal. Ein mitten im Senden unterbrochener Versand (Absturz) wird nicht wiederholt, um
doppelte E-Mails zu vermeiden; er bleibt als *wird gesendet* stehen – dann **Jetzt senden** verwenden.

Das Audit-Log enthält `report.settings_updated`, `report.sent` / `report.failed` (monatlicher Versand, Akteur
`system`) und `report.sent_manually` / `report.send_failed` (*Jetzt senden*), jeweils mit der Anzahl der Empfänger,
nicht deren Adressen.

**API:** `GET /api/v1/reports/availability?tenant=&period=last-month|this-month|custom&from=JJJJ-MM-TT&to=JJJJ-MM-TT`
(JSON) und `GET /api/v1/reports/availability/pdf?…&lang=de|en` (PDF) für alle Rollen; ein Mandant, den der Benutzer
nicht sehen darf, wird wie ein unbekannter behandelt (404). Einstellungen: `GET /api/v1/report-settings`,
`PUT /api/v1/report-settings/{Mandanten-ID}`, `POST /api/v1/report-settings/{Mandanten-ID}/send` (Administratoren).

## Weiter

[Verwaltung →](administration.md)
