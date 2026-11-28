# Betrieb

[Handbuch](README.md) · [English](../en/operations.md)

Alle Befehle werden im Ironwatch-Ordner ausgeführt (`ironwatch/` aus dem Deploy-Paket bzw. `deploy/` eines
Git-Checkouts).

## Aktualisieren

Was sich geändert hat und was zu tun ist: [CHANGELOG](../../CHANGELOG.md) (auch auf der Release-Seite bei
GitHub). Die **Upgrade notes** aller Versionen bis zur neuen lesen – auch die der übersprungenen.

1. Ein [Wartungsfenster](using.md#wartungsfenster) für *Alles* eintragen – sonst kann der Neustart
   Plattform-Alarme und den externen Watchdog auslösen. Eine [Sicherung](#sicherung) anlegen.
2. Die Compose-Datei des neuen Releases holen und starten. **Deploy-Paket:** das neue Paket über die
   Installation entpacken (die eigene `.env` ist nicht enthalten und bleibt erhalten):

   ```bash
   cd ..                     # der Ordner, in dem ironwatch/ liegt
   curl -fsSL https://github.com/marcwoge/infrastructure-monitoring/releases/latest/download/ironwatch-deploy.tar.gz | tar xz
   cd ironwatch
   docker compose pull
   docker compose up -d
   ```

   Eine bestimmte statt der neuesten Version: `.../releases/download/vX.Y.Z/ironwatch-deploy.tar.gz`.
   **Git-Checkout:** `git fetch --tags && git checkout vX.Y.Z`, danach `docker compose pull` und
   `docker compose up -d`.

Datenbank-Migrationen laufen beim Start des Cores automatisch. Agenten laufen während des Updates weiter und
übernehmen geänderte Konfiguration innerhalb einer Minute; sie müssen nicht neu installiert werden. Die
installierte Version steht unten auf jeder Seite (mit der Maus darüber: Commit und Build-Datum) und unter
`/api/v1/version`.

Zurück auf eine ältere Version geht nicht, weil Migrationen nur vorwärts laufen: stattdessen die Sicherung von
vor dem Update zurückspielen.

Images per `.env` festzulegen (`IRONWATCH_VERSION=X.Y.Z`) ist möglich, aber nicht empfohlen: Die Compose-Datei
eines Releases ist für die Images dieses Releases gemacht.

### Aus dem Quellcode bauen

Für Entwicklung oder eigene Änderungen die Images aus dem Quellcode bauen statt sie zu laden (im Ordner
`deploy/` eines Git-Checkouts):

```bash
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

Lokale Images heißen `ironwatch/core:local` und `ironwatch/gateway:local` und melden die Version `dev`.

### Images verifizieren

Ab 0.1.21 signiert der Release-Workflow die veröffentlichten Images (`ironwatch-core`, `ironwatch-gateway`)
schlüssellos mit [cosign](https://docs.sigstore.dev/) – die Signatur ist an die GitHub-Actions-Identität von
`release.yml` in diesem Repository gebunden, nicht an einen Schlüssel – und hängt einen Herkunftsnachweis
(Build Provenance, SLSA) an. Beides gilt für das Multi-Arch-Image per Digest, also für jedes Tag eines Releases
(`X.Y.Z`, `X.Y`, `latest`). Ein Image vor dem Update prüfen, z. B. mit
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) ab 2.x:

```bash
cosign verify ghcr.io/marcwoge/ironwatch-core:X.Y.Z \
  --certificate-identity-regexp '^https://github\.com/marcwoge/infrastructure-monitoring/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Der Befehl zeigt die geprüfte Signatur (mit dem Commit in `githubWorkflowSha`) und schlägt fehl, wenn das Image
nicht vom Release-Workflow eines Versions-Tags signiert wurde. Die Herkunft (welcher Workflow das Image aus
welchem Commit gebaut hat) prüft die [GitHub CLI](https://cli.github.com/) (vorher `gh auth login`):

```bash
gh attestation verify oci://ghcr.io/marcwoge/ironwatch-core:X.Y.Z \
  --repo marcwoge/infrastructure-monitoring \
  --signer-workflow marcwoge/infrastructure-monitoring/.github/workflows/release.yml
```

Beides für `ironwatch-gateway` wiederholen. Wer aus einem Spiegel lädt (`IRONWATCH_REGISTRY`), prüft das Image
dort – Signaturen und Nachweise liegen neben dem Image und werden z. B. von `cosign copy` oder `crane copy`
mitkopiert. Herkunftsnachweise werden nur veröffentlicht, solange das Repository öffentlich ist.

## Sicherung

Alle Daten liegen in Docker-Volumes des Compose-Projekts `ironwatch`:

| Volume | Inhalt | Für Wiederherstellung nötig |
|---|---|---|
| `ironwatch_secrets` | erzeugte Passwörter, Zertifikate und der **Schlüssel, mit dem Kanal- und Geräte-Zugangsdaten sowie 2FA-Schlüssel verschlüsselt sind** | **ja** – ohne ihn lassen sich gespeicherte Zugangsdaten nicht entschlüsseln |
| `ironwatch_pg-data` | Benutzer, Mandanten, Tokens, Profile, Geräte, Checks, Alarme, Einstellungen, Audit-Log | **ja** |
| `ironwatch_vm-data` | Metrik-Verlauf | wenn der Verlauf wichtig ist |
| `ironwatch_vl-data` | Logs | wenn der Verlauf wichtig ist |
| `ironwatch_ntfy-*` | Benutzer und Nachrichten-Cache des Push-Servers | optional |
| `ironwatch_wazuh*`, `ironwatch_filebeat*` | Wazuh (Security-Modul) | falls genutzt |

Zusätzlich eine Kopie von `deploy/.env` aufbewahren.

**Vollsicherung** (kurze Unterbrechung, konsistent):

```bash
mkdir -p backup
docker compose stop
for v in $(docker volume ls -q --filter label=com.docker.compose.project=ironwatch); do
  docker run --rm -v "$v:/data:ro" -v "$PWD/backup:/backup" alpine tar czf "/backup/$v.tgz" -C /data .
done
docker compose start
```

**Nur Konfiguration, ohne Unterbrechung** (Datenbank-Dump zusammen mit einer Kopie des Secrets-Volumes):

```bash
docker compose exec -T postgres pg_dump -U ironwatch -Fc ironwatch > backup/ironwatch.dump
docker run --rm -v ironwatch_secrets:/data:ro -v "$PWD/backup:/backup" alpine tar czf /backup/ironwatch_secrets.tgz -C /data .
```

Sicherungen außerhalb des Servers aufbewahren – sie enthalten Geheimnisse.

## Wiederherstellung

Auf dem neuen (oder zurückgesetzten) Host **dieselbe Ironwatch-Version** auschecken und `deploy/.env` kopieren, dann:

```bash
docker compose up --no-start            # legt leere Volumes an
for f in backup/*.tgz; do
  v=$(basename "$f" .tgz)
  docker run --rm -v "$v:/data" -v "$PWD/backup:/backup" alpine sh -c "cd /data && tar xzf /backup/$v.tgz"
done
docker compose up -d
```

Hat sich Hostname oder Adresse geändert, die **Adresse der Weboberfläche** (*Einstellungen → Benachrichtigungen*)
anpassen und die Agenten auf die neue Adresse umstellen (mit dem neuen Installationsbefehl neu installieren).

## Settings-Schlüssel wechseln

Der **Settings-Schlüssel** im Volume `ironwatch_secrets` verschlüsselt alle Zugangsdaten in der Datenbank:
Passwörter, Tokens und Webhook-URLs der Kanäle, Zugänge von Geräten und Profilen, Geheimnisse von Erweiterungen,
LDAP- und OIDC-Secrets sowie 2FA-Schlüssel. Jeder Wert ist an seinen Datensatz (Tabelle und Zeile) gebunden und
lässt sich nicht in einen anderen kopieren. Den Schlüssel wechseln, wenn er bekannt geworden sein könnte (z. B.
Kopie des Secrets-Volumes oder eine Sicherung ist abhandengekommen), oder regelmäßig:

```bash
cd deploy
docker compose stop core
docker compose run --rm --no-deps --user 0:0 --cap-add CHOWN --cap-add DAC_OVERRIDE \
  -v ironwatch_secrets:/rw core rotate-settings-key /rw
docker compose start core
```

Der Befehl erzeugt einen neuen Schlüssel, verschlüsselt damit alle gespeicherten Werte in **einer
Datenbank-Transaktion** neu und ersetzt danach die Schlüsseldateien (`core/settings_key` und
`_init/settings_key`). Werte aus Versionen bis 0.1.20 (noch nicht an ihren Datensatz gebunden) werden dabei
umgestellt.

- Der Core muss gestoppt sein: Was er während des Wechsels speichert, wäre noch mit dem alten Schlüssel
  verschlüsselt.
- Lässt sich ein Wert nicht entschlüsseln (falscher Schlüssel, beschädigte Daten), ändert sich nichts und der
  alte Schlüssel bleibt gültig; die Fehlermeldung nennt den Datensatz.
- Bricht der Befehl ab, nachdem die Datenbank schon umgestellt war, kann der Core die Zugangsdaten nicht lesen,
  bis der Befehl **erneut ausgeführt** wird – er findet den neuen Schlüssel in `core/settings_key.new` und
  schließt ab. Diese Datei nicht löschen.
- Sicherungen von vor dem Wechsel funktionieren nur mit dem Secrets-Volume aus derselben Zeit (alter Schlüssel).
  Danach beides neu sichern.

## Watchdog

Den eigenen Totalausfall kann Ironwatch nicht selbst melden. Diese Lücke schließt der **Watchdog**: ein kleines
Programm auf einem **zweiten Rechner** (VPS, NAS, beliebiger Linux-Rechner an einem anderen Standort), das
Ironwatch in festen Abständen prüft und den Alarm selbst verschickt – über die gewählten Benachrichtigungskanäle,
ohne Ironwatch.

![Watchdog-Einstellungen](../images/de/watchdog.png)

Bei jeder Prüfung:

- antwortet Ironwatch überhaupt (Gateway und Core erreichbar)?
- antwortet die Datenbank?
- wertet die Alarm-Engine noch aus (letzter Durchlauf vor weniger als 5 Minuten)?

Nach der eingestellten Zahl fehlgeschlagener Prüfungen in Folge sendet er *„Ironwatch nicht erreichbar“* bzw.
*„Ironwatch gestört“* mit der Ursache, auf Wunsch Erinnerungen, und *„Ironwatch wieder in Ordnung“* mit der Dauer
der Störung. Umgekehrt löst Ironwatch den Alarm *Plattform-Komponente Watchdog gestört* aus, wenn sich der
Watchdog drei Intervalle lang nicht meldet – ein ausgefallener Watchdog bleibt also nicht unbemerkt.

**Einrichten** (*Einstellungen → Watchdog*):

1. Kanäle wählen. Sie dürfen nicht vom Ironwatch-Rechner abhängen: externe E-Mail (SMTP-Server woanders),
   Telegram, Webhooks oder ein externer ntfy-Server. Der mitgelieferte Push-Server ist nicht wählbar – er fällt
   zusammen mit Ironwatch aus.
2. Intervall (Standard 60 s), Zahl der Fehlversuche bis zum Alarm (Standard 3) und Erinnerungsintervall
   einstellen und mit **Watchdog aktiv** speichern.
3. **Token erzeugen** und den angezeigten Befehl auf dem zweiten Rechner ausführen:

   ```bash
   curl -fsSL https://monitoring.example.com/install/watchdog.sh | sudo IRONWATCH_WATCHDOG_TOKEN=iww_... bash
   ```

   Er richtet den Watchdog als Docker-Container (`ironwatch-watchdog`) oder – ohne Docker – als systemd-Dienst ein
   und sendet eine Startmeldung über die gewählten Kanäle. Das Token wird nur einmal angezeigt; ein neues Token
   macht das alte ungültig. Das Skript enthält die SHA-256-Summe des Watchdogs, den Ironwatch ausliefert, und
   bricht ab, wenn die heruntergeladene Datei nicht dazu passt. Ironwatch dafür hinter HTTPS betreiben: Der
   Watchdog holt die Zugangsdaten der Kanäle von Ironwatch (siehe [HTTPS](installation.md#https)).

Der Watchdog holt seine Einstellungen und die Zugangsdaten der Kanäle von Ironwatch und speichert sie lokal
(`/var/lib/ironwatch-watchdog`), damit er auch bei ausgefallenem Ironwatch melden kann – auch nach einem Neustart
des Watchdog-Rechners. Änderungen in der Weboberfläche erreichen ihn innerhalb von zehn Minuten. Er baut nur
ausgehende Verbindungen zur Ironwatch-Adresse auf. Nicht auf dem Ironwatch-Rechner selbst installieren: Er würde
mit ihm ausfallen.

## VictoriaMetrics und VictoriaLogs

Beide nehmen Anfragen nur mit Basic Auth an: Benutzer `ironwatch`, die Passwörter erzeugt `init` im Secrets-Volume.
Für die Oberflächen zur Fehlersuche unter `http://127.0.0.1:8428/vmui` und `http://127.0.0.1:9428/select/vmui`
lassen sie sich so auslesen:

```bash
docker compose exec victoriametrics cat /run/ironwatch/victoriametrics/password; echo
docker compose exec victoriametrics cat /run/ironwatch/victorialogs/password; echo
```

Zeitreihen löschen (`/api/v1/admin/tsdb/delete_series`) braucht zusätzlich `authKey=` mit dem Inhalt von
`/run/ironwatch/victoriametrics/delete_key`; Ironwatch selbst löscht nie Zeitreihen.

## Aufbewahrung

| Daten | Standard | Einstellung in `.env` |
|---|---|---|
| Metriken | 90 Tage | `VM_RETENTION=90d` |
| Logs | 30 Tage | `VL_RETENTION=30d` |

Werte wie `14d`, `12w` oder `1y` sind möglich; übernehmen mit `docker compose up -d`. Der Platzbedarf pro System
hängt vor allem von der Log-Menge ab – in den ersten Wochen die Volumes beobachten (`docker system df -v`).

## Fehlersuche

### Ein Server erscheint nicht

1. *Einstellungen → Agenten*: Ist der Agent gelistet? Status **Fehler** zeigt den Grund (z. B. ein Profil mit
   ungültigem Pfad oder ungültiger Verbindung).
2. Auf dem Server den Agenten prüfen:
   - Linux: `systemctl status alloy`, `journalctl -u alloy -n 100`
   - Windows: `Get-Service Alloy`, Ereignisprotokoll *Anwendung*
3. Vom Server aus muss `curl -I https://monitoring.example.com/healthz` mit `200` antworten. Firewalls und Proxys
   müssen ausgehendes HTTPS zu Ironwatch erlauben.
4. Token gesperrt oder Mandant gelöscht? Neues Token erstellen und neu installieren (erneutes Ausführen des
   Installers schadet nicht).
5. Der Abruf der Konfiguration wird mit **HTTP 403** abgewiesen (Linux: `journalctl -u ironwatch-module`, Windows:
   Aufgabe *Ironwatch agent configuration*, Standort-Collector: `docker logs ironwatch-collector-config`). Die Meldung
   nennt den Grund:
   - *belongs to another installation*: Das System wurde neu aufgesetzt und hat seinen
     [Agent-Schlüssel](connecting.md#agent-schlüssel-ein-system-je-name) verloren, oder ein anderes System nutzt
     denselben Hostnamen. Ist es dasselbe System: *Einstellungen → Agenten* → **Bindung zurücksetzen**.
   - *server token / site collector token*: Das Token hat die falsche Art – Server und Standort-Collectoren brauchen
     getrennte Tokens.
   - *registered as server/collector*: Der Name gehört schon einem System der anderen Art; Bindung zurücksetzen oder
     einen anderen Namen wählen.
   - *no agent key*: vor Ironwatch 0.1.17 installiert, während *Agent-Schlüssel verlangen* eingeschaltet ist – den
     Installer erneut ausführen.

Die Statusseite des Agenten ist lokal auf dem Server unter `http://127.0.0.1:12345` erreichbar.

### Keine Daten für eine Datenbank oder Logdateien

Der Agent kann nur lesen, was sein Dienstkonto lesen darf: Linux-Agenten laufen als Benutzer `alloy` (Mitglied
von `adm` und `systemd-journal`). Für eigene Log-Verzeichnisse Leserechte vergeben, und dem Überwachungsbenutzer
der Datenbank die nötigen Rechte geben (z. B. `pg_monitor` bei PostgreSQL, `VIEW SERVER STATE` bei SQL Server).

### Ein Netzwerkgerät zeigt „Fehler"

Vom Collector-Host aus prüfen, ob das Gerät mit der eingestellten SNMP-Version und den Zugangsdaten antwortet,
z. B. `snmpwalk -v2c -c <community> <adresse> sysName`, und ob der richtige Collector es abfragt.

### Benachrichtigungen kommen nicht an

*Einstellungen → Benachrichtigungen*: **Test senden** zeigt die Fehlermeldung des Kanals (z. B. SMTP-Anmeldung).
Die Kanalliste zeigt außerdem die letzte erfolgreiche Zustellung und den letzten Fehler.

### Single Sign-on schlägt fehl

Die Anmeldeseite zeigt den Grund. Details stehen im Audit-Log (`auth.oidc_failed`) und in
`docker compose logs core` („single sign-on failed“). Häufige Ursachen: Redirect-URI beim Anbieter nicht exakt wie
in den Einstellungen angezeigt eingetragen, falsches Client-Secret, der Core-Container erreicht die Issuer-URL
nicht (DNS, Proxy, Firewall) oder der Gruppen-Claim fehlt im Token (siehe
[Verwaltung](administration.md#single-sign-on-openid-connect)). Ist der Anbieter ausgefallen, lokal anmelden.

### LDAP-Anmeldung schlägt fehl

**Verbindung testen** unter *Einstellungen → LDAP / Active Directory* mit dem Benutzernamen (und Passwort) zeigt,
ob Verbindung, Dienstkonto, Benutzersuche und Gruppenzuordnung funktionieren. Fehler des Verzeichnisses stehen im
Audit-Log (`auth.ldap_failed`) und in `docker compose logs core` („ldap sign-in failed“). Ein falsches Passwort
sieht der Benutzer nur als „Benutzername oder Passwort ist falsch“. Ist das Verzeichnis ausgefallen, lokal anmelden.

### Admin-Passwort verloren

Gibt es einen weiteren Administrator, kann er es unter *Einstellungen → Benutzer* zurücksetzen. Sonst einen
vorübergehenden Administrator direkt in der Datenbank anlegen und damit das Passwort zurücksetzen:

```bash
HASH=$(docker compose exec -T gateway caddy hash-password --plaintext 'vorlaeufiges-langes-passwort')
docker compose exec -T postgres psql -U ironwatch -d ironwatch -c \
  "INSERT INTO users (username, display_name, password_hash, role, must_change_password) VALUES ('rescue', 'Rescue', '$HASH', 'admin', true)"
```

Als `rescue` anmelden, das Passwort von `admin` zurücksetzen, danach `rescue` löschen. (Der Wert in `.env` wird
nur verwendet, wenn die Datenbank noch gar keine Benutzer enthält.)

Ist das Passwort bekannt, aber das Handy mit der Authenticator-App samt Wiederherstellungscodes verloren,
entfernen Sie die Zwei-Faktor-Anmeldung dieses Kontos direkt:

```bash
docker compose exec -T postgres psql -U ironwatch -d ironwatch -c \
  "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_enabled_at = NULL, totp_last_step = NULL WHERE username = 'admin';
   DELETE FROM user_recovery_codes WHERE user_id = (SELECT id FROM users WHERE username = 'admin')"
```

### Logs des Stacks

```bash
docker compose ps
docker compose logs -f core gateway
```

Ironwatch überwacht sich auch selbst: Probleme der eigenen Komponenten erscheinen als Alarme des Mandanten
`platform`, und die Container-Logs lassen sich im Log-Explorer durchsuchen (Quelle `container`).
