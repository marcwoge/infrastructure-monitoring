# Verwaltung

[Handbuch](README.md) · [English](../en/administration.md)

Alle Einstellungen liegen unter *Einstellungen* (nur Administratoren). Jede Änderung wird im Audit-Log protokolliert.

## Benutzer und Rollen

*Einstellungen → Benutzer*

| Rolle | Darf |
|---|---|
| Kunde | nur das [Kundenportal](#kundenportal) seiner Mandanten: Zustand, offene Probleme, Wartung, Berichte |
| Betrachter | Übersicht, Systeme, Logs, Checks, Alarme und geteilte Dashboards ansehen |
| Operator | zusätzlich Alarme bestätigen sowie Dashboards bauen, teilen und exportieren |
| Administrator | zusätzlich alle Einstellungen ändern |

- **Benutzer anlegen:** Ein Einmal-Passwort wird einmalig angezeigt; es muss beim ersten Login geändert werden.
- **Passwort zurücksetzen** erzeugt ein neues Einmal-Passwort und meldet den Benutzer überall ab.
- **Sperren** verhindert sofort die Anmeldung und beendet laufende Sitzungen.
- Der letzte aktive Administrator kann weder gesperrt, gelöscht noch herabgestuft werden.
- **2FA zurücksetzen** entfernt die Zwei-Faktor-Anmeldung eines Benutzers (z. B. verlorenes Handy) und meldet
  ihn ab.
- Nach zehn Fehlversuchen innerhalb von 15 Minuten werden weitere Anmeldeversuche für diesen Benutzer und
  diese Adresse vorübergehend blockiert.

### Zwei-Faktor-Anmeldung

Jeder Benutzer kann sein Konto zusätzlich mit einem Code aus einer Authenticator-App schützen (TOTP – z. B.
Microsoft Authenticator, Google Authenticator, Aegis, 1Password): Benutzermenü → *Konto & Anmeldung* →
*Zwei-Faktor-Anmeldung* → Passwort eingeben → QR-Code scannen → sechsstelligen Code eingeben.

![Zwei-Faktor-Anmeldung einrichten](../images/de/mfa.png)

- Nach dem Aktivieren werden **zehn Wiederherstellungscodes** einmalig angezeigt. Jeder funktioniert genau
  einmal bei der Anmeldung, falls das Handy nicht greifbar ist („Kein Zugriff auf die App?“). Auf derselben
  Seite lassen sich neue Codes erzeugen (Passwort und aktueller Code nötig); die alten werden ungültig.
- Das Aktivieren meldet alle anderen Sitzungen des Benutzers ab. Jeder Code wird nur einmal angenommen.
- Bei der Anmeldung wird zuerst das Passwort geprüft, danach der Code abgefragt. Falsche Codes zählen zur
  Anmeldesperre; zusätzlich gibt es für Codes eine Grenze pro Konto, unabhängig von der Adresse.
- **Vorgabe:** Unter *Einstellungen → Benutzer → Zwei-Faktor-Anmeldung* legen Administratoren fest, ob 2FA
  freiwillig ist, für Administratoren oder für alle Benutzer vorgeschrieben ist. Betroffene Benutzer ohne 2FA
  landen bei der nächsten Aktion in der Einrichtung und können bis dahin nichts anderes nutzen; ausschalten
  können sie sie nicht. Um eine Vorgabe zu setzen, braucht der Administrator selbst 2FA.
- **Handy verloren:** mit einem Wiederherstellungscode anmelden oder von einem Administrator
  **2FA zurücksetzen** lassen. Betrifft es den einzigen Administrator, siehe
  [Admin-Passwort verloren](operations.md#admin-passwort-verloren).
- Die geheimen Schlüssel werden mit dem Schlüssel aus dem Volume `ironwatch_secrets` verschlüsselt gespeichert.
  Einrichten, Ausschalten, Zurücksetzen, neue Wiederherstellungscodes, falsche Codes und Änderungen der Vorgabe
  stehen im Audit-Log.

### Sichtbare Mandanten

Betrachter und Operatoren lassen sich unter **Sichtbare Mandanten** auf ausgewählte Mandanten beschränken
(z. B. für Mitarbeiter eines Kunden). Sie sehen dann nur deren Systeme, Alarme, Metriken, Logs und Checks. Der
Filter wird vom Server bei jeder Abfrage gesetzt und lässt sich im Browser nicht umgehen. Meldungen über
Ironwatch selbst (Mandant `platform`) sehen nur Benutzer ohne Beschränkung. Administratoren sehen immer alles.

### Kundenportal

Die Rolle **Kunde** ist für Mitarbeiter eines Kunden gedacht: nur lesend und immer auf mindestens einen Mandanten
beschränkt (*Sichtbare Mandanten*; *alle Mandanten* gibt es für Kunden nicht). Nach der Anmeldung sehen Kunden nur
das Portal und die Berichte ihrer Mandanten:

- **Zustand** ihrer Systeme, Netzwerkgeräte und Prüfungen (*in Betrieb*, *beeinträchtigt*, *Ausfall*, *Wartung*),
- **offene Probleme** mit der [öffentlichen Meldung](using.md#öffentliche-meldungen-für-kunden) des Vorfalls:
  Ausfälle von Systemen und Geräten und fehlschlagende Prüfungen mit Namen, alle anderen Alarme nur als „Problem auf
  <System>“ mit ihrer Schwere – ohne Regel, Betreff oder Wert, die Schwachstellen, Instanzen, Adressen oder URLs
  nennen können,
- **Wartungsfenster** (Zeit und Umfang, ohne den internen Grund),
- **Verfügbarkeitsberichte** ihrer Mandanten, auch als PDF – ohne Geräteadressen, Art und Ziel der Prüfungen,
  Betriebssysteme und Wartungsgründe.

Kunden sehen nie Einstellungen, andere Mandanten, Logs, Metriken, Dashboards, Sicherheitsbefunde, Alarmdetails,
bestätigende Benutzer, Benachrichtigungskanäle, Tickets, Prüfziele, Geräteadressen, Zugangsdaten oder die
Konfiguration von Erweiterungen. Das setzt der Server bei jeder Anfrage durch: alle anderen Endpunkte antworten Kunden
mit *verboten*. Mit [Single Sign-on](#single-sign-on-openid-connect) oder [LDAP](#ldap--active-directory) lässt
sich eine Gruppe der Rolle *Kunde* zuordnen; eine solche Zuordnung braucht mindestens einen Mandanten. Mitarbeiter
öffnen das Portal unter `#/portal`, um zu sehen, was Kunden sehen (mit ihren eigenen Mandanten).

## Single Sign-on (OpenID Connect)

*Einstellungen → Single Sign-on* – Benutzer melden sich über einen vorhandenen Identitätsanbieter an (Microsoft
Entra ID, Keycloak, Authentik, Google Workspace …). Die Anmeldeseite zeigt dann **Anmelden mit …**; die lokale
Anmeldung mit Benutzername und Passwort bleibt als Rückfallebene erhalten (mindestens einen lokalen
Administrator behalten).

![Einstellungen für Single Sign-on](../images/de/sso.png)

1. Beim Identitätsanbieter eine Anwendung (Client) registrieren: Typ *Web*, Authorization Code Flow,
   Redirect-URI = die in den Einstellungen angezeigte **Weiterleitungs-URL**
   (`https://<ironwatch>/api/v1/auth/oidc/callback`).
2. **Issuer-URL**, **Client-ID** und **Client-Secret** (wird verschlüsselt gespeichert) eintragen und
   **Verbindung testen**.
3. Unter **Gruppen → Rollen** Gruppen auf Rollen abbilden – optional auf Mandanten beschränkt. Wer in keiner
   der Gruppen ist, kann sich nicht anmelden; `*` steht für alle, die der Anbieter durchlässt. Passen mehrere
   Zuordnungen, gilt die höchste Rolle, und nur die Mandanten der Zuordnungen mit dieser Rolle (eine
   Betrachter-Zuordnung für Mandant A und eine Operator-Zuordnung für Mandant B ergeben einen Operator nur für B).
4. **Anmeldung per Single Sign-on anbieten** anhaken und speichern.

So funktioniert es:

- Bei der ersten Anmeldung wird der Benutzer angelegt (Kennzeichen **SSO** in der Benutzerliste). Rolle und
  sichtbare Mandanten werden bei jeder Anmeldung neu aus den Gruppen gesetzt – Änderungen also im
  Identitätsanbieter vornehmen. Ein in Ironwatch gesperrter Benutzer kann sich auch per Single Sign-on nicht
  anmelden.
- Konten werden über Aussteller und Subject verknüpft, nicht über den Namen: Gibt es schon einen lokalen
  Benutzer mit demselben Namen, wird die Anmeldung abgelehnt (keine Kontoübernahme).
- Single-Sign-on-Benutzer haben kein lokales Passwort und nutzen nicht die Zwei-Faktor-Anmeldung von
  Ironwatch – dafür ist der Identitätsanbieter zuständig (z. B. bedingter Zugriff/MFA in Entra ID).
- Technisch: Authorization Code Flow mit PKCE, State und Nonce; das ID-Token wird gegen die Schlüssel des
  Anbieters geprüft. Fehlgeschlagene Anmeldungen stehen mit Grund im Audit-Log (`auth.oidc_failed`).

**Microsoft Entra ID:** Issuer `https://login.microsoftonline.com/<Verzeichnis-ID>/v2.0`. In der App-Registrierung
den Gruppen-Claim aktivieren (*Tokenkonfiguration → Gruppenanspruch hinzufügen*); Entra liefert die
**Objekt-IDs** der Gruppen, diese als Gruppe eintragen. Bei sehr vielen Gruppen (mehr als 200) liefert Entra gar
keine – dann *App-Rollen* anlegen, Benutzern/Gruppen zuweisen und unter *Erweitert* als Gruppen-Claim `roles`
eintragen.

**Keycloak:** Issuer `https://<host>/realms/<realm>`; am Client einen Mapper *Group Membership* mit Token-Claim-Name
`groups` und ausgeschaltetem *Full group path* anlegen.

## LDAP / Active Directory

*Einstellungen → LDAP / Active Directory* – Benutzer melden sich mit ihrem Verzeichnis-Konto im **normalen
Anmeldeformular** an (Benutzername und Passwort, keine eigene Schaltfläche). Bei Active Directory funktionieren
`sAMAccountName` und `benutzer@domäne` (UPN).

![Einstellungen für LDAP / Active Directory](../images/de/ldap.png)

1. **Verbindung:** `ldaps://dc01.corp.example:636` oder `ldap://…:389` mit **StartTLS**. Stammt das Zertifikat von
   einer internen Zertifizierungsstelle, deren Zertifikat (PEM) einfügen. Ohne TLS würden Passwörter im Klartext
   übertragen – die Seite warnt davor.
2. **Dienstkonto:** ein normaler Benutzer mit Leserechten (Bind-DN, z. B.
   `CN=svc-ironwatch,OU=Service,DC=corp,DC=example`), Passwort wird verschlüsselt gespeichert.
3. **Benutzer:** **Vorlage** wählen (Active Directory, AD mit verschachtelten Gruppen, OpenLDAP) und den
   **Basis-DN** eintragen. `{username}` im Benutzerfilter wird durch den maskierten Benutzernamen ersetzt; der
   Filter muss genau einen Eintrag finden.
4. **Gruppen:** aus `memberOf` gelesen oder über einen Gruppenfilter gesucht (`{dn}` = DN des Benutzers). Die
   Vorlage *AD mit verschachtelten Gruppen* findet auch Mitgliedschaften über verschachtelte Gruppen.
5. **Gruppen → Rollen:** wie beim Single Sign-on; die Gruppe kann als CN (`IW-Admins`) oder vollständiger DN
   angegeben werden.
6. **Verbindung testen** mit einem Benutzernamen (optional mit Passwort) zeigt DN, gefundene Gruppen und die
   Rolle, die der Benutzer bekäme – noch bevor etwas gespeichert ist. Dann **Anmeldung mit Verzeichnis-Konten
   erlauben** anhaken und speichern.

So funktioniert es:

- Bei der Anmeldung bindet Ironwatch mit dem Dienstkonto, sucht den Benutzer und bindet dann als dieser Benutzer
  mit dem eingegebenen Passwort (ein leeres Passwort wird immer abgelehnt). Gruppen werden mit dem Dienstkonto
  gelesen.
- Ein **lokales Konto mit gleichem Namen hat immer Vorrang** – das Verzeichnis kann den lokalen `admin` nicht
  übernehmen. Verzeichnis-Konten tragen in der Benutzerliste das Kennzeichen **LDAP**; Rolle und Mandanten werden
  bei jeder Anmeldung neu gesetzt. Ein in Ironwatch gesperrter Benutzer kann sich nicht anmelden; gesperrte
  AD-Konten ohnehin nicht.
- Passwörter werden im Verzeichnis geändert. Die **Zwei-Faktor-Anmeldung** von Ironwatch funktioniert auch für
  Verzeichnis-Konten (Einrichtung mit dem Verzeichnis-Passwort) und folgt der 2FA-Vorgabe.
- Konten werden über `objectGUID` (AD) bzw. `entryUUID` (OpenLDAP) verknüpft; Umbenennen und Verschieben im
  Verzeichnis sind also kein Problem. Abgelehnte Anmeldungen (keine passende Gruppe, Verzeichnis nicht
  erreichbar) stehen im Audit-Log als `auth.ldap_failed`.

## Mandanten und Agent-Tokens

*Einstellungen → Mandanten & Agenten* – siehe [Systeme anbinden](connecting.md#1-mandant-und-agent-token-anlegen).
Ein Mandant lässt sich erst löschen, wenn keine Tokens, Geräte, Checks oder Profile mehr auf ihn verweisen.

## Benachrichtigungen

*Einstellungen → Benachrichtigungen*

**Allgemein:**
- **Adresse der Weboberfläche** – für Links in Meldungen (z. B. `https://monitoring.example.com`).
- **Erinnerung bei unbestätigten Alarmen** – Abstand (Standard alle 4 Stunden; *nie* = keine Erinnerung) und
  **Erinnerung für** – *nur kritische Alarme* (Standard), *Warnungen und kritische Alarme* oder *alle Alarme*.
  Alles darunter kommt einmal; bleibt es offen, steht es in der Tagesübersicht.
- **Uhrzeit der Tagesübersicht** (Standard 08:00) für Kanäle mit Tagesübersicht.
- **Zeitzone** der Uhrzeiten in Meldungen.
- **Alarme mit gleicher Ursache zu einem Vorfall bündeln** (Standard an) und **Zeitfenster für Vorfälle**
  (Standard 5 Minuten, 1–60): Alarme eines Systems bzw. Standorts, die kurz nacheinander auslösen, kommen als eine
  Nachricht, spätere als ein gebündeltes Update höchstens einmal je Zeitfenster, und eine Entwarnung, wenn alles
  behoben ist – siehe [Vorfälle](using.md#vorfälle). Abgeschaltet wird jeder Alarm einzeln gemeldet.

**Kanäle** – jeweils mit Mindest-Schwere, optional einem Mandanten (nur dessen Alarme), Sprache der Meldungen,
„Auch melden, wenn ein Problem behoben ist", **Tagesübersicht** und **Test senden**:

| Kanal | Einstellungen |
|---|---|
| E-Mail | SMTP-Server, Port, Verschlüsselung (STARTTLS/TLS/keine), optional Anmeldung, Absender, Empfänger |
| Telegram | Bot-Token (mit `@BotFather` → `/newbot` erstellen), Chat-ID (Bot zur Gruppe hinzufügen; `https://api.telegram.org/bot<token>/getUpdates` zeigt die ID, z. B. `-100…`) |
| Push (ntfy) | eingebauter Push-Server oder eigener ntfy-Server; Thema (eingebaut: muss mit `ironwatch-` beginnen) |
| Webhook | Adresse und optional `Authorization`-Header; erhält je Alarm ein JSON-Dokument. Die Adresse gilt als Passwort (Slack, Teams und Discord tragen darin das Token): verschlüsselt gespeichert und nur als Server angezeigt, z. B. `https://hooks.slack.com/…` |
| Ticketsystem | Zammad oder GLPI: eröffnet je Vorfall ein Ticket, siehe [Ticketsysteme](#ticketsysteme) |

**Eskalation und Bereitschaftszeiten** (je Kanal):

- **Eskalation** – *sofort benachrichtigen* (Standard) oder erst *nach N Minuten ohne Bestätigung*. Ein Kanal mit
  Verzögerung erhält einen Alarm nur, wenn er dann noch aktiv ist und niemand ihn bestätigt hat; die Meldung trägt
  den Zusatz „Eskalation: seit … nicht bestätigt". So entstehen Eskalationsstufen, z. B. E-Mail an das Team sofort,
  Push aufs Bereitschaftshandy nach 15 Minuten, Telegram an die Teamleitung nach einer Stunde. Mindest-Schwere und
  Mandant gelten wie bei jedem Kanal – Stufen je Schwere oder Mandant sind also eigene Kanäle.
- **Bereitschaftszeiten** – *immer* (Standard) oder nur an bestimmten Wochentagen von–bis (Zeitzone der
  Benachrichtigungen). „Bis" vor „von" reicht über Mitternacht (18:00–08:00, der Wochentag ist der Beginn), gleiche
  Zeiten bedeuten ganztägig. Außerhalb der Zeiten wird der Kanal nicht benachrichtigt; ist ein Alarm bei Beginn der
  Bereitschaft noch aktiv und unbestätigt, geht er dann raus.
- **Bestätigen** stoppt Erinnerungen und weitere Eskalationsstufen. Erinnerungen zählen je Kanal ab dessen letzter
  Meldung; die Entwarnung bekommen nur Kanäle, die über den Alarm benachrichtigt wurden.
- Administratoren sehen unter *Alarme* je Alarm, welche Kanäle benachrichtigt wurden (Uhrzeiten im Tooltip).

**Tagesübersicht** (je Kanal): einmal am Tag zur eingestellten Uhrzeit eine Nachricht mit allen offenen Alarmen der
Mandanten des Kanals – kritische Alarme, Warnungen und Hinweise, auch unterhalb der Mindest-Schwere des Kanals (z. B.
ausgelaufener Herstellersupport, verfügbare Updates). Bestätigte Alarme sind gekennzeichnet, Alarme in einem
Wartungsfenster fehlen, und an einem Tag ohne offene Alarme kommt nichts. Bewährt hat sich: ein E-Mail-Kanal ab
*kritisch* mit Tagesübersicht – Dringendes kommt sofort, alles andere einmal am Morgen.

Passwörter und Tokens werden verschlüsselt gespeichert (AES-256-GCM) und nie wieder angezeigt; beim Bearbeiten
das Feld leer lassen, um sie zu behalten. Ausnahme: Ändert sich, **wohin** sie gehen – SMTP-Server, Port oder
Verschlüsselung, ntfy-Server, Webhook-Adresse, Adresse oder System eines Ticketsystems –, müssen sie neu eingegeben werden (sonst schlägt das Speichern mit
„Das Ziel hat sich geändert“ fehl). Dasselbe gilt für die LDAP-Serveradresse (auch StartTLS und CA-Zertifikat), die
OIDC-Issuer-URL, Adresse, Collector oder Mandant eines Netzwerkgeräts, den Mandanten eines Agent-Profils mit
Verbindungsdaten sowie Ziel-Einstellungen (URL, Adresse, TLS-Prüfung), Collector oder Mandant einer
Erweiterungsinstanz. So kann eine gestohlene Admin-Sitzung gespeicherte Zugangsdaten nicht auf einen eigenen Server
umlenken.

### Ticketsysteme

Ein Kanal vom Typ **Ticketsystem** eröffnet je [Vorfall](using.md#vorfälle) ein Ticket in **Zammad** oder **GLPI**
– nicht je Alarm. Später hinzukommende Alarme des Vorfalls werden als Notiz (Zammad: Artikel, GLPI: Followup)
ergänzt, im selben Takt wie die gebündelten Updates der anderen Kanäle. Bei der Entwarnung wird das Ticket je nach
Einstellung **geschlossen**, bekommt eine **Notiz** oder bleibt unberührt. Kommt nach dem Schließen ein neuer Alarm
zum noch offenen Vorfall, wird das Ticket wieder geöffnet. Die Ticketnummer steht unter *Alarme* am Vorfall.

| System | Einstellungen |
|---|---|
| Zammad | Adresse (z. B. `https://helpdesk.example.org`), Zugriffstoken eines Benutzers mit dem Recht `ticket.agent`, Gruppe, Kunde (E-Mail-Adresse; Zammad legt ihn bei Bedarf an). Priorität aus der Schwere: Hinweis → 1 niedrig, Warnung → 2 normal, kritisch → 3 hoch. Schließen setzt den Status `closed`. |
| GLPI | Adresse des Ordners mit `apirest.php` (z. B. `https://helpdesk.example.org/glpi`; die REST-API muss unter *Einrichtung → Allgemein → API* eingeschaltet sein), Benutzer-Token des API-Benutzers, optional App-Token des API-Clients, Entität und Kategorie. Dringlichkeit und Priorität aus der Schwere (2/3/4). Schließen legt eine Lösung an und setzt den Status *Geschlossen*. |

- Voraussetzung ist die Bündelung zu Vorfällen (*Allgemein*); ist sie aus, bekommen Ticket-Kanäle nichts.
  Tagesübersicht gibt es für Ticket-Kanäle nicht; Mindest-Schwere, Mandant, Eskalation und Bereitschaftszeiten
  gelten wie bei jedem Kanal. Vorfälle nur aus Sicherheitsereignissen bekommen keine Entwarnung, ihr Ticket
  bleibt offen.
- **Test senden** eröffnet ein Testticket und schließt es sofort wieder – so sind Adresse, Token, Gruppe und Rechte
  in einem Schritt geprüft.
- Mehrere Ironwatch-Instanzen eröffnen je Vorfall nur ein Ticket. Ist das Ticketsystem nicht erreichbar, steht der
  Fehler am Kanal (*Letzte Zustellung*), und das Ticket wird nach 5 Minuten erneut eröffnet, solange der Vorfall
  offen und unbestätigt ist. Vorher sucht Ironwatch das Ticket des ersten Versuchs über eine Referenz (Zammad: Tag
  `ironwatch-…`, GLPI: externe ID) – ging nur die Antwort verloren, entsteht kein zweites Ticket. Ist der Vorfall
  inzwischen behoben, wird ein so gefundenes Ticket geschlossen; ohne Treffer wird nichts mehr eröffnet. Die Suche
  nach Tags braucht in Zammad Elasticsearch: **Ohne Elasticsearch kann Zammad bei verlorenen Antworten doppelte
  Tickets erzeugen.**
- Notizen und Entwarnungen, die eintreffen, während das Ticket noch eröffnet wird, warten und werden danach
  geschrieben; was das Ticketsystem ablehnt, wird alle 5 Minuten wiederholt, höchstens etwa eine Stunde lang.
  Schließen ist wiederholbar: Ein bereits geschlossenes Ticket bekommt keinen zweiten Artikel bzw. keine zweite
  Lösung. Ein geschlossenes Ticket gilt erst als
  wieder geöffnet, wenn das Ticketsystem das bestätigt hat.
- Ein Ticket gehört zu dem Ticketsystem, in dem es eröffnet wurde. Zeigt der Kanal danach auf eine andere Adresse
  oder ein anderes System, rührt Ironwatch das alte Ticket nicht mehr an; ein noch offener Vorfall bekommt im neuen
  System ein neues Ticket. Beim Wechsel zwischen Zammad und GLPI werden die gespeicherten Tokens verworfen.
- Tokens werden verschlüsselt gespeichert und erscheinen nie in Fehlermeldungen; ändert sich Adresse oder System,
  müssen sie neu eingegeben werden. Das Ticketsystem muss wie ein Webhook-Ziel erreichbar sein – Adressen der
  Ironwatch-Dienste selbst sind gesperrt, Weiterleitungen werden nicht verfolgt.
- **Jira, Freshdesk, Redmine & Co.** sind (noch) nicht eingebaut: Der Webhook-Kanal sendet ein festes JSON-Dokument
  ohne Vorlagen, kann also weder den Aufbau dieser APIs erzeugen noch die Ticket-ID aus der Antwort übernehmen. Eine
  Brücke (z. B. ein kleines Skript oder eine Automatisierung im Ticketsystem, die das Webhook-JSON annimmt) ist bis
  dahin der Weg.

### Push aufs Handy

*Einstellungen → Benachrichtigungen → Push aufs Handy (ntfy-App)* führt Schritt für Schritt durch die Einrichtung:

1. Die **ntfy**-App installieren (App Store, Google Play, F-Droid).
2. In der App einen Benutzer für diesen Server mit den dort angezeigten Zugangsdaten anlegen (das Anzeigen wird
   im Audit-Log protokolliert).
3. Das Thema auf demselben Server abonnieren.
4. Einen Kanal *Push (ntfy)* mit demselben Thema anlegen und **Test senden** klicken.

Der mitgelieferte Server lehnt anonyme Zugriffe ab. Für sofortige Zustellung auf iOS `NTFY_BASE_URL` und
`NTFY_UPSTREAM_BASE_URL` setzen (siehe [Installation](installation.md#konfiguration-deployenv)).

## Alarmregeln

*Einstellungen → Alarmregeln* – jede Regel lässt sich ein- und ausschalten und hat Schwere, Schwelle und
**Dauer** (wie lange ein Problem bestehen muss, bevor gemeldet wird; verhindert Fehlalarme bei kurzen Spitzen).

| Regel | Standard | Schwelle |
|---|---|---|
| System nicht erreichbar | kritisch | 5 Minuten ohne Daten |
| CPU-Auslastung hoch | Warnung | 90 % für 10 Min. |
| Arbeitsspeicher knapp | Warnung | 90 % für 10 Min. |
| Laufwerk fast voll | Warnung | 85 % für 5 Min. |
| Laufwerk kritisch voll | kritisch | 95 % für 2 Min. |
| Netzwerkgerät antwortet nicht | kritisch | für 3 Min. |
| Web-/Port-Check fehlgeschlagen | kritisch | für 2 Min. |
| Zertifikat läuft ab | Warnung | weniger als 21 Tage |
| Datenbank nicht erreichbar | kritisch | für 2 Min. |
| Container läuft nicht mehr | Warnung | für 2 Min. |
| Dienst läuft nicht ([Dienste](using.md#dienste)) | Warnung | für 5 Min. |
| Sicherheitsereignis (Security-Modul) | kritisch | Wazuh-Stufe ab 12 |
| Aktiv ausgenutzte Schwachstelle (Security-Modul, Threat Intelligence) | kritisch | CVE im CISA-KEV-Katalog |
| Ohne Herstellersupport (Security-Modul, Threat Intelligence) | Warnung | weniger als 30 Tage bis Support-Ende oder abgelaufen |
| Plattform-Komponente gestört | kritisch | für 2 Min. |
| Erweiterungs-Update verfügbar | Warnung | der Katalog bietet eine neuere Version eines installierten Pakets (einmal je Version) |
| Netzwerk-Schwachstelle | kritisch | ein Greenbone-Scan hat auf einem überwachten System eine hohe oder kritische Schwachstelle oder eine mit CVE im CISA-KEV-Katalog gefunden (einmal je System und Adresse) – siehe [Netzwerk-Schwachstellenscans](connecting.md#netzwerk-schwachstellenscans-greenbone--openvas) |
| Unbekanntes Gerät im Netzwerk | Warnung | die Netzwerk-Erkennung hat ein Gerät gefunden, das weder überwacht noch als bekannt oder ignoriert markiert ist (nur Collectoren mit eingeschaltetem Alarm, einmal je Gerät) – siehe [Netzwerk-Erkennung](connecting.md#netzwerk-erkennung) |
| CPU ungewöhnlich hoch ([Baselines](#baselines-ungewöhnlich-für-dieses-system)) | Warnung | 2-fach üblich und +20 Prozentpunkte, für 15 Min. |
| Arbeitsspeicher ungewöhnlich voll | Warnung | 1,5-fach üblich und +15 Prozentpunkte, für 30 Min. |
| Festplatten ungewöhnlich ausgelastet | Warnung | 2-fach üblich und +25 Prozentpunkte, für 15 Min. |
| Ungewöhnlich viel Netzwerkverkehr | Warnung | 3-fach üblich und +10 Mbit/s, für 15 Min. |
| Check ungewöhnlich langsam | Warnung | 3-fach üblich und +0,5 s, für 15 Min. |

Ein **Sicherheitsereignis** ist ein einzelnes Ereignis, kein Zustand: Der Alarm bleibt 10 Minuten offen und schließt
sich dann ohne Entwarnung (es wurde ja nichts behoben); ein neues Ereignis löst ihn erneut aus. **Aktiv ausgenutzte
Schwachstellen** und **Support-Ende** gelten erst als behoben, wenn sie 30 Minuten lang nicht mehr gemeldet werden –
Wazuh baut seine Schwachstellendaten regelmäßig neu auf, und eine kurze Lücke soll keine Entwarnung und keinen
erneuten Alarm auslösen.

### Baselines: ungewöhnlich für dieses System

Feste Schwellen sehen nicht, wenn ein Server, der sonst bei 5 % CPU läuft, plötzlich bei 60 % steht, und melden
den Datenbankserver, der jede Nacht beim Backup 95 % erreicht. Die **Baseline-Regeln** vergleichen deshalb jeden
Wert mit dem, was **für dieses System um diese Uhrzeit üblich** ist:

- **Üblicher Wert** = der höhere von zwei Werten: dem Median des Stundenmittels um dieselbe Uhrzeit an den
  letzten 7 Tagen und dem Stundenmittel um dieselbe Uhrzeit am **gleichen Wochentag der Vorwoche**. So lernt
  Ironwatch Tagesabläufe (Bürozeiten, nächtliche Backups) und Wochenabläufe (Vollsicherung am Samstag).
- **Alarm**, wenn der aktuelle Wert mindestens die **Schwelle mal** dem üblichen Wert erreicht **und** einen festen
  Mindestabstand darüber liegt (CPU +20, RAM +15, Festplatten +25 Prozentpunkte, Netzwerk +10 Mbit/s, Checks
  +0,5 s) – und das für die eingestellte **Dauer**. Der Mindestabstand verhindert Alarme bei fast untätigen
  Systemen (1 % → 3 % CPU ist dreifach, aber unwichtig).
- **Neue Systeme** werden erst bewertet, wenn sie mindestens eine Woche Verlauf haben (Vorwoche und mindestens 5
  der 7 Tage mit Daten).
- Gemessen werden: CPU- und RAM-Auslastung, Auslastung der am stärksten beschäftigten Festplatte (Anteil der Zeit
  mit laufendem I/O), Netzwerkdurchsatz beider Richtungen (ohne virtuelle Schnittstellen) und die Antwortzeit
  erfolgreicher Web-/Port-Checks (fehlgeschlagene meldet *Web-/Port-Check fehlgeschlagen*).
- Die Meldung nennt beide Werte, z. B. „srv-01: CPU ungewöhnlich hoch – 85 %, üblich um diese Zeit 20 %“.

Die Schwelle ist ein Faktor (1,2 bis 20). Wartungsfenster und Folgefehler-Unterdrückung gelten wie bei allen
Regeln. Sind die Regeln auf einem System zu empfindlich, Faktor oder Dauer erhöhen; die festen Schwellen (z. B.
*CPU-Auslastung hoch*) bleiben davon unberührt.

### Log-Regeln

Unter den eingebauten Regeln legen Administratoren eigene **Log-Regeln** an: eine Log-Suche (wie im
[Log-Explorer](using.md#log-explorer): Suchtext, Systeme, Quellen, Mandanten, Schweregrade), dazu *mindestens N
Treffer im Zeitraum* (1 Minute bis 24 Stunden) und eine Schwere. Beispiel: „failed password“, ab 5 Treffern in
5 Minuten → Warnung.

- Ironwatch zählt alle 30 Sekunden die Treffer **je System**; ab der Schwelle entsteht ein Alarm für dieses System, er
  schließt sich, sobald es im Zeitraum weniger Treffer sind. Je Regel und Durchlauf höchstens 50 Systeme.
- Die Benachrichtigung enthält die **letzten drei passenden Zeilen**; in der Alarmliste stehen sie im Tooltip.
- **Mit aktuellen Logs testen** zeigt vor dem Speichern die Treffer je System im gewählten Zeitraum und ob die Regel
  dort alarmieren würde.
- Schneller Weg: im Log-Explorer suchen und **Als Alarmregel** wählen – Suchtext und Filter werden übernommen.
- Eine Regel ohne jeden Filter wird abgelehnt (sie würde jeden Log-Eintrag zählen). Löschen schließt die offenen
  Alarme der Regel.

## Log-Verarbeitung

*Einstellungen → Log-Verarbeitung* – Regeln, die Agenten und Collectoren auf jede Logzeile anwenden, **bevor sie
sie senden**. Personenbezogene Daten verlassen den Server also gar nicht erst (DSGVO). Änderungen erreichen die
Agenten innerhalb einer Minute und gelten für neue Zeilen; bereits gespeicherte Zeilen bleiben, wie sie sind.

**Maskieren** ersetzt Daten in der Zeile:

| Was | Beispiel | wird zu |
|---|---|---|
| E-Mail-Adressen | `login by anna@example.com` | `login by <email>` |
| IPv4- / IPv6-Adressen | `from 192.168.1.20` | `from <ip>` |
| IBAN | `DE89 3704 0044 0532 0130 00` | `<iban>` |
| Passwörter, Tokens, API-Schlüssel | `password=geheim`, `Authorization: Bearer eyJ…` | `password=<secret>`, `Bearer <secret>` |
| Eigenes Muster (regulärer Ausdruck) | `Kunde-(\d+)` auf `Kunde-4711` | `Kunde-<masked>` |

Beim eigenen Muster markieren Klammern den Teil, der ersetzt wird; ohne Klammern der ganze Treffer.
Statt eines Platzhalters kann ein **Pseudonym** eingesetzt werden, z. B. `<email:3f9a1c0b7d2e>`: Derselbe Wert
ergibt immer dasselbe Pseudonym, man kann also weiter nach „allen Zeilen dieses Benutzers“ suchen, ohne die Adresse zu
sehen. Die Pseudonyme sind mit einem geheimen Schlüssel der Installation gebildet (SHA-256) und lassen sich nicht
über eine Liste bekannter Adressen zurückrechnen, solange der Schlüssel geheim bleibt. Passwörter und Tokens werden
immer durch einen Platzhalter ersetzt.

**Felder herauslösen** macht Teile der Zeile zu eigenen Feldern, nach denen sich im
[Log-Explorer](using.md#log-explorer) suchen und filtern lässt (`duration_ms:>500`, `status:500`):

- **Regulärer Ausdruck** – benannte Gruppen werden Felder, z. B. `took (?P<duration_ms>\d+)ms`.
- **Schlüssel=Wert (logfmt)** – für Zeilen wie `status=200 path=/login`; Felder kommagetrennt, mit
  `feld=schlüssel`, wenn der Schlüssel anders heißt.
- **JSON-Zeilen** brauchen keine Regel: Sie werden beim Speichern automatisch in Felder zerlegt (verschachtelte
  Schlüssel als `a.b`).

**Gilt für:** Mandanten, Systeme und Quellen (Journal, Logdateien, Windows-Ereignisse, Docker-Container, Syslog);
leer bedeutet alle. Maskieren läuft immer vor dem Herauslösen von Feldern – Felder enthalten nie die ursprünglichen
Daten.

**Testen** zeigt vor dem Speichern das Ergebnis vorher/nachher und die Felder: auf eingefügten Beispielzeilen oder,
wenn das Feld leer bleibt, auf den letzten 10 Zeilen aus dem Geltungsbereich (diese haben die aktiven Regeln schon
durchlaufen).

Nicht erfasst werden die Logs der Ironwatch-Plattform selbst (Mandant `platform`) und die Ereignisse von Wazuh,
die der Wazuh-Agent getrennt überträgt. Ältere Agenten verarbeiten die Regeln ebenfalls – es muss nichts neu
installiert werden.

## Statusseiten

*Einstellungen → Statusseiten* – öffentliche Statusseiten je Mandant, **aus**, bis sie eingeschaltet werden. Eine
Seite listet **Dienste** unter öffentlichen Namen; jeder Dienst steht für ein oder mehrere Systeme, Netzwerkgeräte
oder Prüfungen des Mandanten (z. B. *Onlineshop* = zwei Webserver und eine HTTP-Prüfung). Ein Dienst aus mehreren
Objekten gilt als *Ausfall*, wenn alle ausgefallen sind, und als *Teilausfall*, wenn einige es sind. Ein
ausgefallener Dienst, Container, eine Datenbank oder ein Proxy-Backend, eine VM ohne Heartbeat oder viele
fehlschlagende Webanfragen machen ihn *beeinträchtigt*, ein Wartungsfenster *Wartung*. Andere Alarme (Schwachstellen,
Zertifikate, Festplatten, Ressourcen, Logs …) ändern den Zustand nicht und erscheinen nicht auf der Seite; dasselbe gilt
für die Zustände im Kundenportal.

Die Seite zeigt den Gesamtzustand, die offenen Vorfälle, die einen Dienst betreffen, mit ihrer
[öffentlichen Meldung](using.md#öffentliche-meldungen-für-kunden) (sonst ein neutraler Standardtext), laufende und
geplante Wartung (nächste 30 Tage, ohne Grund) und die Verfügbarkeit pro Tag der letzten 30, 60 oder 90 Tage
(gerechnet wie die [Berichte](using.md#berichte--sla)). Ein optionaler Text und ein Logo (SVG, PNG oder WebP, max.
512 KB) stehen unter dem Titel. Hostnamen, Adressen, Prüfziele, Alarmtexte, Messwerte und der Mandant selbst
erscheinen nie auf der Seite – nur die öffentlichen Namen und ihre Zustände. *Vorschau* zeigt die Seite, wie
Besucher sie sehen, auch solange sie aus ist.

- **Adresse:** `https://<ironwatch>/status/<adresse>` (mit Pfad-Präfix: `https://example.org/ironwatch/status/…`),
  vom Gateway ohne Anmeldung ausgeliefert. Ohne eigene Wahl ist die Adresse zufällig und nicht zu erraten (128 Bit);
  stattdessen lässt sich eine lesbare setzen (`a-z`, `0-9`, `-`). **Neue Adresse** ersetzt sie sofort, z. B. wenn
  sie versehentlich weitergegeben wurde. Suchmaschinen werden gebeten, die Seiten nicht aufzunehmen.
- **Last:** eine Seite wird höchstens alle 30 Sekunden berechnet und darf so lange von Browsern und Proxys
  zwischengespeichert werden; jede Client-Adresse darf die Statusseiten 120-mal pro Minute abrufen.
- Unbekannte, ausgeschaltete und gelöschte Seiten sehen für Besucher gleich aus (*nicht gefunden*).

## Erscheinungsbild (White-Label)

*Einstellungen → Erscheinungsbild* – **Produktname** und **Logo** genügen; das Logo dient auch als Favicon.
Optional: Firmenname, Logo für den Dunkelmodus, Favicon, Primär- und Akzentfarbe, Standardsprache, Links zu
Impressum, Datenschutz und Support. Logos: SVG, PNG oder WebP, max. 512 KB. Änderungen wirken sofort, auch auf
der Anmeldeseite; ein Produktname ist nirgends fest eingebaut.

## Integrationen

*Einstellungen → Integrationen → Wazuh* – Integration ein-/ausschalten, Dashboard-Adresse eintragen, falls es
unter einer anderen Adresse veröffentlicht ist, und **Zugangsdaten anzeigen** für das Wazuh-Dashboard (wird im
Audit-Log protokolliert). Wazuh-Agenten werden zusammen mit dem Ironwatch-Agenten installiert, sofern nicht abgeschaltet;
das dafür nötige Registrierungspasswort setzen die Installationsbefehle auf Knopfdruck ein (ebenfalls im Audit-Log,
siehe [Systeme anbinden](connecting.md#registrierungspasswort-security-modul)).

*Einstellungen → Integrationen → Threat Intelligence* (Standard: an) – Ironwatch lädt kurz nach dem Start und dann
täglich den [KEV-Katalog der CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) und die
[EPSS-Werte von FIRST](https://www.first.org/epss/), um die Schwachstellen zu ordnen, sowie die Daten des
[Debian Security Trackers](https://security-tracker.debian.org/tracker/) für die genaueren Fix-Angaben bei Debian und die
Lebenszyklusdaten von [endoflife.date](https://endoflife.date) für das Support-Ende. Heruntergeladen werden
immer die vollständigen öffentlichen Listen; welche CVEs Ihre Systeme haben, verlässt Ironwatch nicht. Die Seite zeigt
Stand, Anzahl und den letzten Fehler; nach Fehlern wird stündlich neu versucht.

Ohne Internetzugang: Spiegeln Sie die Dateien intern und tragen Sie die Adressen in die `.env` ein –
`IRONWATCH_KEV_URL` (JSON, Standard
`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`) und `IRONWATCH_EPSS_URL`
(CSV, gzip, Standard `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`) sowie
`IRONWATCH_DEBIAN_TRACKER_URL` (JSON, Standard `https://security-tracker.debian.org/tracker/data/json`) und
`IRONWATCH_EOL_URL` (JSON, Standard `https://endoflife.date/api/v1/products/full`).

**Geräte-Firmware (NVD):** Mit *Geräte-Firmware mit der NVD abgleichen* (Standard: an, gleiche Seite) vergleicht
Ironwatch das Firmware-Inventar der Erweiterungspakete mit der [NVD-CVE-API](https://nvd.nist.gov/developers/vulnerabilities).
Anders als die Listen oben bietet die NVD keinen vollständigen Download: Ironwatch fragt jedes benötigte Produkt nur
mit seinem Namen ab (z. B. `cpe:2.3:o:dell:idrac9_firmware`) – nie mit Versionen, Gerätenamen oder Adressen – und
vergleicht die Versionen lokal. Antworten werden in der Datenbank gehalten und täglich erneuert, fehlgeschlagene
Abrufe stündlich wiederholt; sind die Daten eines Produkts älter als 3 Tage, kennzeichnet die Seite *Sicherheit* seine
Geräte mit veralteten Daten; ohne API-Schlüssel sendet Ironwatch höchstens alle 7 Sekunden eine Anfrage (die NVD
erlaubt 5 in 30 s). Optional in `.env`: `IRONWATCH_NVD_API_KEY` (kostenloser Schlüssel der NVD, eine Anfrage pro
Sekunde) und `IRONWATCH_NVD_URL` (ein Spiegel, der dieselben Anfragen beantwortet, Standard
`https://services.nvd.nist.gov/rest/json/cves/2.0`). Ohne Zugang zur NVD und ohne Spiegel bleiben die Geräte *nicht
bewertet*.

## Audit-Log

*Einstellungen → Audit-Log* – die letzten 200 Anmeldungen und Konfigurationsänderungen mit Benutzer, Objekt und IP-Adresse.

## Weiter

[Betrieb →](operations.md)
