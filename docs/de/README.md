# Ironwatch-Handbuch

[English](../en/README.md)

0. **[Komplettaufbau Schritt für Schritt](full-setup.md)** – ein vollständiger Aufbau von der VM bis zur Abnahme:
   Reverse Proxy, Firewall, Wazuh, Agenten, Proxmox, Erweiterungen, Eskalation, Sicherung; kleine Hardware.
1. **[Installation](installation.md)** – Voraussetzungen, Stack installieren, erste Schritte, Ports, HTTPS,
   Konfiguration.
2. **[Systeme anbinden](connecting.md)** – Windows- und Linux-Server, Profile (Datenbanken, IIS, Logdateien),
   Standort-Collectoren, [Netzwerk-Erkennung](connecting.md#netzwerk-erkennung), [Greenbone-Scans](connecting.md#netzwerk-schwachstellenscans-greenbone--openvas), Netzwerkgeräte (SNMP, Syslog), Web-/Port-/Ping-Checks.
3. **[Bedienung](using.md)** – Übersicht, Detailseite pro System, Log-Explorer, Checks & Geräte, Alarme,
   [Topologiekarte](using.md#topologiekarte), Wartungsfenster,
   [Berichte & SLA](using.md#berichte--sla) (Verfügbarkeit je Mandant, PDF, monatlicher E-Mail-Versand).
4. **[Verwaltung](administration.md)** – Benutzer und Rollen, Zwei-Faktor-Anmeldung, Single Sign-on (OIDC), LDAP / Active Directory, Mandanten und Sichtbarkeit, Benachrichtigungen,
   Alarmregeln, Log-Verarbeitung (Maskierung, Felder), Erscheinungsbild (White-Label), Integrationen, Audit-Log.
5. **[Erweiterungen](extensions.md)** – Pakete installieren (FRITZ!Box, Elasticsearch, Kibana …), Dashboards
   und das Paketformat für eigene Erweiterungen.
6. **[Betrieb](operations.md)** – Updates, Sicherung und Wiederherstellung, Watchdog, Aufbewahrung, Fehlersuche.

## Begriffe

| Begriff | Bedeutung |
|---|---|
| **Mandant** | Ein Kunde oder Unternehmensteil. Jedes System, jede Logzeile und jeder Alarm gehört genau einem Mandanten. Ironwatchs eigene Komponenten erscheinen unter dem festen Mandanten `platform`. |
| **Agent** | Grafana Alloy auf einem Server; sammelt Metriken und Logs und schickt sie an Ironwatch. |
| **Agent-Token** | Geheimnis pro Mandant (`iw_…`), mit dem sich Agenten anmelden – entweder für Server oder für Standort-Collectoren. Es legt den Mandanten fest – ein Agent kann nicht in fremde Mandanten schreiben. |
| **Agent-Schlüssel** | Geheimnis pro System (`ik_…`), das es beim ersten Kontakt erhält. Es bindet den Namen des Systems an genau diese Installation – ein anderes System mit demselben Token kann dessen Konfiguration nicht abrufen. |
| **Standort** | Freier Name eines Orts (z. B. `hq`, `filiale-berlin`), zum Filtern und um Geräte und Checks einem Collector zuzuordnen. |
| **Collector** | Ein Agent, der Dinge im Netz abfragt: SNMP-Geräte, Syslog, Web-/Port-/Ping-Checks. Der Stack enthält einen **zentralen Collector**; weitere **Standort-Collectoren** laufen in Kundennetzen. |
| **Profil** | Zentrale Regel, was auf welchen Servern überwacht wird (z. B. „SQL Server auf allen Windows-Servern von Mandant X"). |
