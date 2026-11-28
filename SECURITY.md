# Security Policy

[Deutsch](#deutsch)

## Supported versions

Ironwatch is in early development. Security fixes are made on the `main` branch only; please always run the
latest version.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately instead:

- via GitHub: *Security → Report a vulnerability* (private vulnerability reporting), or
- by e-mail to [marc.woge@googlemail.com](mailto:marc.woge@googlemail.com).

Include the affected version or commit, steps to reproduce and the impact you expect. You will receive an
acknowledgement within 7 days. Once the problem is confirmed, we fix it as fast as possible and publish an
advisory together with the fix; reporters are credited unless they prefer otherwise.

## Scope

In scope: the Ironwatch core, web UI, gateway configuration, installers and the generated agent configuration
in this repository. Vulnerabilities in bundled third-party components (Grafana Alloy, VictoriaMetrics,
VictoriaLogs, Wazuh, ntfy, Caddy, PostgreSQL) should be reported to the respective projects; let us know if
Ironwatch's configuration makes them exploitable.

---

## Deutsch

**Unterstützte Versionen:** Ironwatch befindet sich in früher Entwicklung. Sicherheitskorrekturen erfolgen nur
im Branch `main`; bitte immer die aktuelle Version betreiben.

**Sicherheitslücken melden:** bitte **kein öffentliches Issue** anlegen, sondern vertraulich melden – über
GitHub (*Security → Report a vulnerability*) oder per E-Mail an
[marc.woge@googlemail.com](mailto:marc.woge@googlemail.com). Bitte betroffene Version bzw. Commit,
Schritte zum Nachvollziehen und die erwartete Auswirkung angeben. Eine Eingangsbestätigung erfolgt innerhalb
von 7 Tagen; bestätigte Lücken werden schnellstmöglich behoben und zusammen mit der Korrektur veröffentlicht.
