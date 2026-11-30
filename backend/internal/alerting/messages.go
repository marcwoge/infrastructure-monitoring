// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
)

// texts holds the notification wording per language (UI texts live in the web app).
var texts = map[string]map[string]string{
	"de": {
		"critical": "KRITISCH", "warning": "WARNUNG", "info": "INFO", "resolved": "BEHOBEN",
		KindHostDown:          "%[1]s ist nicht erreichbar",
		KindCPUHigh:           "%[1]s: CPU-Auslastung %[2]s",
		KindMemoryHigh:        "%[1]s: Arbeitsspeicher zu %[2]s belegt",
		KindDiskFull:          "%[1]s: Laufwerk %[3]s zu %[2]s belegt",
		KindDiskCritical:      "%[1]s: Laufwerk %[3]s zu %[2]s belegt",
		KindPlatformComponent: "Plattform-Komponente %[3]s gestört",
		KindDeviceDown:        "Gerät %[1]s antwortet nicht",
		KindCheckFailed:       "Prüfung „%[3]s“ fehlgeschlagen",
		KindCertExpiry:        "Zertifikat von „%[3]s“ läuft in %[2]s ab",
		KindDatabaseDown:      "%[1]s: Datenbank %[3]s nicht erreichbar",
		KindContainerDown:     "%[1]s: Container %[3]s läuft nicht mehr",
		KindServiceDown:       "%[1]s: Dienst %[3]s läuft nicht",
		KindWebErrors:         "%[1]s: %[2]s der Webserver-Anfragen enden mit Serverfehler (5xx)",
		KindRedisMemory:       "%[1]s: Redis %[3]s nutzt %[2]s von maxmemory",
		KindRedisPersist:      "%[1]s: Redis %[3]s kann nicht auf die Platte schreiben (RDB/AOF)",
		KindProxyBackendDown:  "%[1]s: Backend %[3]s des Reverse Proxys hat keinen verfügbaren Server",
		KindProxyServerDown:   "%[1]s: Server %[3]s hinter dem Reverse Proxy ist nicht verfügbar",
		KindDiskSMART:         "%[1]s: Festplatte %[3]s meldet SMART-Fehler – baldiger Ausfall möglich, bitte tauschen",
		KindDiskSectors:       "%[1]s: Festplatte %[3]s hat neue defekte Sektoren",
		KindDiskWear:          "%[1]s: SSD %[3]s ist zu %[2]s abgenutzt",
		KindDiskTemperature:   "%[1]s: Festplatte %[3]s ist %[2]s warm",
		KindRAIDDegraded:      "%[1]s: RAID/Pool %[3]s ist beeinträchtigt (keine volle Redundanz)",
		KindRAIDRebuild:       "%[1]s: RAID/Pool %[3]s wird neu aufgebaut",
		KindADReplication:     "%[1]s: Active-Directory-Replikation von %[3]s schlägt fehl (%[2]s Fehlversuche in Folge)",
		KindDHCPScopeFull:     "%[1]s: DHCP-Bereich %[3]s ist zu %[2]s belegt",
		KindADSysvol:          "%[1]s: Domänencontroller gibt SYSVOL/NETLOGON nicht frei – Gruppenrichtlinien und Anmeldeskripte fehlen",
		KindDHCPFailover:      "%[1]s: DHCP-Failover %[3]s ist nicht im Normalzustand",
		KindRoleQuery:         "%[1]s: Abfrage der Serverrolle %[3]s schlägt fehl – ihre Alarme können nicht auslösen",
		KindHyperVReplication: "%[1]s: Hyper-V-Replikation der VM %[3]s ist kritisch",
		KindVMHeartbeat:       "%[1]s: VM %[3]s antwortet nicht mehr (Heartbeat verloren)",
		KindHyperVCheckpoint:  "%[1]s: VM %[3]s hat einen Prüfpunkt von vor %[2]s",
		KindSecurityEvent:     "%[1]s: Sicherheitsereignis „%[3]s“ (Wazuh-Stufe %[2]s)",
		KindVulnExploited:     "%[1]s: aktiv ausgenutzte Schwachstelle %[3]s (CISA KEV) – bitte aktualisieren",
		KindImageVuln:         "%[1]s: Container-Image %[3]s hat %[2]s kritische oder aktiv ausgenutzte Schwachstelle(n) – bitte neu bauen oder aktualisieren",
		KindFirmwareVuln:      "%[1]s: Firmware von %[3]s hat %[2]s kritische oder aktiv ausgenutzte Schwachstelle(n) – bitte aktualisieren",
		KindSoftwareEOL:       "%[1]s: Herstellersupport für %[3]s endet in %[2]s",
		"eolEnded":            "%[1]s: Herstellersupport für %[3]s ist beendet",
		KindUnknownDevice:     "%[1]s: unbekanntes Gerät %[3]s im Netzwerk",
		KindNetworkVuln:       "%[1]s: Netzwerkscan (Greenbone) meldet %[2]s hohe, kritische oder aktiv ausgenutzte Schwachstelle(n) auf %[3]s – bitte beheben",
		KindExtensionUpdate:   "Erweiterung %[1]s: Version %[3]s ist im Katalog verfügbar",
		"days":                "%.0f Tagen",
		"noData":              "Seit %s keine Daten mehr.",
		"value":               "Aktueller Wert: %s (Schwelle: %s)",
		"tenant":              "Mandant: %s",
		"site":                "Standort: %s",
		"since":               "Beginn: %s",
		"duration":            "Dauer: %s",
		"resolvedBody":        "Das Problem besteht nicht mehr.",
		"escalated":           "Eskalation: seit %s nicht bestätigt.",
		"log":                 "%[1]s: %[2]s Treffer für Logregel „%[3]s“",
		"samples":             "Letzte Treffer:",
		"testTitle":           "Testnachricht von %s",
		"testBody":            "Dieser Kanal ist korrekt eingerichtet.",
		"digestTitle":         "%s: Tagesübersicht – %s",
		"digestCount":         "%d kritisch, %d Warnungen, %d Hinweise",
		"digestIntro":         "Offene Alarme am %s:",
		"digestAcked":         "bestätigt",
		"digestCause":         "Folgefehler von %s",
		"digestMore":          "… und %d weitere",
		"incidentMore":        "%s (+%d weitere)",
		"incidentUpdate":      "Vorfall %s: %d weitere Alarme",
		"incidentUpdate1":     "Vorfall %s: 1 weiterer Alarm",
		"incidentIntro":       "%d Alarme mit vermutlich gleicher Ursache:",
		"incidentNew":         "Neu hinzugekommen:",
		"incidentOpen":        "Außerdem offen:",
		"incidentStill":       "Weiterhin offen:",
		"incidentReminder":    "Vorfall %s: %d Alarme weiterhin offen",
		"incidentResolved":    "Vorfall %s: alle %d Alarme behoben",
		"incidentDone":        "Alle Alarme dieses Vorfalls sind behoben.",
		"siteOf":              "Standort %s",
		"min":                 "%d Min.", "hour": "%d Std.", "day": "%d Tg.",
		"timeFormat": "02.01.2006 15:04 MST",

		// baseline rules (%[4]s: the usual value at this time)
		KindCPUUnusual:          "%[1]s: CPU ungewöhnlich hoch – %[2]s, üblich um diese Zeit %[4]s",
		KindMemoryUnusual:       "%[1]s: Arbeitsspeicher ungewöhnlich voll – %[2]s, üblich um diese Zeit %[4]s",
		KindDiskIOUnusual:       "%[1]s: Festplatten ungewöhnlich ausgelastet – %[2]s, üblich um diese Zeit %[4]s",
		KindNetworkUnusual:      "%[1]s: ungewöhnlich viel Netzwerkverkehr – %[2]s, üblich um diese Zeit %[4]s",
		KindCheckLatencyUnusual: "Prüfung „%[3]s“ ungewöhnlich langsam – %[2]s, üblich um diese Zeit %[4]s",
		"baselineValue":         "Aktueller Wert: %s, üblich um diese Zeit: %s (Schwelle: %s des Üblichen)",
		"factor":                "%g-fache",
	},
	"en": {
		"critical": "CRITICAL", "warning": "WARNING", "info": "INFO", "resolved": "RESOLVED",
		KindHostDown:          "%[1]s is unreachable",
		KindCPUHigh:           "%[1]s: CPU usage %[2]s",
		KindMemoryHigh:        "%[1]s: memory %[2]s used",
		KindDiskFull:          "%[1]s: disk %[3]s %[2]s full",
		KindDiskCritical:      "%[1]s: disk %[3]s %[2]s full",
		KindPlatformComponent: "Platform component %[3]s degraded",
		KindDeviceDown:        "Device %[1]s is not responding",
		KindCheckFailed:       "Check “%[3]s” failed",
		KindCertExpiry:        "Certificate of “%[3]s” expires in %[2]s",
		KindDatabaseDown:      "%[1]s: database %[3]s unreachable",
		KindContainerDown:     "%[1]s: container %[3]s is no longer running",
		KindServiceDown:       "%[1]s: service %[3]s is not running",
		KindWebErrors:         "%[1]s: %[2]s of the web server requests fail with a server error (5xx)",
		KindRedisMemory:       "%[1]s: Redis %[3]s uses %[2]s of maxmemory",
		KindRedisPersist:      "%[1]s: Redis %[3]s cannot write to disk (RDB/AOF)",
		KindProxyBackendDown:  "%[1]s: reverse proxy backend %[3]s has no available server",
		KindProxyServerDown:   "%[1]s: server %[3]s behind the reverse proxy is unavailable",
		KindDiskSMART:         "%[1]s: disk %[3]s reports SMART errors – it may fail soon, please replace it",
		KindDiskSectors:       "%[1]s: disk %[3]s has new bad sectors",
		KindDiskWear:          "%[1]s: SSD %[3]s is %[2]s worn",
		KindDiskTemperature:   "%[1]s: disk %[3]s is at %[2]s",
		KindRAIDDegraded:      "%[1]s: RAID/pool %[3]s is degraded (no full redundancy)",
		KindRAIDRebuild:       "%[1]s: RAID/pool %[3]s is being rebuilt",
		KindADReplication:     "%[1]s: Active Directory replication from %[3]s fails (%[2]s failures in a row)",
		KindDHCPScopeFull:     "%[1]s: DHCP scope %[3]s is %[2]s in use",
		KindADSysvol:          "%[1]s: domain controller does not share SYSVOL/NETLOGON – group policies and logon scripts are missing",
		KindDHCPFailover:      "%[1]s: DHCP failover %[3]s is not in its normal state",
		KindRoleQuery:         "%[1]s: query of server role %[3]s fails – its alerts cannot fire",
		KindHyperVReplication: "%[1]s: Hyper-V replication of VM %[3]s is critical",
		KindVMHeartbeat:       "%[1]s: VM %[3]s no longer responds (heartbeat lost)",
		KindHyperVCheckpoint:  "%[1]s: VM %[3]s has a checkpoint from %[2]s ago",
		KindSecurityEvent:     "%[1]s: security event “%[3]s” (Wazuh level %[2]s)",
		KindVulnExploited:     "%[1]s: actively exploited vulnerability %[3]s (CISA KEV) – please update",
		KindImageVuln:         "%[1]s: container image %[3]s has %[2]s critical or actively exploited vulnerabilities – please rebuild or update",
		KindFirmwareVuln:      "%[1]s: firmware of %[3]s has %[2]s critical or actively exploited vulnerabilities – please update",
		KindSoftwareEOL:       "%[1]s: vendor support for %[3]s ends in %[2]s",
		"eolEnded":            "%[1]s: vendor support for %[3]s has ended",
		KindUnknownDevice:     "%[1]s: unknown device %[3]s in the network",
		KindNetworkVuln:       "%[1]s: network scan (Greenbone) reports %[2]s high, critical or actively exploited vulnerabilities on %[3]s – please remediate",
		KindExtensionUpdate:   "Extension %[1]s: version %[3]s is available in the catalog",
		"days":                "%.0f days",
		"noData":              "No data for %s.",
		"value":               "Current value: %s (threshold: %s)",
		"tenant":              "Tenant: %s",
		"site":                "Site: %s",
		"since":               "Started: %s",
		"duration":            "Duration: %s",
		"resolvedBody":        "The problem is gone.",
		"escalated":           "Escalation: not acknowledged for %s.",
		"log":                 "%[1]s: %[2]s matches for log rule “%[3]s”",
		"samples":             "Latest matches:",
		"testTitle":           "Test message from %s",
		"testBody":            "This channel is set up correctly.",
		"digestTitle":         "%s: daily summary – %s",
		"digestCount":         "%d critical, %d warnings, %d hints",
		"digestIntro":         "Open alerts on %s:",
		"digestAcked":         "acknowledged",
		"digestCause":         "follow-on fault of %s",
		"digestMore":          "… and %d more",
		"incidentMore":        "%s (+%d more)",
		"incidentUpdate":      "Incident %s: %d more alerts",
		"incidentUpdate1":     "Incident %s: 1 more alert",
		"incidentIntro":       "%d alerts with probably the same cause:",
		"incidentNew":         "New:",
		"incidentOpen":        "Also open:",
		"incidentStill":       "Still open:",
		"incidentReminder":    "Incident %s: %d alerts still open",
		"incidentResolved":    "Incident %s: all %d alerts resolved",
		"incidentDone":        "All alerts of this incident are resolved.",
		"siteOf":              "site %s",
		"min":                 "%d min", "hour": "%d h", "day": "%d d",
		"timeFormat": "2006-01-02 15:04 MST",

		// baseline rules (%[4]s: the usual value at this time)
		KindCPUUnusual:          "%[1]s: unusually high CPU – %[2]s, usually %[4]s at this time",
		KindMemoryUnusual:       "%[1]s: unusually high memory use – %[2]s, usually %[4]s at this time",
		KindDiskIOUnusual:       "%[1]s: disks unusually busy – %[2]s, usually %[4]s at this time",
		KindNetworkUnusual:      "%[1]s: unusually high network traffic – %[2]s, usually %[4]s at this time",
		KindCheckLatencyUnusual: "Check “%[3]s” unusually slow – %[2]s, usually %[4]s at this time",
		"baselineValue":         "Current value: %s, usually at this time: %s (threshold: %s the usual)",
		"factor":                "%g times",
	},
}

func lang(locale string) map[string]string {
	if t, ok := texts[locale]; ok {
		return t
	}
	return texts["de"]
}

// componentNames are product-neutral names of the platform components.
var componentNames = map[string]string{"victoriametrics": "Metrics", "victorialogs": "Logs", "wazuh": "Security (Wazuh)", "watchdog": "Watchdog"}

// extHeadline fills the message template of an extension rule.
func extHeadline(r ExtRule, locale, host, subject, value string) string {
	pick := func(m map[string]string) string {
		if s := m[locale]; s != "" {
			return s
		}
		if s := m["en"]; s != "" {
			return s
		}
		for _, s := range m {
			return s
		}
		return ""
	}
	tpl := pick(r.Message)
	if tpl == "" {
		tpl = "{host}: " + pick(r.Name)
		if value != "" {
			tpl += " ({value})"
		}
	}
	return strings.TrimSpace(strings.NewReplacer("{host}", host, "{subject}", subject, "{value}", value).Replace(tpl))
}

// formatMeasure formats a measured value of a baseline rule in the rule's unit.
func formatMeasure(unit string, v float64) string {
	switch unit {
	case "%":
		return fmt.Sprintf("%.0f %%", v)
	case "s":
		if v < 1 {
			return fmt.Sprintf("%.0f ms", v*1000)
		}
		return fmt.Sprintf("%.1f s", v)
	case "bit/s":
		for _, u := range []struct {
			div  float64
			name string
		}{{1e9, "Gbit/s"}, {1e6, "Mbit/s"}, {1e3, "kbit/s"}} {
			if v >= u.div {
				return fmt.Sprintf("%.1f %s", v/u.div, u.name)
			}
		}
		return fmt.Sprintf("%.0f bit/s", v)
	}
	return fmt.Sprintf("%g", v)
}

// formatValue formats the current value of an alert (baseline rules: in the measured unit, not the threshold's).
func formatValue(t map[string]string, kind string, v float64) string {
	if br, ok := BaselineRuleOf(kind); ok {
		return formatMeasure(br.Unit, v)
	}
	return formatThreshold(t, kind, v)
}

// formatThreshold formats a rule's threshold.
func formatThreshold(t map[string]string, kind string, v float64) string {
	switch Unit(kind) {
	case UnitFactor:
		return fmt.Sprintf(t["factor"], v)
	case "%":
		return fmt.Sprintf("%.0f %%", v)
	case "min":
		return fmt.Sprintf("%.0f min", v)
	case "level", UnitCount:
		return fmt.Sprintf("%.0f", v)
	case "d":
		return fmt.Sprintf(t["days"], v)
	case "":
		return fmt.Sprintf("%g", v)
	}
	return fmt.Sprintf("%g %s", v, Unit(kind)) // units of extension rules (e.g. "dB")
}

func formatDuration(t map[string]string, d time.Duration) string {
	m := int(d.Round(time.Minute).Minutes())
	switch {
	case m < 60:
		return fmt.Sprintf(t["min"], max(m, 1))
	case m < 24*60:
		s := fmt.Sprintf(t["hour"], m/60)
		if m%60 > 0 {
			s += " " + fmt.Sprintf(t["min"], m%60)
		}
		return s
	default:
		s := fmt.Sprintf(t["day"], m/(24*60))
		if h := (m % (24 * 60)) / 60; h > 0 {
			s += " " + fmt.Sprintf(t["hour"], h)
		}
		return s
	}
}

// Render builds the localized notification for an alert.
func Render(locale string, a store.Alert, status notify.Status, product, baseURL string, loc *time.Location, now time.Time) notify.Message {
	t := lang(locale)
	value := ""
	if a.Value != nil {
		value = formatValue(t, a.RuleKind, *a.Value)
	}
	subject := a.Subject
	if a.RuleKind == KindPlatformComponent {
		if n, ok := componentNames[subject]; ok {
			subject = n
		}
	}
	headline := headlineOf(locale, a, subject, value)

	label := t[a.Severity]
	if status == notify.StatusResolved {
		label = t["resolved"]
	}
	var body []string
	switch {
	case status == notify.StatusResolved:
		body = append(body, t["resolvedBody"])
		end := now
		if a.ResolvedAt != nil {
			end = *a.ResolvedAt
		}
		body = append(body, fmt.Sprintf(t["duration"], formatDuration(t, end.Sub(a.StartedAt))))
	case a.RuleKind == KindHostDown && a.Value != nil:
		body = append(body, fmt.Sprintf(t["noData"], formatDuration(t, time.Duration(*a.Value*float64(time.Minute)))))
	case a.Value != nil && a.Threshold != nil && a.Baseline != nil && IsBaselineKind(a.RuleKind):
		body = append(body, fmt.Sprintf(t["baselineValue"], value, formatValue(t, a.RuleKind, *a.Baseline),
			formatThreshold(t, a.RuleKind, *a.Threshold)))
	case a.Value != nil && a.Threshold != nil && Unit(a.RuleKind) != "":
		body = append(body, fmt.Sprintf(t["value"], value, formatThreshold(t, a.RuleKind, *a.Threshold)))
	}
	if a.Tenant != "" && a.Tenant != PlatformTenant {
		body = append(body, fmt.Sprintf(t["tenant"], a.Tenant))
	}
	if a.Site != "" {
		body = append(body, fmt.Sprintf(t["site"], a.Site))
	}
	body = append(body, fmt.Sprintf(t["since"], a.StartedAt.In(loc).Format(t["timeFormat"])))
	if a.Details != "" && status == notify.StatusFiring {
		body = append(body, "", t["samples"], a.Details)
	}

	m := notify.Message{
		Status: status, Severity: notify.Severity(a.Severity), Product: product,
		Title: "[" + label + "] " + headline, Body: strings.Join(body, "\n"),
	}
	if baseURL != "" {
		m.Link = strings.TrimRight(baseURL, "/") + "/#/alerts"
	}
	return m
}

// headlineOf is the one-line summary of an alert ("srv-01: CPU usage 97 %").
func headlineOf(locale string, a store.Alert, subject, value string) string {
	t := lang(locale)
	if ext, isExt := ExtensionRule(a.RuleKind); isExt {
		return extHeadline(ext, locale, a.Host, subject, value)
	}
	tpl, ok := t[a.RuleKind]
	switch {
	case IsLogRule(a.RuleKind):
		tpl, ok = t["log"], true
	case a.RuleKind == KindSoftwareEOL && a.Value != nil && *a.Value <= 0:
		tpl = t["eolEnded"]
	}
	if !ok {
		tpl = a.RuleKind + " %[1]s %[3]s"
	}
	if !strings.Contains(tpl, "%[4]s") {
		return strings.TrimSpace(fmt.Sprintf(tpl, a.Host, value, subject))
	}
	baseline := "?"
	if a.Baseline != nil {
		baseline = formatValue(t, a.RuleKind, *a.Baseline)
	}
	return strings.TrimSpace(fmt.Sprintf(tpl, a.Host, value, subject, baseline))
}

// escalationLine notes in a message that the alert was not acknowledged for d.
func escalationLine(locale string, d time.Duration) string {
	t := lang(locale)
	return fmt.Sprintf(t["escalated"], formatDuration(t, d))
}

// alertLine is the one-line summary of an alert in a list ("- [CRITICAL] srv-01: CPU usage 97 %").
func alertLine(locale string, a store.Alert) string {
	t := lang(locale)
	value := ""
	if a.Value != nil {
		value = formatValue(t, a.RuleKind, *a.Value)
	}
	subject := a.Subject
	if n, ok := componentNames[subject]; ok && a.RuleKind == KindPlatformComponent {
		subject = n
	}
	label := t[a.Severity]
	if a.Status == "resolved" {
		label = t["resolved"]
	}
	line := "- [" + label + "] " + headlineOf(locale, a, subject, value)
	if a.AckedAt != nil && a.Status != "resolved" {
		line += " (" + t["digestAcked"] + ")"
	}
	if a.CausedBy != nil && a.Status != "resolved" {
		_, host, _ := strings.Cut(*a.CausedBy, "/")
		line += " (" + fmt.Sprintf(t["digestCause"], host) + ")"
	}
	return line
}

// incidentPlace names where an incident happens: its system, or its site if several systems are affected.
func incidentPlace(locale string, alerts []store.Alert) string {
	host, site := "", ""
	for _, a := range alerts {
		if site == "" {
			site = a.Site
		}
		switch {
		case a.Host == "":
		case host == "":
			host = a.Host
		case !strings.EqualFold(host, a.Host):
			if site != "" {
				return fmt.Sprintf(lang(locale)["siteOf"], site)
			}
			return host
		}
	}
	if host == "" && site != "" {
		return fmt.Sprintf(lang(locale)["siteOf"], site)
	}
	return host
}

// topSeverity is the most severe severity of the alerts.
func topSeverity(alerts []store.Alert) notify.Severity {
	top := notify.SeverityInfo
	for _, a := range alerts {
		if notify.Severity(a.Severity).Rank() > top.Rank() {
			top = notify.Severity(a.Severity)
		}
	}
	return top
}

// RenderIncident builds one message for several alerts of an incident: send are the alerts notified now (the first
// to fire first), others further open alerts of the incident, members all its alerts (also resolved ones), known
// the alerts the channel was told about before. The first message is titled after the first alert (the likely
// cause), an update after the number of alerts that joined (or, if it only repeats known alerts, as a reminder).
func RenderIncident(locale string, send, others, members []store.Alert, known map[int64]bool, product, baseURL string, loc *time.Location, now time.Time) notify.Message {
	t := lang(locale)
	all := append(slices.Clone(send), others...)
	top := topSeverity(send)
	place := incidentPlace(locale, append(slices.Clone(members), all...))
	update := len(known) > 0
	var fresh, again []store.Alert
	for _, a := range send {
		if known[a.ID] {
			again = append(again, a)
		} else {
			fresh = append(fresh, a)
		}
	}
	var title string
	switch {
	case update && len(fresh) == 0:
		title = fmt.Sprintf(t["incidentReminder"], place, len(all))
	case update && len(fresh) == 1:
		title = fmt.Sprintf(t["incidentUpdate1"], place)
	case update:
		title = fmt.Sprintf(t["incidentUpdate"], place, len(fresh))
	default:
		first := send[0]
		value := ""
		if first.Value != nil {
			value = formatValue(t, first.RuleKind, *first.Value)
		}
		subject := first.Subject
		if n, ok := componentNames[subject]; ok && first.RuleKind == KindPlatformComponent {
			subject = n
		}
		title = headlineOf(locale, first, subject, value)
		if more := len(all) - 1; more > 0 {
			title = fmt.Sprintf(t["incidentMore"], title, more)
		}
	}
	var body []string
	if update {
		if len(fresh) > 0 {
			body = append(body, t["incidentNew"])
			body = append(body, listLines(locale, fresh)...)
		}
		if rest := append(slices.Clone(again), others...); len(rest) > 0 {
			if len(body) > 0 {
				body = append(body, "")
			}
			body = append(body, t["incidentStill"])
			body = append(body, listLines(locale, rest)...)
		}
	} else {
		body = append(body, fmt.Sprintf(t["incidentIntro"], len(all)))
		body = append(body, listLines(locale, send)...)
		if len(others) > 0 {
			body = append(body, "", t["incidentOpen"])
			body = append(body, listLines(locale, others)...)
		}
	}
	body = append(body, "")
	if a := all[0]; a.Tenant != "" && a.Tenant != PlatformTenant {
		body = append(body, fmt.Sprintf(t["tenant"], a.Tenant))
	}
	if a := all[0]; a.Site != "" {
		body = append(body, fmt.Sprintf(t["site"], a.Site))
	}
	since := send[0].StartedAt
	for _, a := range all {
		if a.StartedAt.Before(since) {
			since = a.StartedAt
		}
	}
	body = append(body, fmt.Sprintf(t["since"], since.In(loc).Format(t["timeFormat"])))
	m := notify.Message{
		Status: notify.StatusFiring, Severity: top, Product: product,
		Title: "[" + t[string(top)] + "] " + title, Body: strings.Join(body, "\n"),
	}
	if baseURL != "" {
		m.Link = strings.TrimRight(baseURL, "/") + "/#/alerts"
	}
	return m
}

// RenderIncidentResolved builds the all-clear of an incident whose alerts are all resolved.
func RenderIncidentResolved(locale string, alerts []store.Alert, product, baseURL string, loc *time.Location, now time.Time) notify.Message {
	t := lang(locale)
	start, end := alerts[0].StartedAt, now
	var last *time.Time
	for _, a := range alerts {
		if a.StartedAt.Before(start) {
			start = a.StartedAt
		}
		if a.ResolvedAt != nil && (last == nil || a.ResolvedAt.After(*last)) {
			last = a.ResolvedAt
		}
	}
	if last != nil {
		end = *last
	}
	body := []string{t["incidentDone"], fmt.Sprintf(t["duration"], formatDuration(t, end.Sub(start))), ""}
	body = append(body, listLines(locale, alerts)...)
	m := notify.Message{
		Status: notify.StatusResolved, Severity: topSeverity(alerts), Product: product,
		Title: "[" + t["resolved"] + "] " + fmt.Sprintf(t["incidentResolved"], incidentPlace(locale, alerts), len(alerts)),
		Body:  strings.Join(body, "\n"),
	}
	if baseURL != "" {
		m.Link = strings.TrimRight(baseURL, "/") + "/#/alerts"
	}
	return m
}

// listLines lists alerts one per line, at most digestMax.
func listLines(locale string, alerts []store.Alert) []string {
	var out []string
	for i, a := range alerts {
		if i == digestMax {
			out = append(out, fmt.Sprintf(lang(locale)["digestMore"], len(alerts)-digestMax))
			break
		}
		out = append(out, alertLine(locale, a))
	}
	return out
}

// digestMax limits the alerts listed in one daily summary.
const digestMax = 50

// RenderDigest summarizes open alerts (most severe first) in one message.
func RenderDigest(locale string, alerts []store.Alert, product, baseURL string, loc *time.Location, now time.Time) notify.Message {
	t := lang(locale)
	count := map[string]int{}
	top := notify.SeverityInfo
	for _, a := range alerts {
		count[a.Severity]++
		if notify.Severity(a.Severity).Rank() > top.Rank() {
			top = notify.Severity(a.Severity)
		}
	}
	summary := fmt.Sprintf(t["digestCount"], count["critical"], count["warning"], count["info"])
	body := []string{fmt.Sprintf(t["digestIntro"], now.In(loc).Format(strings.Fields(t["timeFormat"])[0]))}
	for _, sev := range []string{"critical", "warning", "info"} {
		var lines []string
		for _, a := range alerts {
			if a.Severity != sev {
				continue
			}
			value := ""
			if a.Value != nil {
				value = formatValue(t, a.RuleKind, *a.Value)
			}
			subject := a.Subject
			if n, ok := componentNames[subject]; ok && a.RuleKind == KindPlatformComponent {
				subject = n
			}
			line := "- " + headlineOf(locale, a, subject, value)
			if a.AckedAt != nil {
				line += " (" + t["digestAcked"] + ")"
			}
			if a.CausedBy != nil {
				_, host, _ := strings.Cut(*a.CausedBy, "/")
				line += " (" + fmt.Sprintf(t["digestCause"], host) + ")"
			}
			lines = append(lines, line)
		}
		if len(lines) == 0 {
			continue
		}
		body = append(body, "", "["+t[sev]+"]")
		body = append(body, lines...)
	}
	m := notify.Message{
		Status: notify.StatusDigest, Severity: top, Product: product,
		Title: fmt.Sprintf(t["digestTitle"], product, summary), Body: strings.Join(body, "\n"),
	}
	if baseURL != "" {
		m.Link = strings.TrimRight(baseURL, "/") + "/#/alerts"
	}
	return m
}

// RenderTest builds the message for the "send test" button.
func RenderTest(locale, product, baseURL string) notify.Message {
	t := lang(locale)
	m := notify.Message{
		Status: notify.StatusTest, Severity: notify.SeverityInfo, Product: product,
		Title: fmt.Sprintf(t["testTitle"], product), Body: t["testBody"],
	}
	if baseURL != "" {
		m.Link = strings.TrimRight(baseURL, "/")
	}
	return m
}
