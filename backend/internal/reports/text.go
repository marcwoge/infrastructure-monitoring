// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package reports

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Locales supported by PDF and e-mail.
var Locales = []string{"de", "en"}

// ValidLocale reports whether reports can be rendered in l.
func ValidLocale(l string) bool { return l == "de" || l == "en" }

var texts = map[string]map[string]string{
	"de": {
		"title":          "Verfügbarkeitsbericht",
		"period":         "Zeitraum",
		"generated":      "Erstellt am %s",
		"availability":   "Verfügbarkeit",
		"slaTarget":      "SLA-Ziel",
		"slaMet":         "SLA erfüllt",
		"slaMissed":      "SLA verfehlt",
		"noData":         "keine Daten",
		"incidents":      "Störungen",
		"downtime":       "Ausfallzeit",
		"maintenance":    "Wartung",
		"objectsMissed":  "%d von %d Objekten unter dem Ziel",
		"daily":          "Verfügbarkeit pro Tag",
		"systems":        "Systeme",
		"devices":        "Netzwerkgeräte",
		"checks":         "Prüfungen",
		"name":           "Name",
		"site":           "Standort",
		"sla":            "SLA",
		"met":            "erfüllt",
		"missed":         "verfehlt",
		"start":          "Beginn",
		"end":            "Ende",
		"duration":       "Dauer",
		"counted":        "angerechnet",
		"object":         "Objekt",
		"kind":           "Art",
		"ongoing":        "andauernd",
		"inMaintenance":  "in Wartung",
		"scope":          "Bereich",
		"reason":         "Grund",
		"wholeTenant":    "gesamter Mandant",
		"none":           "Keine Einträge im Zeitraum.",
		"page":           "Seite %d",
		"kind.system":    "System",
		"kind.device":    "Gerät",
		"kind.check":     "Prüfung",
		"method":         "Verfügbarkeit = (überwachte Zeit − Wartung − Ausfallzeit) / (überwachte Zeit − Wartung). Ausfälle während einer Wartung zählen nicht.",
		"mailSubject":    "%s – Verfügbarkeitsbericht %s",
		"mailIntro":      "im Anhang finden Sie den Verfügbarkeitsbericht für %s im Zeitraum %s.",
		"mailGreeting":   "Guten Tag,",
		"mailSummary":    "Verfügbarkeit: %s (SLA-Ziel %s) – %s",
		"mailIncidents":  "Störungen: %d, Ausfallzeit: %s, Wartung: %s",
		"mailFooter":     "Diese Nachricht wurde automatisch von %s erstellt.",
		"durationZero":   "0 min",
		"durationDays":   "%d T",
		"durationHours":  "%d h",
		"durationMinute": "%d min",
	},
	"en": {
		"title":          "Availability report",
		"period":         "Period",
		"generated":      "Generated on %s",
		"availability":   "Availability",
		"slaTarget":      "SLA target",
		"slaMet":         "SLA met",
		"slaMissed":      "SLA missed",
		"noData":         "no data",
		"incidents":      "Incidents",
		"downtime":       "Downtime",
		"maintenance":    "Maintenance",
		"objectsMissed":  "%d of %d objects below target",
		"daily":          "Availability per day",
		"systems":        "Systems",
		"devices":        "Network devices",
		"checks":         "Checks",
		"name":           "Name",
		"site":           "Site",
		"sla":            "SLA",
		"met":            "met",
		"missed":         "missed",
		"start":          "Start",
		"end":            "End",
		"duration":       "Duration",
		"counted":        "counted",
		"object":         "Object",
		"kind":           "Kind",
		"ongoing":        "ongoing",
		"inMaintenance":  "in maintenance",
		"scope":          "Scope",
		"reason":         "Reason",
		"wholeTenant":    "whole tenant",
		"none":           "No entries in this period.",
		"page":           "Page %d",
		"kind.system":    "System",
		"kind.device":    "Device",
		"kind.check":     "Check",
		"method":         "Availability = (monitored time − maintenance − downtime) / (monitored time − maintenance). Outages during maintenance do not count.",
		"mailSubject":    "%s – availability report %s",
		"mailIntro":      "attached is the availability report for %s for the period %s.",
		"mailGreeting":   "Hello,",
		"mailSummary":    "Availability: %s (SLA target %s) – %s",
		"mailIncidents":  "Incidents: %d, downtime: %s, maintenance: %s",
		"mailFooter":     "This message was generated automatically by %s.",
		"durationZero":   "0 min",
		"durationDays":   "%d d",
		"durationHours":  "%d h",
		"durationMinute": "%d min",
	},
}

func tr(locale, key string) string {
	if m, ok := texts[locale]; ok {
		if s, ok := m[key]; ok {
			return s
		}
	}
	return texts["en"][key]
}

// FormatPercent formats an availability with three decimals (truncated, so 99.9996 % is not shown as 100 %).
func FormatPercent(locale string, v *float64) string {
	if v == nil {
		return "–"
	}
	f := math.Floor(*v*1000) / 1000
	s := strconv.FormatFloat(f, 'f', 3, 64)
	if locale == "de" {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s + " %"
}

// formatTarget formats an SLA target without superfluous zeros.
func formatTarget(locale string, v float64) string {
	s := strconv.FormatFloat(v, 'f', -1, 64)
	if locale == "de" {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s + " %"
}

// FormatDuration formats seconds as "2 d 3 h", "4 h 12 min" or "7 min".
func FormatDuration(locale string, sec int64) string {
	if sec < 60 {
		if sec <= 0 {
			return tr(locale, "durationZero")
		}
		return "< 1 min"
	}
	m := sec / 60
	d, h, mi := m/1440, (m%1440)/60, m%60
	var parts []string
	if d > 0 {
		parts = append(parts, fmt.Sprintf(tr(locale, "durationDays"), d))
	}
	if h > 0 {
		parts = append(parts, fmt.Sprintf(tr(locale, "durationHours"), h))
	}
	if mi > 0 && d == 0 {
		parts = append(parts, fmt.Sprintf(tr(locale, "durationMinute"), mi))
	}
	return strings.Join(parts, " ")
}

func formatTime(locale string, t time.Time, loc *time.Location) string {
	if locale == "de" {
		return t.In(loc).Format("02.01.2006 15:04")
	}
	return t.In(loc).Format("2006-01-02 15:04")
}

func formatDate(locale string, t time.Time, loc *time.Location) string {
	if locale == "de" {
		return t.In(loc).Format("02.01.2006")
	}
	return t.In(loc).Format("2006-01-02")
}

// FormatPeriod formats [from, to) with an inclusive end date.
func FormatPeriod(locale string, from, to time.Time, loc *time.Location) string {
	return formatDate(locale, from, loc) + " – " + formatDate(locale, to.Add(-time.Second), loc)
}

var monthNames = map[string][]string{
	"de": {"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"},
	"en": {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"},
}

// MonthName formats the month of t ("Oktober 2026").
func MonthName(locale string, t time.Time) string {
	names, ok := monthNames[locale]
	if !ok {
		names = monthNames["en"]
	}
	return names[t.Month()-1] + " " + strconv.Itoa(t.Year())
}
