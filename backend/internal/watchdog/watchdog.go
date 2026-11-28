// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package watchdog detects a total outage of Ironwatch from the outside. The
// watchdog runs on another host (e.g. a small VPS), checks Ironwatch every
// interval and notifies through its own copy of the notification channels –
// so it still works when the Ironwatch host, its database or its alert engine
// is down. Ironwatch in turn raises an alert when the watchdog goes silent.
package watchdog

import (
	"encoding/json"
	"time"
)

// Config is what the watchdog fetches from Ironwatch (and caches locally).
type Config struct {
	Product         string    `json:"product"`
	BaseURL         string    `json:"baseUrl"` // link in messages
	Locale          string    `json:"locale"`
	Timezone        string    `json:"timezone"`
	IntervalSeconds int       `json:"intervalSeconds"`
	FailAfter       int       `json:"failAfter"`
	RepeatMinutes   int       `json:"repeatMinutes"`
	Channels        []Channel `json:"channels"`
	FetchedAt       time.Time `json:"fetchedAt"`
	// Maintenance are the global maintenance windows (updated with every status check).
	Maintenance []Window `json:"maintenance,omitempty"`
}

// Window is a global maintenance window: outages within it are not notified.
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Channel is a notification channel with its decrypted secret.
type Channel struct {
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Config json.RawMessage `json:"config"`
	Secret json.RawMessage `json:"secret,omitempty"`
}

// Status is Ironwatch's answer to the watchdog's check.
type Status struct {
	OK       bool      `json:"ok"`
	Problems []string  `json:"problems"` // problem codes, see problemText
	Database bool      `json:"database"`
	Engine   time.Time `json:"alertEngineLastRun"`
	Checked  time.Time `json:"checkedAt"`
	// Maintenance lists current and planned global maintenance windows (null if the database is unavailable).
	Maintenance []Window `json:"maintenance"`
}

// Problem codes reported in Status.Problems.
const (
	ProblemDatabase    = "database"
	ProblemAlertEngine = "alert_engine"
)

// EngineStaleAfter: an alert engine that has not completed a cycle for this long counts as stuck.
const EngineStaleAfter = 5 * time.Minute

// Defaults for the settings.
const (
	DefaultInterval  = 60
	DefaultFailAfter = 3
	DefaultRepeat    = 60
)
