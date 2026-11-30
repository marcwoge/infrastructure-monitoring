// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package posture

import (
	_ "embed"
	"fmt"
	"sync"

	"go.yaml.in/yaml/v3"
)

// Coverage tells which data sources were available for a score: without a source its findings are unknown,
// not absent.
type Coverage struct {
	Wazuh  bool `json:"wazuh"`  // security module: agents, vulnerabilities, software inventory, events
	SCA    bool `json:"sca"`    // configuration audits could be read
	KEV    bool `json:"kev"`    // CISA KEV catalogue loaded
	EPSS   bool `json:"epss"`   // EPSS scores loaded
	EOL    bool `json:"eol"`    // endoflife.date data loaded
	Images bool `json:"images"` // at least one system of the tenant scans its container images
}

// Signal states.
const (
	StatusOK         = "ok"          // data available, no findings
	StatusFindings   = "findings"    // data available, findings
	StatusNoData     = "no_data"     // Ironwatch could cover it, but the data source is not set up
	StatusNotCovered = "not_covered" // Ironwatch has no data about this control
)

// SignalState is the state of one signal for a tenant.
type SignalState struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Count  int    `json:"count"` // findings (or, for assets, systems)
}

// Control is one control of a framework with the state of its signals.
type Control struct {
	ID      string            `json:"id"`
	Title   map[string]string `json:"title"`
	Status  string            `json:"status"`
	Signals []SignalState     `json:"signals"`
}

// Framework is a security framework with its controls.
type Framework struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Controls []Control `json:"controls"`
}

//go:embed controls.yaml
var controlsYAML []byte

type mappingFile struct {
	Frameworks []struct {
		ID       string `yaml:"id"`
		Name     string `yaml:"name"`
		Controls []struct {
			ID      string            `yaml:"id"`
			Title   map[string]string `yaml:"title"`
			Signals []string          `yaml:"signals"`
		} `yaml:"controls"`
	} `yaml:"frameworks"`
}

// Signals lists the known signals.
var Signals = []string{"assets", "security_agents", "software", "lifecycle", "vulnerabilities", "exploited", "images",
	"config_audit", "security_events", "alert_handling"}

var (
	mappingOnce sync.Once
	mapping     mappingFile
	mappingErr  error
)

func loadMapping() (mappingFile, error) {
	mappingOnce.Do(func() {
		mappingErr = parseMapping(controlsYAML, &mapping)
	})
	return mapping, mappingErr
}

func parseMapping(b []byte, m *mappingFile) error {
	if err := yaml.Unmarshal(b, m); err != nil {
		return fmt.Errorf("controls.yaml: %w", err)
	}
	known := map[string]bool{}
	for _, s := range Signals {
		known[s] = true
	}
	for _, f := range m.Frameworks {
		if f.ID == "" || len(f.Controls) == 0 {
			return fmt.Errorf("controls.yaml: framework %q without id or controls", f.Name)
		}
		for _, c := range f.Controls {
			if c.ID == "" || c.Title["en"] == "" || c.Title["de"] == "" {
				return fmt.Errorf("controls.yaml: %s: control %q needs an id and titles (en, de)", f.ID, c.ID)
			}
			for _, s := range c.Signals {
				if !known[s] {
					return fmt.Errorf("controls.yaml: %s %s: unknown signal %q", f.ID, c.ID, s)
				}
			}
		}
	}
	return nil
}

// count sums the findings of categories over a tenant's systems.
func count(t Tenant, cats ...string) int {
	n := 0
	for _, d := range t.Deductions {
		for _, c := range cats {
			if d.Category == c {
				n += d.Count
			}
		}
	}
	return n
}

// EvaluateSignals derives the state of each signal from a tenant's score.
func EvaluateSignals(t Tenant, cov Coverage) map[string]SignalState {
	state := func(id string, available bool, findings int) SignalState {
		switch {
		case !available:
			return SignalState{ID: id, Status: StatusNoData}
		case findings > 0:
			return SignalState{ID: id, Status: StatusFindings, Count: findings}
		}
		return SignalState{ID: id, Status: StatusOK}
	}
	sca := false
	for _, s := range t.Systems {
		if len(s.SCA) > 0 {
			sca = true
		}
	}
	systems := len(t.Systems)
	out := map[string]SignalState{
		"assets":          {ID: "assets", Status: StatusOK, Count: systems},
		"security_agents": state("security_agents", cov.Wazuh, count(t, CatNoAgent, CatAgentInactive)),
		"software":        state("software", cov.Wazuh, 0),
		"lifecycle":       state("lifecycle", cov.Wazuh && cov.EOL, count(t, CatOSEOL, CatSoftwareEOL)),
		"vulnerabilities": state("vulnerabilities", cov.Wazuh, count(t, CatCritical, CatHigh)),
		"exploited":       state("exploited", (cov.Wazuh || cov.Images) && (cov.KEV || cov.EPSS), count(t, CatExploited, CatLikely, CatImageExploited)),
		"images":          state("images", cov.Images, count(t, CatImageExploited, CatImageCritical)),
		"config_audit":    state("config_audit", cov.Wazuh && cov.SCA && sca, count(t, CatConfig)),
		"security_events": state("security_events", cov.Wazuh, count(t, CatEventsCritical, CatEventsHigh)),
		"alert_handling":  state("alert_handling", true, count(t, CatAlerts)),
	}
	if systems == 0 {
		out["assets"] = SignalState{ID: "assets", Status: StatusNoData}
	}
	return out
}

// Compliance maps a tenant's signals to the controls of all frameworks in controls.yaml.
func Compliance(t Tenant, cov Coverage) ([]Framework, error) {
	m, err := loadMapping()
	if err != nil {
		return nil, err
	}
	sig := EvaluateSignals(t, cov)
	out := make([]Framework, 0, len(m.Frameworks))
	for _, f := range m.Frameworks {
		fw := Framework{ID: f.ID, Name: f.Name, Controls: make([]Control, 0, len(f.Controls))}
		for _, c := range f.Controls {
			ctl := Control{ID: c.ID, Title: c.Title, Signals: []SignalState{}, Status: StatusNotCovered}
			if len(c.Signals) > 0 {
				ctl.Status = StatusNoData
			}
			for _, id := range c.Signals {
				s := sig[id]
				ctl.Signals = append(ctl.Signals, s)
				switch {
				case s.Status == StatusFindings:
					ctl.Status = StatusFindings
				case s.Status == StatusOK && ctl.Status == StatusNoData:
					ctl.Status = StatusOK
				}
			}
			fw.Controls = append(fw.Controls, ctl)
		}
		out = append(out, fw)
	}
	return out, nil
}
