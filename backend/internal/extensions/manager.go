// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
	"ironwatch/internal/vault"
)

const (
	tick        = 5 * time.Second
	parallelism = 8
)

// Installed is a parsed, installed package.
type Installed struct {
	store.ExtensionRecord
	Manifest *Manifest `json:"manifest"`
	// Error is set when a stored manifest no longer parses (e.g. after a format change).
	Error string `json:"error,omitempty"`
}

// Manager keeps the installed packages in memory and polls their instances.
type Manager struct {
	st        *store.Store
	vault     *vault.Vault
	log       *slog.Logger
	importURL string
	http      *http.Client
	// importUser/importPassword: basic auth for VictoriaMetrics (empty = none)
	importUser, importPassword string
	// dial opens the connections of package requests run by the core (nil = unrestricted)
	dial DialFunc

	mu        sync.RWMutex
	installed map[string]*Installed
	next      map[int64]time.Time
	running   map[int64]bool

	// test jobs for site collectors: queued per collector, answered by id
	jobMu   sync.Mutex
	jobs    map[string][]*Job
	waiting map[string]*Job

	// device inventory (see inventory.go)
	inv       inventoryCache
	invNotify InventoryNotify
}

// NewManager creates a manager writing samples to VictoriaMetrics' Prometheus import endpoint.
func NewManager(st *store.Store, v *vault.Vault, log *slog.Logger, victoriaMetricsURL string) *Manager {
	return &Manager{
		st: st, vault: v, log: log,
		importURL: strings.TrimRight(victoriaMetricsURL, "/") + "/api/v1/import/prometheus",
		http:      &http.Client{Timeout: 15 * time.Second},
		installed: map[string]*Installed{},
		next:      map[int64]time.Time{},
		running:   map[int64]bool{},
		jobs:      map[string][]*Job{},
		waiting:   map[string]*Job{},
	}
}

// SetDialer makes central polls and connection tests connect through dial (the core's network guard).
func (m *Manager) SetDialer(dial DialFunc) { m.dial = dial }

// SetImportAuth sets the basic auth credentials for VictoriaMetrics.
func (m *Manager) SetImportAuth(user, password string) {
	m.importUser, m.importPassword = user, password
}

// Reload reads the installed packages and publishes their alert rules.
func (m *Manager) Reload(ctx context.Context) error {
	recs, err := m.st.ListExtensions(ctx)
	if err != nil {
		return err
	}
	inst := map[string]*Installed{}
	rules := map[string]alerting.ExtRule{}
	for _, r := range recs {
		i := &Installed{ExtensionRecord: r}
		man, err := Parse([]byte(r.Manifest))
		if err != nil {
			i.Error = err.Error()
			m.log.Warn("extension manifest invalid", "extension", r.ID, "err", err)
		}
		i.Manifest = man
		inst[r.ID] = i
		if man == nil || !r.Enabled || man.Device == nil {
			continue
		}
		for _, a := range man.Device.Alerts {
			rules[RuleKind(man.ID, a.ID)] = alerting.ExtRule{
				Query: a.Query, Subject: a.Subject, Above: a.Condition == "above", Unit: a.Unit,
				Name: a.Name, Message: a.Message,
			}
		}
	}
	m.mu.Lock()
	m.installed = inst
	m.mu.Unlock()
	alerting.SetExtensionRules(rules)
	return nil
}

// List returns all installed packages sorted by id.
func (m *Manager) List() []*Installed {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Installed, 0, len(m.installed))
	for _, i := range m.installed {
		out = append(out, i)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out
}

// Get returns an installed package.
func (m *Manager) Get(id string) (*Installed, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	i, ok := m.installed[id]
	return i, ok
}

// Active returns the manifest of an enabled, valid package.
func (m *Manager) Active(id string) (*Manifest, bool) {
	i, ok := m.Get(id)
	if !ok || !i.Enabled || i.Manifest == nil {
		return nil, false
	}
	return i.Manifest, true
}

// DefaultRules returns the alert rule defaults of a manifest for the store.
func DefaultRules(man *Manifest) []store.Rule {
	if man.Device == nil {
		return nil
	}
	out := make([]store.Rule, 0, len(man.Device.Alerts))
	for _, a := range man.Device.Alerts {
		out = append(out, store.Rule{
			Kind: RuleKind(man.ID, a.ID), Enabled: !a.Disabled, Severity: a.Severity,
			Threshold: a.Threshold, ForSeconds: int(time.Duration(a.For).Seconds()),
		})
	}
	return out
}

// Values decrypts the settings of an instance and applies manifest defaults.
func (m *Manager) Values(man *Manifest, i store.ExtensionInstance) (Values, error) {
	v := Values{"name": i.Name, "site": i.Site}
	if man.Device != nil {
		for _, s := range man.Device.Settings {
			v[s.Key] = s.Default
		}
	}
	for k, val := range i.Settings {
		v[k] = val
	}
	if len(i.Secret) > 0 {
		secret := map[string]string{}
		if err := m.vault.OpenRow(store.TableExtensions, i.ID, i.Secret, &secret); err != nil {
			return nil, fmt.Errorf("decrypt settings: %w", err)
		}
		for k, val := range secret {
			v[k] = val
		}
	}
	return v, nil
}

// Run polls all enabled instances at their package's interval until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	sem := make(chan struct{}, parallelism)
	for {
		instances, err := m.st.ListExtensionInstances(ctx)
		if err != nil && ctx.Err() == nil {
			m.log.Warn("extension instances not loaded", "err", err)
		}
		now := time.Now()
		for _, inst := range instances {
			man, ok := m.Active(inst.ExtensionID)
			// instances assigned to a site collector are polled there (see remote.go)
			if !ok || !inst.Enabled || man.Device == nil || inst.Collector != "" {
				continue
			}
			m.mu.Lock()
			due := !m.running[inst.ID] && !now.Before(m.next[inst.ID])
			if due {
				m.running[inst.ID] = true
				m.next[inst.ID] = now.Add(time.Duration(man.Device.Collect.Interval))
			}
			m.mu.Unlock()
			if !due {
				continue
			}
			sem <- struct{}{}
			go func() {
				defer func() {
					<-sem
					m.mu.Lock()
					delete(m.running, inst.ID)
					m.mu.Unlock()
				}()
				m.poll(ctx, man, inst)
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) poll(ctx context.Context, man *Manifest, inst store.ExtensionInstance) {
	res, err := m.Test(WithInstance(ctx, inst.ID), man, inst)
	m.Record(ctx, man, inst, res, err)
}

// Record stores the outcome of one poll: samples to VictoriaMetrics, status to the database.
func (m *Manager) Record(ctx context.Context, man *Manifest, inst store.ExtensionInstance, res Result, err error) {
	var msg *string
	if err != nil {
		s := err.Error()
		msg = &s
	} else if !res.Up {
		s := firstError(res)
		msg = &s
	}
	if err == nil {
		if werr := m.write(ctx, man, inst, res); werr != nil {
			m.log.Warn("extension samples not written", "extension", man.ID, "instance", inst.Name, "err", werr)
		}
		m.recordInventory(ctx, man, inst, res)
	}
	if err := m.st.RecordExtensionRun(ctx, inst.ID, time.Now(), err == nil && res.Up, msg); err != nil && ctx.Err() == nil {
		m.log.Warn("extension run not recorded", "err", err)
	}
}

// Test collects once without writing (used by the scheduler and the "Test" button).
func (m *Manager) Test(ctx context.Context, man *Manifest, inst store.ExtensionInstance) (Result, error) {
	if man.Device == nil {
		return Result{}, fmt.Errorf("extension %s has no device definition", man.ID)
	}
	v, err := m.Values(man, inst)
	if err != nil {
		return Result{}, err
	}
	return PollWith(ctx, man.Device, v, m.dial), nil
}

func firstError(res Result) string {
	for _, r := range res.Requests {
		if r.Error != "" && !r.Optional {
			return r.ID + ": " + r.Error
		}
	}
	return "collection failed"
}

// write sends the samples plus "up" in Prometheus text format to VictoriaMetrics.
func (m *Manager) write(ctx context.Context, man *Manifest, inst store.ExtensionInstance, res Result) error {
	base := map[string]string{
		"tenant": inst.TenantSlug, "site": inst.Site, "host": inst.Name,
		"os": man.Device.OSLabel(), "extension": man.ID, "job": "extension",
	}
	var b bytes.Buffer
	up := 0.0
	if res.Up {
		up = 1
	}
	writeSample(&b, Sample{Name: "up", Value: up}, base)
	writeSample(&b, Sample{Name: "ironwatch_extension_duration_seconds", Value: res.Duration.Seconds()}, base)
	// the host registry counts the device as seen until its next poll (upstream.HostsQuery)
	writeSample(&b, Sample{Name: "ironwatch_extension_interval_seconds", Value: time.Duration(man.Device.Collect.Interval).Seconds()}, base)
	for _, s := range res.Samples {
		writeSample(&b, s, base)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.importURL, &b)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	if m.importUser != "" {
		req.SetBasicAuth(m.importUser, m.importPassword)
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("VictoriaMetrics import: HTTP %d", resp.StatusCode)
	}
	return nil
}

// labelEscaper escapes label values as required by the Prometheus text format.
var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// labelNamePattern is the Prometheus label name syntax (bounded length).
var labelNamePattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)

// writeSample appends one line in Prometheus text format. Names and label keys are written
// unquoted, so they are checked here: results of site collectors arrive over the network, and
// a name containing a line break and "up{tenant=…}" would otherwise add series for another tenant.
// Invalid samples and label keys are dropped.
func writeSample(b *bytes.Buffer, s Sample, base map[string]string) {
	if !metricPattern.MatchString(s.Name) {
		return
	}
	labels := map[string]string{}
	for k, v := range s.Labels {
		if !reservedLabels[k] && labelNamePattern.MatchString(k) && !strings.HasPrefix(k, "__") {
			labels[k] = v
		}
	}
	for k, v := range base {
		labels[k] = v
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b.WriteString(s.Name)
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteString(`="`)
		b.WriteString(labelEscaper.Replace(labels[k]))
		b.WriteByte('"')
	}
	b.WriteString("} ")
	b.WriteString(strconv.FormatFloat(s.Value, 'g', -1, 64))
	b.WriteByte('\n')
}
