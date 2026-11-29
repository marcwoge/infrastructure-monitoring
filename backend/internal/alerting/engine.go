// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ironwatch/internal/store"
)

// Engine evaluates all rules periodically.
type Engine struct {
	st       *store.Store
	src      Source
	notifier *Notifier
	log      *slog.Logger
	now      func() time.Time
	lastRun  atomic.Int64 // unix nanoseconds of the last completed cycle

	maint     []store.MaintenanceWindow // windows of the current cycle
	incidents bool                      // alerts are grouped into incidents in the current cycle

	// skipLogged: when "rule skipped" was last logged per rule (a lasting error is logged every skipLogEvery)
	skipMu     sync.Mutex
	skipLogged map[string]time.Time
}

// skipLogEvery limits the "rule skipped" warning of a rule that keeps failing (the engine runs every 30 s).
const skipLogEvery = 10 * time.Minute

// logSkipped warns about a rule skipped because of an error, at most every skipLogEvery per rule.
func (e *Engine) logSkipped(kind string, err error, now time.Time) {
	e.skipMu.Lock()
	defer e.skipMu.Unlock()
	if e.skipLogged == nil {
		e.skipLogged = map[string]time.Time{}
	}
	if last, ok := e.skipLogged[kind]; ok && now.Sub(last) < skipLogEvery {
		return
	}
	e.skipLogged[kind] = now
	e.log.Warn("rule skipped", "rule", kind, "err", err)
}

// silenced reports whether a maintenance window covers the alert at t.
func (e *Engine) silenced(a store.Alert, t time.Time) bool {
	return store.InMaintenance(e.maint, a.Tenant, a.Site, a.Host, t)
}

// fire logs alerts that start firing during maintenance; notifications are sent by dispatch at the end of the cycle
// (for silenced alerts once the window ends, if the condition still holds).
func (e *Engine) fire(a store.Alert, now time.Time) {
	if e.silenced(a, now) {
		e.log.Info("alert in maintenance, not notified", "rule", a.RuleKind, "tenant", a.Tenant, "host", a.Host, "subject", a.Subject)
	}
}

// LastRun is when the engine last completed an evaluation cycle (zero before the first).
func (e *Engine) LastRun() time.Time {
	if n := e.lastRun.Load(); n > 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

func NewEngine(st *store.Store, src Source, n *Notifier, log *slog.Logger) *Engine {
	return &Engine{st: st, src: src, notifier: n, log: log, now: time.Now}
}

// Run evaluates every interval until ctx is cancelled.
func (e *Engine) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := e.Evaluate(ctx); err != nil && ctx.Err() == nil {
			e.log.Error("alert evaluation failed", "err", err)
		} else if err == nil {
			e.lastRun.Store(e.now().UnixNano())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Evaluate runs one evaluation cycle.
func (e *Engine) Evaluate(ctx context.Context) error {
	now := e.now().UTC()

	// keep the host registry in sync (a VictoriaMetrics outage only skips the update)
	if hosts, err := e.src.Hosts(ctx); err == nil {
		for _, h := range hosts {
			if err := e.st.UpsertHost(ctx, store.HostRecord{Tenant: h.Tenant, Host: h.Host, Site: h.Site, OS: h.OS, LastSeen: h.LastSeen}); err != nil {
				return err
			}
		}
	} else {
		e.log.Warn("host registry not updated", "err", err)
	}
	registry, err := e.st.ListHosts(ctx)
	if err != nil {
		return err
	}
	rules, err := e.st.ListRules(ctx)
	if err != nil {
		return err
	}
	logRules, err := e.st.ListLogRules(ctx)
	if err != nil {
		return err
	}
	serviceIgnores, err := e.st.ListServiceIgnores(ctx)
	if err != nil {
		return err
	}
	byKind := map[string]store.LogRule{}
	for _, l := range logRules {
		byKind[l.Kind()] = l
		rules = append(rules, store.Rule{Kind: l.Kind(), Enabled: l.Enabled, Severity: l.Severity, Threshold: float64(l.Threshold)})
	}
	openList, err := e.st.OpenAlerts(ctx)
	if err != nil {
		return err
	}
	windows, err := e.st.MaintenanceSince(ctx, now)
	if err != nil {
		return err
	}
	e.maint = windows
	settings := e.notifier.Settings(ctx)
	e.incidents = settings.Incidents
	open := map[string]store.Alert{}
	for _, a := range openList {
		open[a.Fingerprint] = a
	}

	for _, r := range rules {
		var viols []Violation
		if r.Enabled {
			if l, isLog := byKind[r.Kind]; isLog {
				viols, err = logViolations(ctx, e.src, l, registry, now)
			} else if r.Kind == KindServiceDown {
				viols, err = serviceViolations(ctx, e.src, serviceIgnores, registry)
			} else {
				viols, err = violations(ctx, e.src, r, registry, now)
			}
			if err != nil {
				// keep current state; resolving everything on a query error would cause false "resolved" mails
				e.logSkipped(r.Kind, err, now)
				continue
			}
		}
		seen := map[string]bool{}
		for _, v := range viols {
			fp := v.fingerprint(r.Kind)
			seen[fp] = true
			if err := e.handleViolation(ctx, r, v, fp, open[fp], now); err != nil {
				return err
			}
		}
		for fp, a := range open {
			if a.RuleKind != r.Kind || seen[fp] {
				continue
			}
			// scan results can be missing for a moment while Wazuh rebuilds them: resolve only after a while
			if r.Enabled && now.Sub(a.LastSeenAt) < ResolveDelay(r.Kind) {
				continue
			}
			if err := e.clear(ctx, a, now); err != nil {
				return err
			}
		}
	}
	// follow-on faults: a failed dependency must not keep the other alerts from being sent
	if err := e.updateCauses(ctx, registry, now); err != nil {
		e.log.Warn("follow-on faults not determined", "err", err)
	}
	if e.incidents {
		if err := e.updateIncidents(ctx, settings.IncidentWindow()); err != nil {
			e.log.Warn("incidents not updated", "err", err)
		}
	}
	if err := e.dispatch(ctx, now, settings.IncidentWindow()); err != nil {
		return err
	}
	if err := e.closeIncidents(ctx, now); err != nil {
		e.log.Warn("incidents not closed", "err", err)
	}
	return e.digest(ctx, now)
}

// digest sends the daily summary of the open alerts outside maintenance windows.
func (e *Engine) digest(ctx context.Context, now time.Time) error {
	openList, err := e.st.OpenAlerts(ctx)
	if err != nil {
		return err
	}
	var list []store.Alert
	for _, a := range openList {
		if !e.silenced(a, now) {
			list = append(list, a)
		}
	}
	e.notifier.Digest(ctx, list)
	return nil
}

func (e *Engine) handleViolation(ctx context.Context, r store.Rule, v Violation, fp string, a store.Alert, now time.Time) error {
	value := v.Value
	if a.ID != 0 {
		if err := e.st.UpdateAlertSeen(ctx, a.ID, &value, v.Baseline, v.Details, r.Severity, now); err != nil {
			return err
		}
		a.Value, a.Baseline, a.Details, a.Severity = &value, v.Baseline, v.Details, r.Severity
		if a.Status == "pending" && now.Sub(a.StartedAt) >= time.Duration(r.ForSeconds)*time.Second {
			if err := e.st.SetAlertFiring(ctx, a.ID, now); err != nil {
				return err
			}
			a.Status, a.FiringAt = "firing", &now
			e.fire(a, now)
		}
		return nil
	}

	threshold := r.Threshold
	a = store.Alert{
		Fingerprint: fp, RuleKind: r.Kind, Severity: r.Severity, Status: "pending",
		Tenant: v.Tenant, Site: v.Site, Host: v.Host, Subject: v.Subject,
		Value: &value, Threshold: &threshold, Baseline: v.Baseline, StartedAt: now, LastSeenAt: now, Details: v.Details,
	}
	if r.ForSeconds == 0 {
		a.Status, a.FiringAt = "firing", &now
	}
	id, err := e.st.InsertAlert(ctx, a)
	if errors.Is(err, store.ErrConflict) {
		return nil // inserted concurrently by another instance
	}
	if err != nil {
		return err
	}
	a.ID = id
	if a.Status == "firing" {
		e.fire(a, now)
	}
	return nil
}

// clear handles an alert whose condition no longer holds.
func (e *Engine) clear(ctx context.Context, a store.Alert, now time.Time) error {
	if a.Status == "pending" {
		return ignoreNotFound(e.st.DeleteAlert(ctx, a.ID))
	}
	if err := e.st.ResolveAlert(ctx, a.ID, now); err != nil {
		return ignoreNotFound(err)
	}
	// only alerts that were reported get a "resolved" message (not those silenced by maintenance), and not
	// events: a security event that left its time window has not been fixed; alerts of an incident are told per
	// channel by closeIncidents
	if a.LastNotifiedAt != nil && !IsEventKind(a.RuleKind) && a.IncidentID == nil {
		a.Status, a.ResolvedAt = "resolved", &now
		e.notifier.Resolved(ctx, a)
	}
	return nil
}

// dispatch notifies firing, unacknowledged alerts outside maintenance on every channel that is due: new alerts,
// repeats, escalation steps and alerts that fired during a maintenance window that has ended. Alerts of an incident
// are notified together (see DispatchIncident).
func (e *Engine) dispatch(ctx context.Context, now time.Time, window time.Duration) error {
	openList, err := e.st.OpenAlerts(ctx)
	if err != nil {
		return err
	}
	due := map[int64]bool{}
	var incidents []int64
	for _, a := range openList {
		if a.Status != "firing" || a.AckedAt != nil || e.silenced(a, now) || a.CausedBy != nil {
			continue
		}
		if e.incidents && a.IncidentID != nil {
			due[a.ID] = true
			if !slices.Contains(incidents, *a.IncidentID) {
				incidents = append(incidents, *a.IncidentID)
			}
			continue
		}
		e.notifier.Dispatch(ctx, a)
	}
	if len(incidents) == 0 {
		return nil
	}
	members, err := e.st.IncidentAlerts(ctx, incidents)
	if err != nil {
		return err
	}
	slices.Sort(incidents)
	for _, id := range incidents {
		e.notifier.DispatchIncident(ctx, members[id], due, window)
	}
	return nil
}

func ignoreNotFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}
