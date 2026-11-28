// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

func TestBaseline(t *testing.T) {
	nan := math.NaN()
	for _, c := range []struct {
		name string
		days map[int]float64
		want float64
		ok   bool
	}{
		{"median of a week", map[int]float64{1: 20, 2: 22, 3: 18, 4: 21, 5: 19, 6: 5, 7: 20}, 20, true},
		// a backup every week at this time: the same weekday last week counts even if the median is low
		{"weekly peak", map[int]float64{1: 10, 2: 10, 3: 10, 4: 10, 5: 10, 6: 10, 7: 80}, 80, true},
		// 6 days with data: the median of 10…60 is 35, last week (60) is higher
		{"even number of days", map[int]float64{1: 10, 2: 20, 3: 30, 4: 40, 5: 50, 7: 60}, 60, true},
		{"even number of days, low last week", map[int]float64{1: 10, 2: 20, 3: 30, 4: 40, 5: 50, 7: 5}, 25, true},
		{"new system without last week", map[int]float64{1: 10, 2: 10, 3: 10, 4: 10, 5: 10, 6: 10}, 0, false},
		{"gaps", map[int]float64{1: 10, 2: nan, 3: nan, 4: nan, 5: 10, 6: 10, 7: 10}, 0, false},
		{"empty", nil, 0, false},
	} {
		got, ok := Baseline(c.days)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: got %v %v, want %v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestUnusual(t *testing.T) {
	for _, c := range []struct {
		value, baseline, factor, minDelta float64
		want                              bool
	}{
		{85, 20, 2, 20, true},
		{39, 20, 2, 20, false}, // below twice the usual
		{3, 1, 2, 20, false},   // three times, but only 2 points: an idle host stays quiet
		{60, 45, 1.2, 20, false},
		{70, 45, 1.2, 20, true},
		{0.6, 0.05, 3, 0.5, true},
		{0.5, 0.05, 3, 0.5, false},
	} {
		if got := Unusual(c.value, c.baseline, c.factor, c.minDelta); got != c.want {
			t.Errorf("Unusual(%v, %v, %v, %v) = %v", c.value, c.baseline, c.factor, c.minDelta, got)
		}
	}
}

func TestBaselineQuery(t *testing.T) {
	q := BaselineQuery("up")
	for _, want := range []string{
		`label_set(avg_over_time((up)[1h:5m] offset 23h30m), "ago", "1")`,
		`label_set(avg_over_time((up)[1h:5m] offset 47h30m), "ago", "2")`,
		`label_set(avg_over_time((up)[1h:5m] offset 167h30m), "ago", "7")`,
	} {
		if !strings.Contains(q, want) {
			t.Errorf("missing %s in\n%s", want, q)
		}
	}
	if n := strings.Count(q, "label_set("); n != baselineDays {
		t.Errorf("%d windows", n)
	}
	for kind := range baselineRules {
		if Unit(kind) != UnitFactor {
			t.Errorf("%s: unit %q", kind, Unit(kind))
		}
		for _, loc := range []string{"de", "en"} {
			if _, ok := texts[loc][kind]; !ok {
				t.Errorf("%s: no %s text", kind, loc)
			}
		}
	}
}

// history builds the baseline query result: the same value on each past day for one system.
func history(labels map[string]string, perDay map[int]float64) []upstream.Sample {
	var out []upstream.Sample
	for d, v := range perDay {
		l := map[string]string{"ago": string(rune('0' + d))}
		for k, x := range labels {
			l[k] = x
		}
		out = append(out, upstream.Sample{Labels: l, Value: v})
	}
	return out
}

func week(v float64) map[int]float64 {
	return map[int]float64{1: v, 2: v, 3: v, 4: v, 5: v, 6: v, 7: v}
}

func TestBaselineViolations(t *testing.T) {
	old := map[string]string{"tenant": "acme", "site": "hq", "host": "old"}
	young := map[string]string{"tenant": "acme", "site": "hq", "host": "young"}
	calm := map[string]string{"tenant": "acme", "site": "hq", "host": "calm"}
	src := &fakeSource{
		cpu: []upstream.Sample{{Labels: old, Value: 85}, {Labels: young, Value: 95}, {Labels: calm, Value: 30}},
		results: map[string][]upstream.Sample{
			BaselineQuery(CPUQuery): append(append(history(old, week(20)),
				history(young, map[int]float64{1: 5, 2: 5})...), // two days of history only
				history(calm, week(20))...),
		},
	}
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	rule := store.Rule{Kind: KindCPUUnusual, Threshold: 2}
	v, err := violations(context.Background(), src, rule, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 1 || v[0].Host != "old" || v[0].Value != 85 || v[0].Baseline == nil || *v[0].Baseline != 20 {
		t.Fatalf("%+v", v)
	}

	// the baseline is cached: a failing history query within the refresh interval does not matter
	src.results[BaselineQuery(CPUQuery)] = nil
	if v, _ := violations(context.Background(), src, rule, nil, now.Add(time.Minute)); len(v) != 1 {
		t.Fatalf("cached baseline lost: %+v", v)
	}
	// … and is queried again afterwards
	if v, _ := violations(context.Background(), src, rule, nil, now.Add(baselineRefresh)); len(v) != 0 {
		t.Fatalf("baseline not refreshed: %+v", v)
	}

	// check response times: subject is the check, the host label is empty
	chk := map[string]string{"tenant": "acme", "check": "shop"}
	src.results[CheckLatencyQuery] = []upstream.Sample{{Labels: chk, Value: 1.2}}
	src.results[BaselineQuery(CheckLatencyQuery)] = history(chk, week(0.2))
	v, err = violations(context.Background(), src, store.Rule{Kind: KindCheckLatencyUnusual, Threshold: 3}, nil, now)
	if err != nil || len(v) != 1 || v[0].Subject != "shop" || *v[0].Baseline != 0.2 {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestRenderBaseline(t *testing.T) {
	start := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	cpu := store.Alert{RuleKind: KindCPUUnusual, Severity: "warning", Host: "srv-a", Value: f64(85.2), Threshold: f64(2), Baseline: f64(20.4), StartedAt: start}
	m := Render("de", cpu, notify.StatusFiring, "X", "", time.UTC, start)
	if m.Title != "[WARNUNG] srv-a: CPU ungewöhnlich hoch – 85 %, üblich um diese Zeit 20 %" {
		t.Fatal(m.Title)
	}
	if !strings.Contains(m.Body, "Aktueller Wert: 85 %, üblich um diese Zeit: 20 % (Schwelle: 2-fache des Üblichen)") {
		t.Fatal(m.Body)
	}
	net := store.Alert{RuleKind: KindNetworkUnusual, Severity: "warning", Host: "srv-b", Value: f64(412e6), Threshold: f64(3), Baseline: f64(8.5e6), StartedAt: start}
	if m := Render("en", net, notify.StatusFiring, "X", "", time.UTC, start); m.Title != "[WARNING] srv-b: unusually high network traffic – 412.0 Mbit/s, usually 8.5 Mbit/s at this time" ||
		!strings.Contains(m.Body, "(threshold: 3 times the usual)") {
		t.Fatalf("%s\n%s", m.Title, m.Body)
	}
	chk := store.Alert{RuleKind: KindCheckLatencyUnusual, Severity: "warning", Subject: "shop", Value: f64(1.24), Threshold: f64(3), Baseline: f64(0.18), StartedAt: start}
	if m := Render("de", chk, notify.StatusFiring, "X", "", time.UTC, start); m.Title != "[WARNUNG] Prüfung „shop“ ungewöhnlich langsam – 1.2 s, üblich um diese Zeit 180 ms" {
		t.Fatal(m.Title)
	}
}

// A baseline alert goes through the usual rule handling: pending for the rule's duration, then firing with the
// usual value in the notification, and the usual value is stored with the alert.
func TestBaselineAlertInEngine(t *testing.T) {
	f := newFixture(t)
	srv := map[string]string{"tenant": "acme", "site": "hq", "host": "srv-a"}
	f.src.hosts = []upstream.Host{{Tenant: "acme", Site: "hq", Host: "srv-a", OS: "linux", LastSeen: f.now}}
	f.src.cpu = []upstream.Sample{{Labels: srv, Value: 85}}
	f.src.results = map[string][]upstream.Sample{BaselineQuery(CPUQuery): history(srv, week(20))}
	f.eval()
	open := f.open()
	if len(open) != 1 || open[0].RuleKind != KindCPUUnusual || open[0].Status != "pending" || open[0].Baseline == nil || *open[0].Baseline != 20 {
		t.Fatalf("%+v", open)
	}
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("notified before the rule's duration: %+v", m)
	}
	for i := 0; i < 15; i++ {
		f.now = f.now.Add(time.Minute)
		f.src.hosts[0].LastSeen = f.now
		f.eval()
	}
	msgs := f.all.take()
	if len(msgs) != 1 || msgs[0].Title != "[WARNUNG] srv-a: CPU ungewöhnlich hoch – 85 %, üblich um diese Zeit 20 %" {
		t.Fatalf("%+v", msgs)
	}
	// back to normal: resolved
	f.src.cpu[0].Value = 25
	f.now = f.now.Add(time.Minute)
	f.eval()
	if len(f.open()) != 0 {
		t.Fatalf("%+v", f.open())
	}
}
