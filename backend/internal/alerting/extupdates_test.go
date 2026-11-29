// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/vault"
)

// updateSource reports extension updates that the test changes.
type updateSource struct {
	*fakeSource
	mu      sync.Mutex
	updates []ExtensionUpdate
	err     error
}

func (s *updateSource) ExtensionUpdates(context.Context) ([]ExtensionUpdate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updates, s.err
}

func (s *updateSource) set(u []ExtensionUpdate, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updates, s.err = u, err
}

// An update is notified once per new version: not again on every check, not again while the catalog is
// unreachable, but again for the next version.
func TestExtensionUpdateNotifiedOncePerVersion(t *testing.T) {
	f := newFixture(t)
	src := &updateSource{fakeSource: f.src}
	f.engine.src = src

	src.set([]ExtensionUpdate{{ID: "demo-api", Installed: "1.0.0", Available: "1.1.0"}}, nil)
	f.eval()
	m := f.all.take()
	if len(m) != 1 || m[0].Status != notify.StatusFiring || !strings.Contains(m[0].Title, "demo-api") || !strings.Contains(m[0].Title, "1.1.0") {
		t.Fatalf("%+v", m)
	}
	if acme := f.acme.take(); len(acme) != 0 {
		t.Fatalf("tenant channel notified about a platform hint: %+v", acme)
	}

	// later checks (also after the repeat interval: a warning is not repeated) send nothing
	for range 3 {
		f.now = f.now.Add(5 * time.Hour)
		f.eval()
	}
	// the catalog cannot be reached: the alert stays as it is
	src.set(nil, errors.New("catalog unavailable"))
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("notified again: %+v", m)
	}
	if o := f.open(); len(o) != 1 || o[0].RuleKind != KindExtensionUpdate || o[0].Host != "demo-api" || o[0].Subject != "1.1.0" {
		t.Fatalf("%+v", o)
	}

	// a newer version: a new alert and one new message (the old version's alert resolves)
	src.set([]ExtensionUpdate{{ID: "demo-api", Installed: "1.0.0", Available: "1.2.0"}}, nil)
	f.now = f.now.Add(time.Minute)
	f.eval()
	var firing []notify.Message
	for _, msg := range f.all.take() {
		if msg.Status == notify.StatusFiring {
			firing = append(firing, msg)
		}
	}
	if len(firing) != 1 || !strings.Contains(firing[0].Title, "1.2.0") {
		t.Fatalf("%+v", firing)
	}

	// installed: resolved after the resolve delay, nothing open
	src.set(nil, nil)
	f.now = f.now.Add(time.Minute)
	f.eval()
	if o := f.open(); len(o) == 0 {
		t.Fatal("resolved before the resolve delay")
	}
	f.now = f.now.Add(extensionUpdateResolveDelay)
	f.eval()
	if o := f.open(); len(o) != 0 {
		t.Fatalf("%+v", o)
	}
}

func TestExtensionUpdateMessage(t *testing.T) {
	for _, loc := range []string{"de", "en"} {
		if _, ok := lang(loc)[KindExtensionUpdate]; !ok {
			t.Errorf("%s: no message", loc)
		}
	}
	if Unit(KindExtensionUpdate) != "" {
		t.Error("extension updates have no threshold")
	}
}

// Two core instances on one database: one already sees the update, the other briefly not (e.g. right after a
// catalog change). The alert must neither resolve nor be notified again while they disagree.
func TestExtensionUpdateTwoInstances(t *testing.T) {
	f := newFixture(t)
	srcA := &updateSource{fakeSource: f.src}
	srcB := &updateSource{fakeSource: &fakeSource{}}
	f.engine.src = srcA
	v, _ := vault.New(testKey)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := NewNotifier(f.st, v, notify.Options{}, log)
	n.now = func() time.Time { return f.now }
	engineB := NewEngine(f.st, srcB, n, log)
	engineB.now = func() time.Time { return f.now }

	srcA.set([]ExtensionUpdate{{ID: "demo-api", Installed: "1.0.0", Available: "1.1.0"}}, nil)
	for i := range 20 { // 10 minutes, both engines every 30 s
		f.now = f.now.Add(30 * time.Second)
		eng := f.engine
		if i%2 == 1 {
			eng = engineB
		}
		if err := eng.Evaluate(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if m := f.all.take(); len(m) != 1 || m[0].Status != notify.StatusFiring {
		t.Fatalf("want exactly one message, got %+v", m)
	}
	if o := f.open(); len(o) != 1 {
		t.Fatalf("%+v", o)
	}
	// B catches up: still the same alert, no message
	srcB.set(srcA.updates, nil)
	f.now = f.now.Add(30 * time.Second)
	if err := engineB.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("%+v", m)
	}
}

// A rule that keeps failing is logged at most every skipLogEvery, not every 30 s.
func TestSkippedRuleLogRateLimited(t *testing.T) {
	var buf strings.Builder
	e := &Engine{log: slog.New(slog.NewTextHandler(&buf, nil))}
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for i := range 20 { // 10 minutes every 30 s
		e.logSkipped(KindExtensionUpdate, errors.New("catalog unavailable"), now.Add(time.Duration(i)*30*time.Second))
	}
	e.logSkipped(KindCPUHigh, errors.New("other rule"), now)
	if n := strings.Count(buf.String(), "rule skipped"); n != 2 {
		t.Fatalf("logged %d times: %s", n, buf.String())
	}
	e.logSkipped(KindExtensionUpdate, errors.New("catalog unavailable"), now.Add(skipLogEvery))
	if n := strings.Count(buf.String(), "rule skipped"); n != 3 {
		t.Fatalf("logged %d times", n)
	}
}
