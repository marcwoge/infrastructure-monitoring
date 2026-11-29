// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/notify"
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

	// installed: resolved, nothing open
	src.set(nil, nil)
	f.now = f.now.Add(time.Minute)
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
