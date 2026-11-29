// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// TestManifestYAMLRoundTrip writes every catalog package as YAML and reads it back: nothing may change.
func TestManifestYAMLRoundTrip(t *testing.T) {
	files, err := filepath.Glob("../../../extensions/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no packages: %v", err)
	}
	for _, f := range files {
		m, err := Parse(mustRead(t, f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out, err := m.YAML()
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if !bytes.HasPrefix(out, []byte("ironwatch: 1\nid: "+m.ID+"\n")) {
			t.Errorf("%s: field order: %.60s", f, out)
		}
		back, err := Parse(out)
		if err != nil {
			t.Fatalf("%s: written YAML does not parse: %v", f, err)
		}
		a, _ := json.Marshal(m)
		b, _ := json.Marshal(back)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: round trip changed the manifest", filepath.Base(f))
		}
	}
}

func TestManifestYAMLMultiline(t *testing.T) {
	m := &Manifest{Ironwatch: 1, ID: "dash-x", Version: "1.0.0", Name: Text{"en": "X"},
		Dashboards: []Dashboard{{ID: "main", Title: Text{"en": "X"}, Panels: []Panel{
			{Title: Text{"en": "Q"}, Type: "stat", Query: "sum(a)\n  or sum(b) \n", Width: 2},
		}}}}
	out, err := m.YAML()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if q := back.Dashboards[0].Panels[0].Query; q != "sum(a)\n  or sum(b) \n" || !strings.Contains(string(out), "width: 2") {
		t.Fatalf("query %q\n%s", q, out)
	}
}
