// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"reflect"
	"testing"
)

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:pass@example.com/health?token=abc#x": "https://example.com/health",
		"https://user:p@ss@example.com/":                   "https://example.com/",
		"https://example.com/status":                       "https://example.com/status",
		"https://example.com/status?":                      "https://example.com/status",
		"ldaps://dc.example.com:636":                       "ldaps://dc.example.com:636",
		"example.com:443":                                  "example.com:443",
		"10.0.0.1":                                         "10.0.0.1",
		"":                                                 "",
		"see https://u:p@x.example/a?k=v for details":      "see https://x.example/a for details",
		"http://%zz@host/":                                 "http://[redacted]",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactDetails(t *testing.T) {
	in := map[string]any{
		"target":  "https://a:b@example.com/?x=1",
		"type":    "http",
		"count":   3,
		"list":    []string{"https://h/?t=1", "plain"},
		"nested":  map[string]any{"u": "http://u:p@h/"},
		"strings": map[string]string{"u": "http://u:p@h/"},
		"any":     []any{"http://h/#frag", 1},
	}
	want := map[string]any{
		"target":  "https://example.com/",
		"type":    "http",
		"count":   3,
		"list":    []string{"https://h/", "plain"},
		"nested":  map[string]any{"u": "http://h/"},
		"strings": map[string]string{"u": "http://h/"},
		"any":     []any{"http://h/", 1},
	}
	if got := redactValue(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v", got)
	}
}
