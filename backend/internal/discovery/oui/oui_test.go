// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package oui

import (
	"strings"
	"testing"
)

func TestVendor(t *testing.T) {
	if v := Vendor("00:00:0c:12:34:56"); !strings.Contains(strings.ToLower(v), "cisco") {
		t.Fatalf("00:00:0C: %q", v)
	}
	if v := Vendor("00-11-32-00-00-01"); !strings.Contains(strings.ToLower(v), "synology") {
		t.Fatalf("00:11:32: %q", v)
	}
	// locally administered (e.g. private Wi-Fi addresses) have no vendor
	if Vendor("da:a1:19:00:00:01") != "" || Vendor("not a mac") != "" {
		t.Fatal("randomized or invalid")
	}
}
