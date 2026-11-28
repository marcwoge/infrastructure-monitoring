// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package catalog

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

const source = "../../../extensions"

// TestBundledCopy checks that bundled/ is an exact copy of the repository's extensions/ folder (index.json
// and every package). After changing a package, update the checksums and this copy with
//
//	IRONWATCH_UPDATE_CATALOG=1 go test -count=1 -p 1 ./internal/extensions ./internal/catalog
func TestBundledCopy(t *testing.T) {
	want, _ := filepath.Glob(filepath.Join(source, "*.yaml"))
	want = append(want, filepath.Join(source, "index.json"))
	update := os.Getenv("IRONWATCH_UPDATE_CATALOG") == "1"
	if update {
		old, _ := filepath.Glob("bundled/*")
		for _, f := range old {
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, f := range want {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(f)
		if update {
			if err := os.WriteFile(filepath.Join("bundled", name), src, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(filepath.Join("bundled", name))
		if err != nil || !bytes.Equal(got, src) {
			t.Errorf("bundled/%s differs from extensions/%s (IRONWATCH_UPDATE_CATALOG=1 copies it)", name, name)
		}
	}
	if have, _ := filepath.Glob("bundled/*"); len(have) != len(want) {
		t.Errorf("bundled/ has %d files, extensions/ %d (IRONWATCH_UPDATE_CATALOG=1 copies them)", len(have), len(want))
	}
}

func TestFile(t *testing.T) {
	if len(Index()) == 0 {
		t.Fatal("no bundled index.json")
	}
	if _, ok := File("mantisbt.yaml"); !ok {
		t.Error("mantisbt.yaml not bundled")
	}
	for _, bad := range []string{"index.json", "../catalog.go", "/etc/passwd", "missing.yaml", ""} {
		if _, ok := File(bad); ok {
			t.Errorf("File(%q) served", bad)
		}
	}
}
