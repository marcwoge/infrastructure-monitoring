// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package catalog holds the extension catalog of this release (index.json and the packages), built into
// the binary. It is a copy of the repository's extensions/ folder that TestBundledCopy keeps in sync, so the
// default catalog needs no access to GitHub (private repositories, installations without internet).
package catalog

import (
	"embed"
	"io/fs"
)

//go:embed bundled/index.json bundled/*.yaml
var bundled embed.FS

// Index returns the bundled index.json.
func Index() []byte {
	data, _ := bundled.ReadFile("bundled/index.json") // embedded, always present
	return data
}

// File returns a package file next to index.json; ok is false for names that are not bundled.
func File(name string) ([]byte, bool) {
	if !fs.ValidPath(name) || name == "index.json" {
		return nil, false
	}
	data, err := bundled.ReadFile("bundled/" + name)
	return data, err == nil
}
