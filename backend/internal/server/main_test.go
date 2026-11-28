// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"os"
	"testing"

	"ironwatch/internal/auth"
)

func TestMain(m *testing.M) {
	// password hashing at production cost dominates the API tests' run time
	auth.UseFastHashingForTests()
	os.Exit(m.Run())
}
