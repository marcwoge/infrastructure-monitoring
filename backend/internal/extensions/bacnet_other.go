// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

//go:build !unix && !windows

package extensions

// setBroadcast is a no-op where the socket option is not available.
func setBroadcast(uintptr) error { return nil }
