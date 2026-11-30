// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package discovery

import (
	"strconv"
	"strings"
)

// NormalizeMAC returns a MAC address as "aa:bb:cc:dd:ee:ff", or "" if s is none (or all zero).
func NormalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	clean := strings.NewReplacer(":", "", "-", "", ".", "").Replace(s)
	if len(clean) != 12 {
		return ""
	}
	if _, err := strconv.ParseUint(clean, 16, 64); err != nil || clean == "000000000000" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(clean[i : i+2])
	}
	return b.String()
}

// RandomizedMAC reports whether a MAC address is locally administered (e.g. the private Wi-Fi addresses of
// phones): it has no vendor and can change at any time, so it does not identify the device.
func RandomizedMAC(mac string) bool {
	mac = NormalizeMAC(mac)
	if mac == "" {
		return false
	}
	b, _ := strconv.ParseUint(mac[:2], 16, 8)
	return b&0x02 != 0
}
