// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package discovery

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

// oui.tsv.gz: the IEEE MA-L public listing reduced to "AABBCC<TAB>Organization" (see ouigen and THIRD_PARTY.md).
//
//go:embed oui.tsv.gz
var ouiData []byte

var (
	ouiOnce sync.Once
	ouiMap  map[uint32]string
)

func loadOUI() {
	ouiMap = map[uint32]string{}
	zr, err := gzip.NewReader(bytes.NewReader(ouiData))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		prefix, name, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			continue
		}
		v, err := strconv.ParseUint(prefix, 16, 32)
		if err == nil {
			ouiMap[uint32(v)] = name
		}
	}
}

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
// phones): it has no vendor and can change.
func RandomizedMAC(mac string) bool {
	mac = NormalizeMAC(mac)
	if mac == "" {
		return false
	}
	b, _ := strconv.ParseUint(mac[:2], 16, 8)
	return b&0x02 != 0
}

// Vendor returns the organization the MAC address block is assigned to ("" = unknown or locally administered).
func Vendor(mac string) string {
	mac = NormalizeMAC(mac)
	if mac == "" || RandomizedMAC(mac) {
		return ""
	}
	ouiOnce.Do(loadOUI)
	v, _ := strconv.ParseUint(strings.ReplaceAll(mac[:8], ":", ""), 16, 32)
	return ouiMap[uint32(v)]
}
