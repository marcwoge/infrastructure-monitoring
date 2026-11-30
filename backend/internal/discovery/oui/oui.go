// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package oui names the organization a MAC address block is assigned to. It is used by the core only, so the
// collector's runner does not carry the table.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strconv"
	"strings"
	"sync"

	"ironwatch/internal/discovery"
)

// oui.tsv.gz: the IEEE MA-L public listing reduced to "AABBCC<TAB>Organization" (see ouigen and THIRD_PARTY.md).
//
//go:embed oui.tsv.gz
var data []byte

var (
	once   sync.Once
	vendor map[uint32]string
)

func load() {
	vendor = map[uint32]string{}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		prefix, name, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			continue
		}
		if v, err := strconv.ParseUint(prefix, 16, 32); err == nil {
			vendor[uint32(v)] = name
		}
	}
}

// Vendor returns the organization the MAC address block is assigned to ("" = unknown or locally administered).
func Vendor(mac string) string {
	mac = discovery.NormalizeMAC(mac)
	if mac == "" || discovery.RandomizedMAC(mac) {
		return ""
	}
	once.Do(load)
	v, _ := strconv.ParseUint(strings.ReplaceAll(mac[:8], ":", ""), 16, 32)
	return vendor[uint32(v)]
}
