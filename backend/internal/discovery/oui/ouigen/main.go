// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

//go:build ignore

// ouigen turns the IEEE MA-L public listing (oui.csv) into the compact vendor table of network discovery:
// one line per assignment, "AABBCC<TAB>Organization", sorted, gzip-compressed. Addresses are dropped.
//
//	curl -fsSL -o /tmp/oui.csv https://standards-oui.ieee.org/oui/oui.csv
//	go run ./internal/discovery/oui/ouigen/main.go /tmp/oui.csv internal/discovery/oui/oui.tsv.gz
//
// The listing carries no licence; per IEEE's statement as recorded by Debian's ieee-data package, IEEE does not
// assert copyright in it or restrict its distribution (see THIRD_PARTY.md).
package main

import (
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

var hex6 = regexp.MustCompile(`^[0-9A-F]{6}$`)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: ouigen oui.csv oui.tsv.gz")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(in, out string) error {
	f, err := os.Open(in)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	seen := map[string]string{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 3 || rec[0] != "MA-L" {
			continue
		}
		prefix := strings.ToUpper(strings.TrimSpace(rec[1]))
		name := strings.Join(strings.Fields(rec[2]), " ")
		if !hex6.MatchString(prefix) || name == "" {
			continue
		}
		seen[prefix] = name
	}
	if len(seen) < 1000 {
		return fmt.Errorf("only %d assignments read - not the MA-L listing?", len(seen))
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	o, err := os.Create(out)
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(o, gzip.BestCompression)
	for _, k := range keys {
		if _, err := fmt.Fprintf(zw, "%s\t%s\n", k, seen[k]); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	fmt.Printf("%d assignments\n", len(keys))
	return o.Close()
}
