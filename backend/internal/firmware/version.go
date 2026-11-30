// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package firmware

import (
	"strconv"
	"strings"
)

// Version comparison for firmware versions as vendors and the NVD write them: 7.57, 07.57, 7.2.1-69057-5,
// 13.0-U6.1, 24.7.5_3, 7.00.00.171, 2.0rc1. A version is split into runs of digits and runs of letters (everything
// else separates); numbers compare as numbers, so 07.57 equals 7.57 and 7.10 is newer than 7.9.
//
// What cannot be decided is reported as not comparable rather than guessed: letters against digits (1.0a against
// 1.0.1), unknown words at the same position (1.0-foo against 1.0-bar). The caller then marks the assessment as
// incomplete instead of claiming the device is not affected.

type token struct {
	num  bool
	n    uint64
	word string
}

// preRelease words make a version older than the same version without them (2.0rc1 < 2.0).
// Single letters (1.0a) are not among them: vendors use them for both pre-releases and patch levels.
var preRelease = map[string]int{"dev": 0, "alpha": 1, "beta": 2, "pre": 3, "rc": 4, "cr": 4}

// postRelease words make it newer (13.0-U6 > 13.0, 7.2.1-69057 Update 3 > 7.2.1-69057, 1.0p2 > 1.0).
var postRelease = map[string]bool{"u": true, "update": true, "p": true, "patch": true, "hotfix": true, "hf": true, "sp": true,
	"r": true, "build": true}

// release words carry no ordering at all (2.7.2-RELEASE = 2.7.2).
var neutral = map[string]bool{"release": true, "final": true, "ga": true, "stable": true, "v": true, "version": true}

func tokenize(v string) ([]token, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	var out []token
	i := 0
	for i < len(v) {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			var n uint64
			if digits := strings.TrimLeft(v[i:j], "0"); digits != "" {
				var err error
				if n, err = strconv.ParseUint(digits, 10, 64); err != nil {
					return nil, false
				}
			}
			out = append(out, token{num: true, n: n})
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
			if w := v[i:j]; !neutral[w] {
				out = append(out, token{word: w})
			}
			i = j
		default:
			i++
		}
	}
	return out, len(out) > 0 && out[0].num
}

// Comparable reports whether v looks like a version (starts with a number).
func Comparable(v string) bool {
	_, ok := tokenize(v)
	return ok
}

// Compare compares two versions: -1, 0 or 1, and whether they could be compared at all.
func Compare(a, b string) (int, bool) {
	ta, ok1 := tokenize(a)
	tb, ok2 := tokenize(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	for i := 0; ; i++ {
		switch {
		case i >= len(ta) && i >= len(tb):
			return 0, true
		case i >= len(ta):
			c, ok := tail(tb[i:])
			return -c, ok
		case i >= len(tb):
			return tail(ta[i:])
		}
		x, y := ta[i], tb[i]
		switch {
		case x.num && y.num:
			if x.n != y.n {
				return cmp(x.n, y.n), true
			}
		case !x.num && !y.num:
			if x.word == y.word {
				continue
			}
			px, okx := preRelease[x.word]
			py, oky := preRelease[y.word]
			switch {
			case okx && oky:
				return cmp(uint64(px), uint64(py)), true
			case okx && postRelease[y.word]:
				return -1, true
			case oky && postRelease[x.word]:
				return 1, true
			}
			return 0, false
		case x.num: // y is a word
			if _, ok := preRelease[y.word]; ok {
				return 1, true // 2.0.1 > 2.0rc1
			}
			return 0, false
		default: // x is a word
			if _, ok := preRelease[x.word]; ok {
				return -1, true
			}
			return 0, false
		}
	}
}

// tail compares the rest of the longer version with "nothing": 1 newer, 0 equal (only zeros), -1 older (pre-release).
func tail(rest []token) (int, bool) {
	for _, t := range rest {
		if t.num {
			if t.n != 0 {
				return 1, true
			}
			continue
		}
		if _, ok := preRelease[t.word]; ok {
			return -1, true
		}
		if postRelease[t.word] {
			return 1, true
		}
		return 0, false
	}
	return 0, true
}

func cmp(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
