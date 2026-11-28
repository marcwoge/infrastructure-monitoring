// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"net/url"
	"regexp"
	"strings"
)

var urlInText = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+`)

// RedactURL strips user info ("user:pass@"), query string and fragment from absolute
// URLs in s (the whole string or URLs within text), e.g. for the audit log: they may
// carry credentials or tokens. A URL that cannot be parsed is reduced to its scheme.
func RedactURL(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return urlInText.ReplaceAllStringFunc(s, redactOne)
}

func redactOne(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s[:strings.Index(s, "://")] + "://[redacted]"
	}
	if u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == "" {
		return s
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

// redactValue applies RedactURL to all strings in audit details.
func redactValue(v any) any {
	switch x := v.(type) {
	case string:
		return RedactURL(x)
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = RedactURL(s)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = redactValue(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = redactValue(e)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, e := range x {
			out[k] = RedactURL(e)
		}
		return out
	}
	return v
}
