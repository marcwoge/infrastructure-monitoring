// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bytes"
	"strings"
	"testing"
)

// Samples from site collectors arrive over the network: names and label keys must not be able to
// break out of the Prometheus text line and add series for another tenant.
func TestWriteSampleRejectsInjection(t *testing.T) {
	base := map[string]string{"tenant": "a", "job": "extension"}
	var b bytes.Buffer
	writeSample(&b, Sample{Name: "x 0\nup{tenant=\"b\",host=\"db1\",job=\"extension\"} 1\nfoo", Value: 1}, base)
	writeSample(&b, Sample{Name: "ok_metric", Value: 2, Labels: map[string]string{
		`a="1",tenant`: "b",        // key injection
		"__name__":     "other",    // reserved
		"__meta":       "x",        // internal
		"port":         "1\n\"x\"", // value: escaped, kept
	}}, base)
	out := b.String()
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("expected exactly one line, got:\n%s", out)
	}
	want := `ok_metric{job="extension",port="1\n\"x\"",tenant="a"} 2` + "\n"
	if out != want {
		t.Fatalf("got  %q\nwant %q", out, want)
	}
}
