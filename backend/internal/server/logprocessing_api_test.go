// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestLogProcessingAPI(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	rule := func() map[string]any {
		return map[string]any{"name": "E-Mail-Adressen", "enabled": true, "spec": map[string]any{
			"action": "mask", "mask": map[string]any{"preset": "email", "mode": "hash"},
			"scope": map[string]any{"sources": []string{"journal", " "}},
		}}
	}
	for field, mut := range map[string]func(m map[string]any){
		"name":           func(m map[string]any) { m["name"] = "" },
		"spec.action":    func(m map[string]any) { m["spec"] = map[string]any{"action": "drop"} },
		"spec.mask.mode": func(m map[string]any) { m["spec"].(map[string]any)["mask"] = map[string]any{"preset": "email"} },
		"spec.scope.sources": func(m map[string]any) {
			m["spec"].(map[string]any)["scope"] = map[string]any{"sources": []string{"wazuh"}}
		},
		"spec.extract.pattern": func(m map[string]any) {
			m["spec"] = map[string]any{"action": "extract", "extract": map[string]any{"format": "regex", "pattern": `(\d+)`}}
		},
	} {
		m := rule()
		mut(m)
		if r := a.call("POST", "/api/v1/log-processing", m); r.status != 422 || r.body["field"] != field {
			t.Errorf("%s: %d %s", field, r.status, r.raw)
		}
	}

	// preview on pasted lines: the scope does not matter, the salt is the installation's
	test := rule()
	test["lines"] = []string{"login by bob@example.com", ""}
	r := a.expect("POST", "/api/v1/log-processing/test", test, 200)
	if !bytes.Contains(r.raw, []byte(`"before":"login by bob@example.com","after":"login by `)) || !bytes.Contains(r.raw, []byte(`email:`)) || !bytes.Contains(r.raw, []byte(`"fromLogs":false`)) {
		t.Fatalf("%s", r.raw)
	}
	salt, err := e.st.LogMaskSalt(context.Background())
	if err != nil || len(salt) != 32 {
		t.Fatalf("salt %q %v", salt, err)
	}
	if again, _ := e.st.LogMaskSalt(context.Background()); again != salt {
		t.Fatal("salt must be stable")
	}
	// preview on the latest lines in scope
	ex := map[string]any{"name": "x", "spec": map[string]any{"action": "extract", "scope": map[string]any{"hosts": []string{"web1"}},
		"extract": map[string]any{"format": "regex", "pattern": `(?P<greeting>h\w+)`}}}
	e.data.seen()
	r = a.expect("POST", "/api/v1/log-processing/test", ex, 200)
	if !bytes.Contains(r.raw, []byte(`"fields":{"greeting":"hello"}`)) || !bytes.Contains(r.raw, []byte(`"fromLogs":true`)) {
		t.Fatalf("%s", r.raw)
	}
	if q := e.data.seen(); len(q) == 0 || !strings.Contains(q[0], `host:in("web1")`) || !strings.Contains(q[0], "sort by (_time desc) limit 10") {
		t.Fatalf("query: %q", q)
	}

	created := a.expect("POST", "/api/v1/log-processing", rule(), 201)
	if !bytes.Contains(created.raw, []byte(`"scope":{"sources":["journal"]}`)) {
		t.Fatalf("scope not cleaned: %s", created.raw)
	}
	id := itoa(int64(created.body["id"].(float64)))
	m := rule()
	m["enabled"] = false
	if u := a.expect("PUT", "/api/v1/log-processing/"+id, m, 200); u.body["enabled"] != false {
		t.Fatalf("%s", u.raw)
	}
	if l := a.expect("GET", "/api/v1/log-processing", nil, 200); !bytes.Contains(l.raw, []byte(`"name":"E-Mail-Adressen"`)) || !bytes.Contains(l.raw, []byte(`"sources":["journal","file"`)) {
		t.Fatalf("%s", l.raw)
	}
	a.expect("DELETE", "/api/v1/log-processing/"+id, nil, 204)
	a.expect("DELETE", "/api/v1/log-processing/"+id, nil, 404)
}
