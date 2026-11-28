// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"strings"
	"testing"
)

func TestLogRulesAPI(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	rule := func() map[string]any {
		return map[string]any{"name": "SSH brute force", "filter": map[string]any{"text": `"failed password"`, "levels": []string{"error", "warning"}},
			"threshold": 3, "windowMinutes": 5, "severity": "critical", "enabled": true}
	}
	for field, mut := range map[string]func(m map[string]any){
		"name":          func(m map[string]any) { m["name"] = " " },
		"filter":        func(m map[string]any) { m["filter"] = map[string]any{} },
		"filter.levels": func(m map[string]any) { m["filter"] = map[string]any{"levels": []string{"debug"}} },
		"threshold":     func(m map[string]any) { m["threshold"] = 0 },
		"windowMinutes": func(m map[string]any) { m["windowMinutes"] = 2000 },
		"severity":      func(m map[string]any) { m["severity"] = "fatal" },
	} {
		m := rule()
		mut(m)
		if r := a.call("POST", "/api/v1/log-rules", m); r.status != 422 || r.body["field"] != field {
			t.Errorf("%s: %d %s", field, r.status, r.raw)
		}
	}

	// test before saving: matches per system, which ones would fire
	e.data.seen()
	r := a.expect("POST", "/api/v1/log-rules/test", rule(), 200)
	if !bytes.Contains(r.raw, []byte(`"host":"web1","count":4,"samples":["hello"],"fires":true`)) ||
		!bytes.Contains(r.raw, []byte(`"host":"web2","count":1,"samples":["hello"],"fires":false`)) {
		t.Fatalf("%s", r.raw)
	}
	if q := e.data.seen(); len(q) == 0 || !strings.HasPrefix(q[0], `(level:~"(?i)^(`) || !strings.Contains(q[0], `i("failed password")`) {
		t.Fatalf("query: %q", q)
	}

	created := a.expect("POST", "/api/v1/log-rules", rule(), 201)
	id := itoa(int64(created.body["id"].(float64)))
	m := rule()
	m["enabled"] = false
	if u := a.expect("PUT", "/api/v1/log-rules/"+id, m, 200); u.body["enabled"] != false {
		t.Fatalf("%s", u.raw)
	}
	if l := a.expect("GET", "/api/v1/log-rules", nil, 200); !bytes.Contains(l.raw, []byte(`"name":"SSH brute force"`)) {
		t.Fatalf("%s", l.raw)
	}
	a.expect("DELETE", "/api/v1/log-rules/"+id, nil, 204)
	a.expect("DELETE", "/api/v1/log-rules/"+id, nil, 404)
}
