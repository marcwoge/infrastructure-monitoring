// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/extensions"
)

// agentKeys holds the agent keys issued in agentCall, per test environment, token and agent ID –
// what the updater and runner of an installation keep on disk.
var agentKeys sync.Map

// agentCall is a request as the updater or runner on a site collector sends it (with its agent key).
func agentCall(t *testing.T, e *env, token, method, path string, body any) (int, []byte) {
	t.Helper()
	u, _ := url.Parse(path)
	slot := fmt.Sprintf("%p/%s/%s", e, token, u.Query().Get("id"))
	key := agentcfg.KeyRequest
	if k, ok := agentKeys.Load(slot); ok {
		key = k.(string)
	}
	return agentCallKey(t, e, token, key, slot, method, path, body)
}

// agentCallKey sends an agent request with the given agent key ("" = none, as agents before 0.1.17);
// a key issued in the response is stored for slot.
func agentCallKey(t *testing.T, e *env, token, key, slot, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Requested-With", "ironwatch")
	if key != "" {
		req.Header.Set(agentcfg.KeyHeader, key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if k := res.Header.Get(agentcfg.KeyHeader); k != "" && slot != "" {
		agentKeys.Store(slot, k)
	}
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, raw
}

func TestSiteCollectorExtensions(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	a.expect("POST", "/api/v1/extensions", []byte(demoManifest), 200)
	acme := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	other := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201).body["id"].(float64))
	token := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": acme, "name": "site", "kind": "collector"}, 201).body["token"].(string)
	otherToken := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": other, "name": "x", "kind": "collector"}, 201).body["token"].(string)

	// the runner may only talk to Ironwatch once its collector has registered (via the Alloy module)
	if st, _ := agentCall(t, e, token, "GET", "/agent/extensions?id=collector-hq", nil); st != 403 {
		t.Fatalf("unregistered collector: %d", st)
	}
	if st, _ := agentCall(t, e, token, "GET", "/agent/module?role=collector&site=hq&id=collector-hq", nil); st != 200 {
		t.Fatalf("collector registration: %d", st)
	}
	if st, _ := agentCall(t, e, "iw_"+strings.Repeat("0", 48), "GET", "/agent/extensions?id=collector-hq", nil); st != 401 {
		t.Fatalf("bad token: %d", st)
	}
	if st, _ := agentCall(t, e, "central-secret", "GET", "/agent/extensions?id=central", nil); st != 401 {
		t.Fatalf("central collector must not use the runner endpoints: %d", st)
	}

	form := map[string]any{"extensionId": "demo-api", "tenantId": acme, "name": "queue-remote", "site": "hq", "enabled": true,
		"collector": "collector-hq", "settings": map[string]string{"url": "http://10.99.0.5:8080", "token": "s3cret"}}
	// collectors of other tenants cannot be chosen
	bad := map[string]any{}
	for k, v := range form {
		bad[k] = v
	}
	bad["tenantId"] = other
	if r := a.call("POST", "/api/v1/extension-instances", bad); r.body["field"] != "collector" {
		t.Fatalf("foreign collector accepted: %s", r.raw)
	}
	id := int64(a.expect("POST", "/api/v1/extension-instances", form, 200).body["id"].(float64))

	// the collector gets its assignment including the decrypted settings
	st, raw := agentCall(t, e, token, "GET", "/agent/extensions?id=collector-hq", nil)
	var cfg extensions.RemoteConfig
	_ = json.Unmarshal(raw, &cfg)
	if st != 200 || len(cfg.Instances) != 1 || cfg.Instances[0].Values["token"] != "s3cret" || cfg.Instances[0].Device == nil || cfg.Instances[0].Interval != 30 {
		t.Fatalf("config: %d %s", st, raw)
	}
	if cfg.Instances[0].Device.Collect.Requests[0].URL != "{{url}}/status" {
		t.Fatalf("device definition not transferred: %+v", cfg.Instances[0].Device.Collect.Requests[0])
	}
	// … other collectors or tenants get nothing
	if _, raw := agentCall(t, e, otherToken, "GET", "/agent/module?role=collector&id=collector-hq", nil); len(raw) == 0 {
		t.Fatal("registration of the other tenant's collector failed")
	}
	if _, raw := agentCall(t, e, otherToken, "GET", "/agent/extensions?id=collector-hq", nil); strings.Contains(string(raw), "queue-remote") {
		t.Fatal("instance leaked to another tenant")
	}

	// results are accepted for own instances only and recorded
	result := extensions.RemoteResult{InstanceID: id, Up: true, DurationMs: 12, Samples: []extensions.Sample{{Name: "demo_queue", Value: 3}}}
	if st, raw := agentCall(t, e, token, "POST", "/agent/extensions/results?id=collector-hq", result); st != 204 {
		t.Fatalf("result: %d %s", st, raw)
	}
	if st, _ := agentCall(t, e, otherToken, "POST", "/agent/extensions/results?id=collector-hq", result); st != 403 {
		t.Fatalf("foreign result accepted: %d", st)
	}
	inst, _ := e.st.ExtensionInstanceByID(context.Background(), id)
	if inst.LastUp == nil || !*inst.LastUp || inst.LastRunAt == nil {
		t.Fatalf("run not recorded: %+v", inst)
	}

	// "Test connection" is executed by the collector: the request waits for its answer
	done := make(chan resp, 1)
	go func() {
		f := map[string]any{}
		for k, v := range form {
			f[k] = v
		}
		f["id"] = id
		f["settings"] = map[string]string{"url": "http://10.99.0.5:8080"} // stored token is used
		done <- a.call("POST", "/api/v1/extension-instances/test", f)
	}()
	var job extensions.Job
	deadline := time.Now().Add(10 * time.Second)
	for job.ID == "" && time.Now().Before(deadline) {
		_, raw := agentCall(t, e, token, "GET", "/agent/extensions/jobs?id=collector-hq", nil)
		var jobs struct{ Jobs []extensions.Job }
		_ = json.Unmarshal(raw, &jobs)
		if len(jobs.Jobs) > 0 {
			job = jobs.Jobs[0]
		}
		time.Sleep(100 * time.Millisecond)
	}
	if job.ID == "" || job.Instance.Values["token"] != "s3cret" {
		t.Fatalf("no test job for the collector: %+v", job)
	}
	if st, _ := agentCall(t, e, otherToken, "POST", "/agent/extensions/jobs/"+job.ID+"?id=collector-hq", result); st != 404 {
		t.Fatalf("other tenant answered the job: %d", st)
	}
	answer := extensions.RemoteResult{InstanceID: id, Up: false, Requests: []extensions.RequestResult{{ID: "status", Error: "connection refused"}}}
	if st, _ := agentCall(t, e, token, "POST", "/agent/extensions/jobs/"+job.ID+"?id=collector-hq", answer); st != 204 {
		t.Fatalf("job result: %d", st)
	}
	r := <-done
	if r.status != 200 || r.body["up"] != false || !strings.Contains(string(r.raw), "connection refused") {
		t.Fatalf("test result: %d %s", r.status, r.raw)
	}
}
