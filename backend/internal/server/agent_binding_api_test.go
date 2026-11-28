// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/auth"
)

// A compromised host must not get the configuration (DSNs, SNMP credentials, extension values) of other
// hosts or collectors of its tenant, although all of them use the same token (security review M1, #72).
func TestAgentBinding(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	tid := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	srvTok := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "servers"}, 201).body["token"].(string)
	collTok := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "sites", "kind": "collector"}, 201).body["token"].(string)
	a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "x", "kind": "any"}, 422)
	a.expect("POST", "/api/v1/agent-profiles", map[string]any{"name": "DB", "tenantId": tid, "hosts": []string{"db01"}, "enabled": true,
		"modules": []map[string]any{{"type": "postgres", "secret": map[string]string{"dsn": "postgres://mon:db-secret@localhost/x"}}}}, 200)

	// db01 registers: it gets its agent key with the first module
	st, raw, hdr := moduleWithHeader(t, e, srvTok, agentcfg.KeyRequest, "role=server&os=linux&site=hq&id=db01")
	dbKey := hdr.Get(agentcfg.KeyHeader)
	if st != 200 || !strings.Contains(raw, "db-secret") || !strings.HasPrefix(dbKey, agentcfg.KeyPrefix) || len(dbKey) != 51 {
		t.Fatalf("first contact: %d key=%q\n%.300s", st, dbKey, raw)
	}
	// legitimate re-fetch with its key: same configuration, no new key
	st, raw, hdr = moduleWithHeader(t, e, srvTok, dbKey, "role=server&os=linux&site=hq&id=db01")
	if st != 200 || !strings.Contains(raw, "db-secret") || hdr.Get(agentcfg.KeyHeader) != "" {
		t.Fatalf("re-fetch: %d %q", st, hdr.Get(agentcfg.KeyHeader))
	}

	// web01 (compromised, same token) poses as db01: without key, asking for a new one, or with its own key
	_, _, hdr = moduleWithHeader(t, e, srvTok, agentcfg.KeyRequest, "role=server&os=linux&site=dmz&id=web01")
	webKey := hdr.Get(agentcfg.KeyHeader)
	for _, key := range []string{"", agentcfg.KeyRequest, webKey, agentcfg.KeyPrefix + strings.Repeat("0", 48)} {
		st, raw, hdr := moduleWithHeader(t, e, srvTok, key, "role=server&os=linux&site=dmz&id=db01")
		if st != 403 || strings.Contains(raw, "db-secret") || hdr.Get(agentcfg.KeyHeader) != "" {
			t.Fatalf("impersonation with key %q: %d %.200s", key, st, raw)
		}
	}
	// … and its metadata stays untouched
	if ag := agentByName(t, a, "db01"); ag["site"] != "hq" || ag["hasKey"] != true || ag["bound"] != true {
		t.Fatalf("db01 changed: %v", ag)
	}
	// the binding and the refusals are in the audit log (#83) – the refusals once per reason, not per attempt
	counts := map[string]int{}
	for _, x := range a.expect("GET", "/api/v1/audit", nil, 200).body["entries"].([]any) {
		m := x.(map[string]any)
		if m["target"] == "acme/db01" {
			counts[m["action"].(string)+" "+fmt.Sprint(m["details"].(map[string]any)["reason"])]++
		}
	}
	if counts["agent.bound <nil>"] != 1 || counts["agent.refused key_mismatch"] != 1 || len(counts) != 2 {
		t.Fatalf("audit entries for db01: %v", counts)
	}

	// token types: a server token cannot fetch collector configurations and vice versa
	if st, raw, _ := moduleWithHeader(t, e, srvTok, agentcfg.KeyRequest, "role=collector&site=hq&id=collector-hq"); st != 403 || !strings.Contains(raw, "server token") {
		t.Fatalf("server token as collector: %d %s", st, raw)
	}
	if st, _, _ := moduleWithHeader(t, e, collTok, agentcfg.KeyRequest, "role=server&os=linux&id=db02"); st != 403 {
		t.Fatalf("collector token as server: %d", st)
	}
	// an ID keeps its kind: the collector token cannot take over db01 as a collector
	if st, raw, _ := moduleWithHeader(t, e, collTok, agentcfg.KeyRequest, "role=collector&id=db01"); st != 403 || strings.Contains(raw, "db-secret") {
		t.Fatalf("kind change: %d", st)
	}

	// site collector: SNMP credentials and extension values only with its key
	_, _, hdr = moduleWithHeader(t, e, collTok, agentcfg.KeyRequest, "role=collector&site=hq&id=collector-hq")
	collKey := hdr.Get(agentcfg.KeyHeader)
	if collKey == "" {
		t.Fatal("collector got no key")
	}
	a.expect("POST", "/api/v1/devices", map[string]any{"tenantId": tid, "name": "sw-core", "address": "10.0.0.2", "collector": "collector-hq",
		"site": "hq", "modules": "system", "snmpVersion": "2c", "enabled": true, "secret": map[string]string{"community": "snmp-secret"}}, 200)
	if st, raw, _ := moduleWithHeader(t, e, collTok, collKey, "role=collector&site=hq&id=collector-hq"); st != 200 || !strings.Contains(raw, "snmp-secret") {
		t.Fatalf("collector re-fetch: %d", st)
	}
	if st, raw, _ := moduleWithHeader(t, e, collTok, agentcfg.KeyRequest, "role=collector&site=hq&id=collector-hq"); st != 403 || strings.Contains(raw, "snmp-secret") {
		t.Fatalf("collector impersonation: %d", st)
	}
	// the runner (extension values) needs the collector's key as well
	if st, _ := agentCallKey(t, e, collTok, collKey, "", "GET", "/agent/extensions?id=collector-hq", nil); st != 200 {
		t.Fatalf("runner with key: %d", st)
	}
	for _, c := range []struct{ tok, key string }{{collTok, ""}, {collTok, agentcfg.KeyRequest}, {collTok, webKey}, {srvTok, collKey}} {
		if st, raw := agentCallKey(t, e, c.tok, c.key, "", "GET", "/agent/extensions?id=collector-hq", nil); st != 403 {
			t.Fatalf("runner impersonation %+v: %d %s", c, st, raw)
		}
	}
	// the runner cannot register collectors
	if st, _ := agentCallKey(t, e, collTok, agentcfg.KeyRequest, "", "GET", "/agent/extensions?id=collector-new", nil); st != 403 {
		t.Fatalf("runner registered a collector: %d", st)
	}

	// the token list shows which agents used a token
	var srvEntry map[string]any
	for _, x := range a.expect("GET", "/api/v1/agent-tokens", nil, 200).body["tokens"].([]any) {
		if m := x.(map[string]any); m["name"] == "servers" {
			srvEntry = m
		}
	}
	if srvEntry["kind"] != "server" || len(srvEntry["agents"].([]any)) != 2 {
		t.Fatalf("token list: %v", srvEntry)
	}

	// db01 was reinstalled without its key: the admin resets the binding, the new installation binds anew
	db01 := int64(agentByName(t, a, "db01")["id"].(float64))
	a.expect("POST", "/api/v1/agents/"+itoa(db01)+"/reset-binding", nil, 204)
	if ag := agentByName(t, a, "db01"); ag["bound"] != false || ag["hasKey"] != false {
		t.Fatalf("reset: %v", ag)
	}
	st, _, hdr = moduleWithHeader(t, e, srvTok, agentcfg.KeyRequest, "role=server&os=linux&site=hq&id=db01")
	newKey := hdr.Get(agentcfg.KeyHeader)
	if st != 200 || newKey == "" || newKey == dbKey {
		t.Fatalf("rebind: %d %q", st, newKey)
	}
	if st, _, _ := moduleWithHeader(t, e, srvTok, dbKey, "role=server&os=linux&site=hq&id=db01"); st != 403 {
		t.Fatalf("old key still valid: %d", st)
	}
}

// Agents installed before 0.1.17 send no key: they keep working (bound by kind) until keys are required,
// and get their key when reinstalled.
func TestAgentBindingLegacy(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	ctx := context.Background()
	tid := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	tok := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "servers"}, 201).body["token"].(string)

	// fresh installations require keys from the start
	if r := a.expect("GET", "/api/v1/settings/agent-keys", nil, 200); r.body["requireKey"] != true {
		t.Fatalf("%s", r.raw)
	}
	if st, raw, _ := moduleWithHeader(t, e, tok, "", "role=server&id=old01"); st != 403 || !strings.Contains(raw, "installer again") {
		t.Fatalf("keyless agent accepted: %d %s", st, raw)
	}
	a.expect("PUT", "/api/v1/settings/agent-keys", map[string]any{"requireKey": false}, 200)

	// an agent registered before the update (bound by kind, no key)
	tokAuth, err := e.st.AgentTokenByHash(ctx, auth.HashToken(tok))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.ClaimAgent(ctx, "acme", "old01", "server", nil, tokAuth.ID); err != nil {
		t.Fatal(err)
	}
	if st, _, hdr := moduleWithHeader(t, e, tok, "", "role=server&id=old01"); st != 200 || hdr.Get(agentcfg.KeyHeader) != "" {
		t.Fatalf("legacy agent: %d", st)
	}
	// unknown keyless agents are bound by kind
	if st, _, _ := moduleWithHeader(t, e, tok, "", "role=server&id=old02"); st != 200 {
		t.Fatalf("new legacy agent: %d", st)
	}
	if ag := agentByName(t, a, "old02"); ag["bound"] != true || ag["hasKey"] != false {
		t.Fatalf("%v", ag)
	}

	// reinstalled with the current installer: old01 gets its key, from then on it is required
	st, _, hdr := moduleWithHeader(t, e, tok, agentcfg.KeyRequest, "role=server&id=old01")
	key := hdr.Get(agentcfg.KeyHeader)
	if st != 200 || key == "" {
		t.Fatalf("upgrade: %d", st)
	}
	if st, _, _ := moduleWithHeader(t, e, tok, "", "role=server&id=old01"); st != 403 {
		t.Fatalf("keyless request after upgrade: %d", st)
	}
	if st, _, _ := moduleWithHeader(t, e, tok, agentcfg.KeyRequest, "role=server&id=old01"); st != 403 {
		t.Fatalf("second upgrade: %d", st)
	}
	if st, _, _ := moduleWithHeader(t, e, tok, key, "role=server&id=old01"); st != 200 {
		t.Fatalf("with key: %d", st)
	}

	// requiring keys locks out the remaining keyless agent
	a.expect("PUT", "/api/v1/settings/agent-keys", map[string]any{"requireKey": true}, 200)
	if st, _, _ := moduleWithHeader(t, e, tok, "", "role=server&id=old02"); st != 403 {
		t.Fatalf("keyless agent with keys required: %d", st)
	}
	if st, _, _ := moduleWithHeader(t, e, tok, key, "role=server&id=old01"); st != 200 {
		t.Fatalf("keyed agent with keys required: %d", st)
	}
}

// moduleWithHeader fetches a module like an updater with the given agent key ("" = none).
func moduleWithHeader(t *testing.T, e *env, tok, key, query string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+"/agent/module?"+query, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if key != "" {
		req.Header.Set(agentcfg.KeyHeader, key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw), res.Header
}

func agentByName(t *testing.T, a *client, id string) map[string]any {
	t.Helper()
	var out struct{ Agents []map[string]any }
	_ = json.Unmarshal(a.expect("GET", "/api/v1/agents", nil, 200).raw, &out)
	for _, x := range out.Agents {
		if x["agentId"] == id {
			return x
		}
	}
	t.Fatalf("agent %s not listed", id)
	return nil
}
