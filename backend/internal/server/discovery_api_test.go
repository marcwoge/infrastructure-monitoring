// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/store"
)

func TestOneClickMonitoring(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	agent := func(id string, found ...string) store.Agent {
		ag, err := e.st.UpsertAgent(ctx, store.Agent{Tenant: "acme", AgentID: id, Name: id, Kind: "server", OS: "linux"})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.st.SetAgentDiscovered(ctx, ag.ID, agentcfg.ParseFound(join(found))); err != nil {
			t.Fatal(err)
		}
		return ag
	}
	web1 := agent("web1", "docker", "nginx", "postgres")
	web2 := agent("web2", "docker", "docker-access", "nginx")

	l := a.expect("GET", "/api/v1/agents", nil, 200)
	if !bytes.Contains(l.raw, []byte(`"key":"nginx"`)) || !bytes.Contains(l.raw, []byte(`"needsAccess":true`)) {
		t.Fatalf("%s", l.raw)
	}
	path := func(ag store.Agent) string { return "/api/v1/agents/" + itoa(ag.ID) + "/monitor" }

	// Docker needs access granted on the server itself
	if r := a.call("POST", path(web1), map[string]string{"service": "docker"}); r.status != 409 || r.body["error"] != "docker_access" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if r := a.call("POST", path(web1), map[string]string{"service": "iis"}); r.status != 422 {
		t.Fatalf("IIS on Linux: %d", r.status)
	}
	// one profile per tenant and service, extended by further systems
	a.expect("POST", path(web1), map[string]string{"service": "nginx"}, 200)
	r := a.expect("POST", path(web2), map[string]string{"service": "nginx"}, 200)
	if r.body["profile"] != "Auto: nginx (acme)" {
		t.Fatalf("%s", r.raw)
	}
	a.expect("POST", path(web2), map[string]string{"service": "docker"}, 200)
	// database: own profile with the passwordless local connection
	a.expect("POST", path(web1), map[string]string{"service": "postgres"}, 200)

	profiles, _ := e.st.ListProfiles(ctx)
	byName := map[string]store.Profile{}
	for _, p := range profiles {
		byName[p.Name] = p
	}
	ng := byName["Auto: nginx (acme)"]
	var mods []agentcfg.Module
	_ = json.Unmarshal(ng.Modules, &mods)
	if len(ng.Hosts) != 2 || ng.TenantID == nil || ng.OS != "linux" || len(mods) != 1 || mods[0].Paths[0] != "/var/log/nginx/*.log" {
		t.Fatalf("%+v %+v", ng, mods)
	}
	pg := byName["Auto: PostgreSQL – web1"]
	secrets := agentcfg.ProfileSecrets{}
	_ = json.Unmarshal(pg.Modules, &mods)
	if err := e.srv.opt.Vault.OpenRow(store.TableProfiles, pg.ID, pg.Secret, &secrets); err != nil || secrets[mods[0].Key]["dsn"] != "postgresql:///postgres?host=/var/run/postgresql&sslmode=disable" {
		t.Fatalf("%v %+v", err, secrets)
	}
	// nothing left to suggest
	if l := a.expect("GET", "/api/v1/agents", nil, 200); bytes.Contains(l.raw, []byte(`"key":"nginx"`)) || bytes.Contains(l.raw, []byte(`"key":"postgres"`)) {
		t.Fatalf("%s", l.raw)
	}
}

func join(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ","
		}
		out += x
	}
	return out
}
