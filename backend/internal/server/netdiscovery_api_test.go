// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/discovery"
	"ironwatch/internal/store"
)

func TestNetworkDiscovery(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()
	acme := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	other := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201).body["id"].(float64))
	token := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": acme, "name": "site", "kind": "collector"}, 201).body["token"].(string)
	otherToken := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": other, "name": "x", "kind": "collector"}, 201).body["token"].(string)
	for _, c := range []struct{ token, id string }{{token, "collector-hq"}, {otherToken, "collector-other"}} {
		if st, _ := agentCall(t, e, c.token, "GET", "/agent/module?role=collector&site=hq&id="+c.id, nil); st != 200 {
			t.Fatalf("collector registration: %d", st)
		}
	}

	// configuration: private ranges of at most /22, collectors of the tenant only
	site := map[string]any{"tenant": "acme", "collector": "collector-hq", "enabled": true, "subnets": []string{"192.168.10.0/24"},
		"exclude": []string{"192.168.10.1"}, "ports": []int{22, 443, 8006}, "snmp": []map[string]string{{"version": "2c", "community": "s3cret-community"}}}
	for field, bad := range map[string]map[string]any{
		"subnets":   {"subnets": []string{"203.0.113.0/24"}},
		"collector": {"collector": "collector-other"},
		"ports":     {"ports": []int{70000}},
		"snmp.0":    {"snmp": []map[string]string{{"version": "3"}}},
	} {
		in := map[string]any{}
		for k, v := range site {
			in[k] = v
		}
		for k, v := range bad {
			in[k] = v
		}
		if r := a.call("POST", "/api/v1/discovery/sites", in); r.body["field"] != field {
			t.Fatalf("%s: %s", field, r.raw)
		}
	}
	if r := a.call("POST", "/api/v1/discovery/sites", map[string]any{"tenant": "acme", "collector": "collector-hq", "subnets": []string{"10.0.0.0/21"}}); r.body["field"] != "subnets" ||
		!strings.Contains(r.body["message"].(string), "/22") {
		t.Fatalf("size limit: %s", r.raw)
	}
	// the central collector (platform tenant, no runner) is neither offered nor accepted
	if st, raw := agentCall(t, e, "central-secret", "GET", "/agent/module?role=collector&id=central", nil); st != 200 {
		t.Fatalf("central collector registration: %d %s", st, raw)
	}
	if r := a.call("POST", "/api/v1/discovery/sites", map[string]any{"tenant": "platform", "collector": "central", "subnets": []string{"192.168.10.0/24"}}); r.body["field"] != "collector" ||
		!strings.Contains(r.body["message"].(string), "central collector") {
		t.Fatalf("central collector: %s", r.raw)
	}
	if r := a.expect("GET", "/api/v1/discovery/sites", nil, 200); strings.Contains(string(r.raw), `"collector":"central"`) {
		t.Fatalf("central collector offered: %s", r.raw)
	}
	id := int64(a.expect("POST", "/api/v1/discovery/sites", site, 200).body["id"].(float64))
	a.expect("POST", "/api/v1/discovery/sites", site, 422) // one configuration per collector
	list := a.expect("GET", "/api/v1/discovery/sites", nil, 200)
	if strings.Contains(string(list.raw), "s3cret-community") || !strings.Contains(string(list.raw), `"snmpCount":1`) ||
		!strings.Contains(string(list.raw), `"intervalHours":24`) || !strings.Contains(string(list.raw), `"alertUnknown":false`) {
		t.Fatalf("sites: %s", list.raw)
	}
	// a new range with stored credentials: enter them again
	if r := a.call("PUT", "/api/v1/discovery/sites/"+itoa(id), map[string]any{"enabled": true, "subnets": []string{"192.168.10.0/24", "192.168.11.0/24"}}); r.body["error"] != "secret_required" {
		t.Fatalf("credentials kept for a new range: %s", r.raw)
	}

	// so would removing an exclusion
	if r := a.call("PUT", "/api/v1/discovery/sites/"+itoa(id), map[string]any{"enabled": true, "subnets": []string{"192.168.10.0/24"}}); r.body["error"] != "secret_required" {
		t.Fatalf("credentials kept for an address no longer excluded: %s", r.raw)
	}
	// and a range larger than a run may scan is refused
	if r := a.call("PUT", "/api/v1/discovery/sites/"+itoa(id), map[string]any{"enabled": true, "subnets": []string{"192.168.8.0/22"},
		"rate": 1}); r.body["field"] != "rate" {
		t.Fatalf("estimate: %s", r.raw)
	}

	// the collector claims the run once; other collectors and tenants get nothing
	claim := func(tok, collector string) *discovery.Job {
		st, raw := agentCall(t, e, tok, "POST", "/agent/discovery/claim?id="+collector, nil)
		if st != 200 {
			t.Fatalf("claim %s: %d %s", collector, st, raw)
		}
		var r struct{ Job *discovery.Job }
		_ = json.Unmarshal(raw, &r)
		return r.Job
	}
	if j := claim(otherToken, "collector-other"); j != nil {
		t.Fatalf("other tenant got a job: %+v", j)
	}
	job := claim(token, "collector-hq")
	if job == nil || job.Site != id || job.Subnets[0] != "192.168.10.0/24" || len(job.SNMP) != 1 || job.SNMP[0].Community != "s3cret-community" || job.Rate != discovery.DefaultRate {
		t.Fatalf("job: %+v", job)
	}
	if j := claim(token, "collector-hq"); j != nil {
		t.Fatal("run handed out twice")
	}
	if st, _ := agentCall(t, e, "iw_"+strings.Repeat("0", 48), "POST", "/agent/discovery/claim?id=collector-hq", nil); st != 401 {
		t.Fatalf("bad token: %d", st)
	}

	// a report: only addresses in the range (not excluded) and ports of the list are kept
	rep := discovery.Report{Site: id, Scanned: 253, Started: time.Now(), Finished: time.Now(), Devices: []discovery.Found{
		{IP: "192.168.10.20", MAC: "00-11-32-AA-BB-CC", Hostname: "nas01.example.org", Ports: []int{443, 5000}},
		{IP: "192.168.10.21", Ports: []int{22, 8006}},
		{IP: "192.168.10.30", MAC: "00:00:0c:01:02:03", SNMP: &discovery.SNMPIdentity{Name: "sw01", Descr: "Cisco IOS\x00 Software", ObjectID: "1.3.6.1.4.1.9.1.1"}},
		{IP: "192.168.10.1", MAC: "00:00:0c:09:09:09"}, // excluded
		{IP: "10.9.9.9"}, // not in the range
		{IP: "192.168.10.20", MAC: "00:11:32:aa:bb:cc"}, // duplicate
	}}
	if st, _ := agentCall(t, e, otherToken, "POST", "/agent/discovery/report?id=collector-other", rep); st != 403 {
		t.Fatalf("report for a foreign site: %d", st)
	}
	if st, raw := agentCall(t, e, token, "POST", "/agent/discovery/report?id=collector-hq", rep); st != 204 {
		t.Fatalf("report: %d %s", st, raw)
	}
	var devs struct {
		Devices []discoveredView `json:"devices"`
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/discovery/devices?site="+itoa(id), nil, 200).raw, &devs)
	if len(devs.Devices) != 3 {
		t.Fatalf("devices: %+v", devs.Devices)
	}
	nas, hv, sw := devs.Devices[0], devs.Devices[1], devs.Devices[2]
	if nas.IP != "192.168.10.20" || nas.MAC != "00:11:32:aa:bb:cc" || !strings.Contains(strings.ToLower(nas.Vendor), "synology") ||
		nas.Type != discovery.TypeNAS || len(nas.Packages) != 1 || nas.Packages[0].ID != "synology-dsm" || len(nas.Ports) != 1 || !nas.InLastRun || nas.Status != "new" {
		t.Fatalf("nas: %+v", nas)
	}
	if hv.MAC != "" || len(hv.Packages) != 1 || hv.Packages[0].ID != "proxmox-ve" || hv.Packages[0].Port != 8006 {
		t.Fatalf("hv: %+v", hv)
	}
	if sw.SNMPName != "sw01" || sw.SNMPDescr != "Cisco IOS Software" || sw.Type != discovery.TypeNetwork {
		t.Fatalf("switch: %+v", sw)
	}
	if r := a.expect("GET", "/api/v1/discovery/sites", nil, 200); !strings.Contains(string(r.raw), `"lastFound":3`) || !strings.Contains(string(r.raw), `"lastScanned":253`) {
		t.Fatalf("site after report: %s", r.raw)
	}

	// tenant isolation: a viewer of another tenant sees nothing and an operator there cannot change the status
	u := a.expect("POST", "/api/v1/users", map[string]any{"username": "op-other", "role": "operator", "tenants": []string{"other"}}, 201)
	op := e.client()
	op.expect("POST", "/api/v1/auth/login", map[string]string{"username": "op-other", "password": u.body["temporaryPassword"].(string)}, 200)
	op.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": u.body["temporaryPassword"].(string), "newPassword": "operator-own-password"}, 200)
	if r := op.expect("GET", "/api/v1/discovery/devices", nil, 200); strings.Contains(string(r.raw), "192.168.10") {
		t.Fatalf("devices leaked to another tenant: %s", r.raw)
	}
	op.expect("PUT", "/api/v1/discovery/devices/"+itoa(nas.ID), map[string]string{"status": "ignored"}, 404)
	op.expect("GET", "/api/v1/discovery/sites", nil, 403)

	// the alert: off by default; switched on, every unreviewed device that is not monitored counts
	if list, err := e.srv.UnknownDevices(ctx); err != nil || len(list) != 0 {
		t.Fatalf("alert off: %v %+v", err, list)
	}
	a.expect("PUT", "/api/v1/discovery/sites/"+itoa(id), map[string]any{"enabled": true, "subnets": []string{"192.168.10.0/24"},
		"exclude": []string{"192.168.10.1"}, "ports": []int{22, 443, 8006}, "alertUnknown": true}, 200)
	if _, err := e.st.SaveDevice(ctx, store.Device{TenantID: acme, Name: "sw01", Address: "192.168.10.30", SNMPVersion: "2c", Modules: "system", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a.expect("PUT", "/api/v1/discovery/devices/"+itoa(hv.ID), map[string]string{"status": "known"}, 204)
	a.expect("PUT", "/api/v1/discovery/devices/"+itoa(hv.ID), map[string]string{"status": "bogus"}, 422)
	unknown, err := e.srv.UnknownDevices(ctx)
	if err != nil || len(unknown) != 1 || unknown[0].IP != "192.168.10.20" || unknown[0].Collector != "collector-hq" || unknown[0].Type != discovery.TypeNAS {
		t.Fatalf("unknown devices: %v %+v", err, unknown)
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/discovery/devices", nil, 200).raw, &devs)
	if !devs.Devices[2].Monitored || devs.Devices[0].Monitored {
		t.Fatalf("monitored: %+v", devs.Devices)
	}
	// review of the whole site
	if r := a.expect("POST", "/api/v1/discovery/sites/"+itoa(id)+"/acknowledge", nil, 200); r.body["devices"].(float64) != 2 {
		t.Fatalf("acknowledge: %s", r.raw)
	}
	if list, _ := e.srv.UnknownDevices(ctx); len(list) != 0 {
		t.Fatalf("after review: %+v", list)
	}

	// "Run now" hands out a new run; a device with a new address from DHCP stays the same device (and alert)
	a.expect("POST", "/api/v1/discovery/sites/"+itoa(id)+"/run", nil, 204)
	if claim(token, "collector-hq") == nil {
		t.Fatal("requested run not handed out")
	}
	a.expect("PUT", "/api/v1/discovery/devices/"+itoa(nas.ID), map[string]string{"status": "new"}, 204)
	if st, _ := agentCall(t, e, token, "POST", "/agent/discovery/report?id=collector-hq", discovery.Report{Site: id,
		Devices: []discovery.Found{{IP: "192.168.10.99", MAC: "00:11:32:aa:bb:cc"}}}); st != 204 {
		t.Fatal(st)
	}
	unknown, _ = e.srv.UnknownDevices(ctx)
	if len(unknown) != 1 || unknown[0].Ident != "00:11:32:aa:bb:cc" || unknown[0].IP != "192.168.10.99" {
		t.Fatalf("address changed: %+v", unknown)
	}
	if r := a.expect("GET", "/api/v1/discovery/devices?site="+itoa(id), nil, 200); strings.Count(string(r.raw), `"ident"`) != 3 {
		t.Fatalf("new row for a new address: %s", r.raw)
	}

	a.expect("DELETE", "/api/v1/discovery/sites/"+itoa(id), nil, 204)
	if r := a.expect("GET", "/api/v1/discovery/devices", nil, 200); strings.Contains(string(r.raw), "192.168") {
		t.Fatalf("devices of a deleted site: %s", r.raw)
	}
}

func TestMonitoredIndex(t *testing.T) {
	m := monitored{}
	m.add("acme", "https://HV01.example.org:8006")
	m.add("acme", "192.168.1.5:161")
	m.add("acme", "web01")
	for _, c := range []struct {
		d    store.DiscoveredDevice
		want bool
	}{
		{store.DiscoveredDevice{Tenant: "acme", IP: "192.168.1.9", Hostname: "hv01.example.org"}, true},
		{store.DiscoveredDevice{Tenant: "acme", IP: "192.168.1.5"}, true},
		{store.DiscoveredDevice{Tenant: "acme", IP: "192.168.1.7", Hostname: "web01.example.org"}, true},
		{store.DiscoveredDevice{Tenant: "other", IP: "192.168.1.5"}, false},
		{store.DiscoveredDevice{Tenant: "acme", IP: "192.168.1.6", SNMPName: "sw01"}, false},
	} {
		if got := m.has(c.d); got != c.want {
			t.Errorf("%+v: %v", c.d, got)
		}
	}
	if clip("a\x01b\x7fc  ", 10) != "abc" || clip("äöü", 3) != "ä" {
		t.Fatal("clip")
	}
}
