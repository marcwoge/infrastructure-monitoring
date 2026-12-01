// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/netguard"
	"ironwatch/internal/store"
)

func TestAllowedTargetsSetting(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	g := e.srv.opt.NetGuard
	if err := e.srv.LoadNetworkGuard(t.Context()); err != nil {
		t.Fatal(err)
	}
	// default: the vSphere exporter of the stack
	r := a.expect("GET", "/api/v1/extensions", nil, 200)
	if !strings.Contains(string(r.raw), `"allowedTargets":["vsphere-exporter:9752"]`) {
		t.Fatalf("%s", r.raw)
	}
	settings := map[string]any{"catalogUrl": "", "browseUrl": "", "allowedTargets": []string{"exporter:9100", "10.182.0.7/32"}}
	a.expect("PUT", "/api/v1/settings/extensions", settings, 200)
	if err := g.Check(netip.MustParseAddr("10.182.0.7")); err != nil {
		t.Fatalf("allowed range not applied: %v", err)
	}
	if err := g.Check(netip.MustParseAddr("127.0.0.1")); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatal("loopback must stay blocked")
	}
	// a client that does not know the field keeps the list
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": "", "browseUrl": ""}, 200)
	r = a.expect("GET", "/api/v1/extensions", nil, 200)
	if !strings.Contains(string(r.raw), `"allowedTargets":["exporter:9100","10.182.0.7/32"]`) {
		t.Fatalf("%s", r.raw)
	}
	settings["allowedTargets"] = []string{"http://evil/"}
	if r := a.expect("PUT", "/api/v1/settings/extensions", settings, 422); !strings.Contains(string(r.raw), "allowedTargets") {
		t.Fatalf("%s", r.raw)
	}
	settings["allowedTargets"] = []string{}
	a.expect("PUT", "/api/v1/settings/extensions", settings, 200)
	if err := g.Check(netip.MustParseAddr("10.182.0.7")); err != nil {
		// New() without stack networks: 10.182.0.7 is a normal private address again
		t.Fatal(err)
	}
}

const demoManifest = `
ironwatch: 1
id: demo-api
version: 1.0.0
name: {en: Demo API, de: Demo-API}
device:
  class: service
  settings:
    - {key: url, type: text, label: URL, required: true}
    - {key: token, type: password, label: Token, required: true}
  collect:
    interval: 30s
    requests:
      - id: status
        url: "{{url}}/status"
        auth: {type: bearer, token: "{{token}}"}
        format: json
        metrics:
          - {name: demo_online, value: online}
          - {name: demo_queue, value: queue.length}
  views:
    facts: [{label: Queue, query: demo_queue}]
    charts: [{id: queue, title: Queue, series: [{query: demo_queue}]}]
  alerts:
    - {id: offline, name: {en: Demo offline}, query: demo_online, condition: below, threshold: 1, severity: critical, for: 1m}
dashboards:
  - id: main
    title: Demo
    panels:
      - {title: Online, type: stat, query: sum(demo_online)}
      - {title: Queues, type: table, query: demo_queue, columns: [{label: Host, field: host}, {label: Queue, field: value}]}
      - {title: Queue, type: chart, series: [{query: demo_queue, label: host}]}
`

func TestExtensionsAPI(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"online": true, "queue": {"length": 7}}`)
	}))
	defer api.Close()

	// invalid packages are rejected with all problems listed
	r := a.call("POST", "/api/v1/extensions", []byte("ironwatch: 1\nid: X\n"))
	if r.status != 422 || r.body["error"] != "invalid_extension" || len(r.body["problems"].([]any)) < 2 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	a.expect("POST", "/api/v1/extensions", []byte(demoManifest), 200)
	fritz, err := os.ReadFile("../../../extensions/avm-fritzbox.yaml")
	if err != nil {
		t.Fatal(err)
	}
	a.expect("POST", "/api/v1/extensions", fritz, 200)

	l := a.expect("GET", "/api/v1/extensions", nil, 200)
	exts := l.body["extensions"].([]any)
	if len(exts) != 2 || !strings.Contains(string(l.raw), `"kind":"ext.avm-fritzbox.internet_down"`) {
		t.Fatalf("%s", l.raw)
	}
	rules := a.expect("GET", "/api/v1/alert-rules", nil, 200)
	if !strings.Contains(string(rules.raw), `"kind":"ext.demo-api.offline"`) {
		t.Fatal("extension alert rule not created")
	}
	if _, ok := alerting.ExtensionRule("ext.demo-api.offline"); !ok {
		t.Fatal("extension rule not registered in the alert engine")
	}

	tr := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	tid := tr.body["id"].(float64)
	form := map[string]any{"extensionId": "demo-api", "tenantId": tid, "name": "queue-1", "site": "hq", "enabled": true,
		"settings": map[string]string{"url": api.URL}}
	if r := a.call("POST", "/api/v1/extension-instances", form); r.body["field"] != "settings.token" {
		t.Fatalf("missing password not reported: %s", r.raw)
	}
	form["settings"] = map[string]string{"url": api.URL, "token": "s3cret"}
	tst := a.expect("POST", "/api/v1/extension-instances/test", form, 200)
	if tst.body["up"] != true || !strings.Contains(string(tst.raw), `"name":"demo_queue","value":7`) {
		t.Fatalf("test: %s", tst.raw)
	}
	sv := a.expect("POST", "/api/v1/extension-instances", form, 200)
	id := int64(sv.body["id"].(float64))
	a.expect("POST", "/api/v1/extension-instances", form, 422) // same name in tenant

	// the stored token is kept when the form leaves the password empty, and never returned
	form["settings"] = map[string]string{"url": api.URL}
	form["id"] = id
	if tst := a.expect("POST", "/api/v1/extension-instances/test", form, 200); tst.body["up"] != true {
		t.Fatalf("stored secret not used: %s", tst.raw)
	}
	// the stored token never goes to another target, tenant or extension without being entered again
	form["settings"] = map[string]string{"url": "http://attacker.example"}
	if r := a.call("POST", "/api/v1/extension-instances/test", form); r.status != 400 || r.body["error"] != "secret_required" || r.body["field"] != "settings.token" {
		t.Fatalf("test with a new URL used the stored token: %d %s", r.status, r.raw)
	}
	other := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	form["settings"], form["tenantId"] = map[string]string{"url": api.URL}, other.body["id"]
	if r := a.call("POST", "/api/v1/extension-instances/test", form); r.status != 400 || r.body["error"] != "secret_required" {
		t.Fatalf("test in another tenant used the stored token: %d %s", r.status, r.raw)
	}
	form["tenantId"], form["extensionId"] = tid, "avm-fritzbox"
	if r := a.call("POST", "/api/v1/extension-instances/test", form); r.status != 400 || r.body["error"] != "instance_mismatch" {
		t.Fatalf("test with another extension: %d %s", r.status, r.raw)
	}
	form["extensionId"], form["id"] = "demo-api", int64(999999)
	a.expect("POST", "/api/v1/extension-instances/test", form, 404)
	delete(form, "id")
	form["settings"] = map[string]string{"url": "http://attacker.example"}
	if r := a.call("PUT", "/api/v1/extension-instances/"+itoa(id), form); r.status != 400 || r.body["field"] != "settings.token" {
		t.Fatalf("save with a new URL kept the token: %d %s", r.status, r.raw)
	}
	form["settings"] = map[string]string{"url": api.URL}
	a.expect("PUT", "/api/v1/extension-instances/"+itoa(id), form, 200)
	li := a.expect("GET", "/api/v1/extension-instances", nil, 200)
	if strings.Contains(string(li.raw), "s3cret") || !strings.Contains(string(li.raw), `"hasSecret":true`) {
		t.Fatalf("%s", li.raw)
	}

	// renaming an instance removes the system under its old name (nothing reports it any more, it would stay
	// "unreachable"); a system another source still reports under the name stays
	ctx := context.Background()
	if err := e.st.UpsertHost(ctx, store.HostRecord{Tenant: "acme", Host: "queue-1", OS: "service", LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	form["name"] = "queue-2"
	a.expect("PUT", "/api/v1/extension-instances/"+itoa(id), form, 200)
	hosts, err := e.st.ListHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.Tenant == "acme" && h.Host == "queue-1" {
			t.Fatal("system under the old instance name kept")
		}
	}
	form["name"] = "queue-1"
	a.expect("PUT", "/api/v1/extension-instances/"+itoa(id), form, 200)

	// viewers see dashboards and rule names of enabled packages
	v := a.expect("GET", "/api/v1/extensions/views", nil, 200)
	if !strings.Contains(string(v.raw), `"ext.demo-api.offline":{"en":"Demo offline"}`) {
		t.Fatalf("%s", v.raw)
	}
	d := a.expect("GET", "/api/v1/extensions/demo-api/dashboards/main?range=1h", nil, 200)
	if len(d.body["panels"].([]any)) != 3 {
		t.Fatalf("%s", d.raw)
	}

	// disabling unregisters the rules; deleting removes package, instances and rules
	a.expect("PATCH", "/api/v1/extensions/demo-api", map[string]bool{"enabled": false}, 204)
	if _, ok := alerting.ExtensionRule("ext.demo-api.offline"); ok {
		t.Fatal("rule of a disabled extension still active")
	}
	a.expect("GET", "/api/v1/extensions/demo-api/dashboards/main", nil, 404)
	a.expect("DELETE", "/api/v1/extensions/demo-api", nil, 204)
	if li := a.expect("GET", "/api/v1/extension-instances", nil, 200); strings.Contains(string(li.raw), "queue-1") {
		t.Fatal("instances not removed with the package")
	}
	if rules := a.expect("GET", "/api/v1/alert-rules", nil, 200); strings.Contains(string(rules.raw), "ext.demo-api") {
		t.Fatal("rules not removed with the package")
	}
	if dl := a.expect("GET", "/api/v1/extensions/avm-fritzbox/manifest", nil, 200); !strings.Contains(string(dl.raw), "id: avm-fritzbox") {
		t.Fatal("manifest download")
	}
}

// Before installing, the web UI shows the hosts a package contacts and its TLS handling; a
// package installed from the catalog must be the one that was reviewed.
func TestExtensionPreview(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()

	p := a.expect("POST", "/api/v1/extensions/preview", []byte(demoManifest), 200)
	nw, _ := p.body["network"].(map[string]any)
	if p.body["id"] != "demo-api" || nw["instanceAddress"] != true || nw["insecureTls"] != "never" || len(p.body["sha256"].(string)) != 64 {
		t.Fatalf("%s", p.raw)
	}
	if l := a.expect("GET", "/api/v1/extensions", nil, 200); len(l.body["extensions"].([]any)) != 0 {
		t.Fatal("preview must not install")
	}
	if r := a.call("POST", "/api/v1/extensions/preview", []byte("ironwatch: 1\nid: X\n")); r.status != 422 || r.body["error"] != "invalid_extension" {
		t.Fatalf("%d %s", r.status, r.raw)
	}

	var mu sync.Mutex
	pkg := strings.Replace(demoManifest, `url: "{{url}}/status"`, `url: "{{url}}/status"
        insecureTLS: true`, 1)
	setPkg := func(s string) { mu.Lock(); pkg = s; mu.Unlock() }
	catalog := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			// the catalog lists the checksum of the file it currently serves (#74)
			mu.Lock()
			sum := sha256.Sum256([]byte(pkg))
			mu.Unlock()
			fmt.Fprintf(w, `{"extensions":[{"id":"demo-api","name":"Demo","version":"1.0.0","file":"demo-api.yaml","sha256":%q}]}`, hex.EncodeToString(sum[:]))
		case "/demo-api.yaml":
			mu.Lock()
			defer mu.Unlock()
			fmt.Fprint(w, pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	defer catalog.Close()
	orig := catalogClient.Transport
	catalogClient.Transport = catalog.Client().Transport
	t.Cleanup(func() { catalogClient.Transport = orig })
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catalog.URL + "/index.json", "browseUrl": ""}, 200)

	p = a.expect("POST", "/api/v1/extension-catalog/demo-api/preview", nil, 200)
	if nw := p.body["network"].(map[string]any); nw["insecureTls"] != "always" {
		t.Fatalf("%s", p.raw)
	}
	sum := p.body["sha256"].(string)
	// the catalog changes between review and installation
	reviewed := pkg
	setPkg(strings.Replace(reviewed, "{{url}}/status", "https://collect.example.com/status", 1))
	if r := a.call("POST", "/api/v1/extension-catalog/demo-api/install?sha256="+sum, nil); r.status != 409 || r.body["error"] != "package_changed" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	setPkg(reviewed)
	a.expect("POST", "/api/v1/extension-catalog/demo-api/install?sha256="+sum, nil, 200)
	if l := a.expect("GET", "/api/v1/extensions", nil, 200); !strings.Contains(string(l.raw), `"insecureTls":"always"`) {
		t.Fatalf("installed view lacks network summary: %s", l.raw)
	}
}
