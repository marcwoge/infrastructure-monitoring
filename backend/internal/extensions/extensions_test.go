// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"crypto/md5" //nolint:gosec // digest test server
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fakeFritzBox answers the TR-064 actions used by the AVM FRITZ!Box package and
// requires HTTP digest authentication like the real device (except for the UPnP IGD URL).
func fakeFritzBox(t *testing.T, user, pass string) *httptest.Server {
	t.Helper()
	const realm, nonce = "F!Box SOAP-Auth", "4B5A1C2D3E4F"
	fields := map[string]map[string]string{
		"DeviceInfo:1#GetInfo":                               {"NewModelName": "FRITZ!Box 7590", "NewSoftwareVersion": "154.08.00", "NewUpTime": "86400"},
		"WANCommonInterfaceConfig:1#GetCommonLinkProperties": {"NewWANAccessType": "DSL", "NewLayer1UpstreamMaxBitRate": "40000000", "NewLayer1DownstreamMaxBitRate": "100000000", "NewPhysicalLinkStatus": "Up"},
		"WANCommonInterfaceConfig:1#GetTotalBytesReceived":   {"NewTotalBytesReceived": "123456789"},
		"WANCommonInterfaceConfig:1#GetTotalBytesSent":       {"NewTotalBytesSent": "23456789"},
		"WANCommonInterfaceConfig:1#GetAddonInfos":           {"NewByteSendRate": "1000", "NewByteReceiveRate": "50000", "NewX_AVM_DE_TotalBytesSent64": "9999999999", "NewX_AVM_DE_TotalBytesReceived64": "88888888888"},
		"WANPPPConnection:1#GetInfo":                         {"NewConnectionStatus": "Connected", "NewUptime": "3600", "NewExternalIPAddress": "203.0.113.7"},
		"WANDSLInterfaceConfig:1#GetInfo":                    {"NewStatus": "Up", "NewUpstreamCurrRate": "40000", "NewDownstreamCurrRate": "100000", "NewUpstreamMaxRate": "45000", "NewDownstreamMaxRate": "120000", "NewUpstreamNoiseMargin": "90", "NewDownstreamNoiseMargin": "75", "NewUpstreamAttenuation": "120", "NewDownstreamAttenuation": "130"},
		"Hosts:1#GetHostNumberOfEntries":                     {"NewHostNumberOfEntries": "42"},
		"WLANConfiguration:1#GetTotalAssociations":           {"NewTotalAssociations": "7"},
		"WLANConfiguration:2#GetTotalAssociations":           {"NewTotalAssociations": "5"},
	}
	h := func(s string) string { sum := md5.Sum([]byte(s)); return hex.EncodeToString(sum[:]) } //nolint:gosec
	param := regexp.MustCompile(`(\w+)="?([^",]*)"?`)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.Header.Get("SOAPAction")
		if !strings.HasPrefix(r.URL.Path, "/igdupnp/") {
			auth := r.Header.Get("Authorization")
			p := map[string]string{}
			for _, m := range param.FindAllStringSubmatch(strings.TrimPrefix(auth, "Digest "), -1) {
				p[m[1]] = m[2]
			}
			want := h(h(user+":"+realm+":"+pass) + ":" + nonce + ":" + p["nc"] + ":" + p["cnonce"] + ":auth:" + h(r.Method+":"+r.URL.RequestURI()))
			if !strings.HasPrefix(auth, "Digest ") || p["response"] != want || p["username"] != user {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Digest realm=%q, nonce=%q, algorithm=MD5, qop="auth"`, realm, nonce))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		if strings.Contains(r.URL.Path, "wanipconnection1") {
			w.WriteHeader(http.StatusInternalServerError) // DSL box: no IP connection service
			return
		}
		key := action[strings.LastIndex(action, ":service:")+len(":service:"):]
		vals, ok := fields[key]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var b strings.Builder
		for k, v := range vals {
			fmt.Fprintf(&b, "<%s>%s</%s>", k, v, k)
		}
		w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
		fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:Response xmlns:u="x">%s</u:Response></s:Body></s:Envelope>`, b.String())
	}))
}

func loadFritzBox(t *testing.T) *Manifest {
	t.Helper()
	data, err := os.ReadFile("../../../extensions/avm-fritzbox.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(data)
	if err != nil {
		t.Fatalf("bundled FRITZ!Box package invalid: %v", err)
	}
	return m
}

func values(samples []Sample) map[string]Sample {
	out := map[string]Sample{}
	for _, s := range samples {
		out[s.Name] = s
	}
	return out
}

func TestFritzBoxPackage(t *testing.T) {
	m := loadFritzBox(t)
	srv := fakeFritzBox(t, "monitor", "s3cret&<pw>")
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	// the package uses port 49000; point it at the test server
	for i := range m.Device.Collect.Requests {
		r := &m.Device.Collect.Requests[i]
		r.URL = strings.Replace(r.URL, "{{address}}:49000", "{{address}}:"+port, 1)
	}

	res := Poll(context.Background(), m.Device, Values{"address": host, "username": "monitor", "password": "s3cret&<pw>"})
	if !res.Up {
		t.Fatalf("not up: %+v", res.Requests)
	}
	got := values(res.Samples)
	for name, want := range map[string]float64{
		"fritzbox_uptime_seconds":                 86400,
		"fritzbox_wan_link_up":                    1,
		"fritzbox_wan_connected":                  1,
		"fritzbox_dsl_sync_downstream_bps":        100e6,
		"fritzbox_dsl_noise_margin_downstream_db": 7.5,
		"fritzbox_receive_rate_bps":               400000,
		"fritzbox_bytes_received_64_total":        88888888888,
		"fritzbox_hosts_known":                    42,
		"fritzbox_wlan5_clients":                  5,
	} {
		if s, ok := got[name]; !ok || s.Value != want {
			t.Errorf("%s = %v (present %v), want %v", name, s.Value, ok, want)
		}
	}
	if l := got["fritzbox_info"].Labels; l["model"] != "FRITZ!Box 7590" || l["firmware"] != "154.08.00" {
		t.Errorf("info labels: %v", l)
	}
	if got["fritzbox_wan_connected"].Labels["ip"] != "203.0.113.7" {
		t.Errorf("ip label: %v", got["fritzbox_wan_connected"].Labels)
	}
	var ipFailed bool
	for _, r := range res.Requests {
		if r.ID == "ip" && r.Error != "" && r.Optional {
			ipFailed = true
		}
	}
	if !ipFailed {
		t.Error("the optional IP connection request should fail on a DSL box without making it down")
	}

	// wrong password: required request fails → down
	bad := Poll(context.Background(), m.Device, Values{"address": host, "username": "monitor", "password": "wrong"})
	if bad.Up || !strings.Contains(bad.Requests[0].Error, "401") {
		t.Fatalf("wrong password must mark the box down: %+v", bad.Requests[0])
	}
}

func TestJSONTextAndPrometheus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"status":{"online":true,"temp":41.5},"nodes":[{"name":"a","cpu":0.25},{"name":"b","cpu":0.5}],"disks":{"sda":{"used":10},"sdb":{"used":20}}}`)
		case "/text":
			fmt.Fprint(w, "load: 1.25\nusers: 3\n")
		case "/metrics":
			fmt.Fprint(w, "# HELP x\nshelly_power_watts{channel=\"0\",host=\"evil\"} 12.5\nshelly_temp 30\nother 1\n")
		}
	}))
	defer srv.Close()
	one := 1.0
	d := &Device{Class: "service", Collect: Collect{Interval: Duration(60e9), Timeout: Duration(5e9), Requests: []Request{
		{ID: "api", Method: "GET", URL: srv.URL + "/api", Format: "json", Auth: &Auth{Type: "bearer", Token: "{{token}}"}, Metrics: []Metric{
			{Name: "svc_online", Value: "status.online"},
			{Name: "svc_temp", Value: "$.status.temp"},
			{Name: "svc_node_cpu", Each: "nodes", Value: "cpu", Scale: 100, Labels: map[string]string{"node": "name"}},
			{Name: "svc_disk_used", Each: "disks", Value: "used", Labels: map[string]string{"disk": "$key"}},
			{Name: "svc_build", Const: &one},
		}},
		{ID: "text", Method: "GET", URL: srv.URL + "/text", Format: "text", Metrics: []Metric{{Name: "svc_load", Regex: `load: (?P<value>[0-9.]+)`}}},
		{ID: "prom", Method: "GET", URL: srv.URL + "/metrics", Format: "prometheus", Include: "^shelly_", Prefix: "x_"},
	}}}
	res := Poll(context.Background(), d, Values{"token": "tok"})
	if !res.Up {
		t.Fatalf("%+v", res.Requests)
	}
	var lines []string
	for _, s := range res.Samples {
		lines = append(lines, fmt.Sprintf("%s%v=%g", s.Name, s.Labels, s.Value))
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{
		"svc_online map[]=1", "svc_temp map[]=41.5", "svc_node_cpu map[node:a]=25", "svc_node_cpu map[node:b]=50",
		"svc_disk_used map[disk:sdb]=20", "svc_build map[]=1", "svc_load map[]=1.25",
		"x_shelly_power_watts map[channel:0 exported_host:evil]=12.5", "x_shelly_temp map[]=30",
	} {
		if !strings.Contains(all, strings.Replace(want, " ", "", 1)) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "other") {
		t.Error("include filter ignored")
	}
}

func TestExpandEscaping(t *testing.T) {
	v := Values{"a": `x&y<"z"`}
	if got := Expand("{{a|xml}} {{ a | url }} {{a|json}} {{missing}}", v); got != `x&amp;y&lt;&#34;z&#34; x%26y%3C%22z%22 x&y<\"z\" ` {
		t.Errorf("Expand = %q", got)
	}
}

func TestValidation(t *testing.T) {
	_, err := Parse([]byte(`
ironwatch: 1
id: Bad_ID
version: x
name: ""
device:
  class: toaster
  settings: [{key: name, type: color, label: x}]
  collect:
    interval: 1s
    requests:
      - {id: r, url: "ftp://x", format: csv}
      - {id: r, url: "http://x", format: json, metrics: [{name: up, value: a, labels: {tenant: a}}]}
  alerts: [{id: a, name: x, query: q, condition: sideways}]
unknownField: 1
`))
	if err == nil {
		t.Fatal("invalid manifest accepted")
	}
	if !strings.Contains(err.Error(), "unknownField") {
		// unknown fields are rejected before validation
		t.Fatalf("unknown field not reported: %v", err)
	}
	_, err = Parse([]byte(`
ironwatch: 1
id: Bad_ID
version: x
name: ""
device:
  class: toaster
  settings: [{key: name, type: color, label: x}]
  collect:
    interval: 1s
    requests:
      - {id: r, url: "ftp://x", format: csv}
      - {id: r, url: "http://x", format: json, metrics: [{name: up, value: a, labels: {tenant: a}}]}
  alerts: [{id: a, name: x, query: q, condition: sideways}]
`))
	ve, ok := err.(*ValidationError)
	if !ok {
		t.Fatalf("expected validation error, got %v", err)
	}
	for _, want := range []string{"id:", "version:", "name:", "device.class", "settings[0].key", "settings[0].type", "interval", "requests[0].url", "requests[0].format", "requests[1].id", "metrics[0].name", "labels.tenant", "condition"} {
		if !strings.Contains(ve.Error(), want) {
			t.Errorf("missing problem %q in %v", want, ve.Problems)
		}
	}
	// JSON is accepted as well
	if _, err := Parse([]byte(`{"ironwatch":1,"id":"demo","version":"1.0","name":{"en":"Demo"},"dashboards":[{"id":"d","title":"D","panels":[{"title":"x","type":"stat","query":"up"}]}]}`)); err != nil {
		t.Fatal(err)
	}
}

// TestBundledCatalog checks every package in extensions/ and that index.json matches them, including the
// sha256 of each file (Ironwatch installs a catalog package only if it matches). After changing a package,
// update the sums with
//
//	IRONWATCH_UPDATE_CATALOG=1 go test -count=1 -p 1 ./internal/extensions ./internal/catalog
//
// (the second package copies extensions/ into the catalog built into the binary).
func TestBundledCatalog(t *testing.T) {
	const index = "../../../extensions/index.json"
	data, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("IRONWATCH_UPDATE_CATALOG") == "1" {
		// rewrite the "sha256" that follows each "file" entry
		entry := regexp.MustCompile(`("file": *"([^"]+)",\s*"sha256": *")[0-9a-f]*(")`)
		updated := entry.ReplaceAllFunc(data, func(m []byte) []byte {
			g := entry.FindSubmatch(m)
			raw, err := os.ReadFile("../../../extensions/" + string(g[2]))
			if err != nil {
				t.Fatal(err)
			}
			return []byte(fmt.Sprintf("%s%x%s", g[1], sha256.Sum256(raw), g[3]))
		})
		if err := os.WriteFile(index, updated, 0o644); err != nil {
			t.Fatal(err)
		}
		data = updated
	}
	var idx struct {
		Extensions []struct{ ID, Version, File, SHA256 string }
	}
	if err := json.Unmarshal(data, &idx); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("../../../extensions/*.yaml")
	if len(files) != len(idx.Extensions) {
		t.Errorf("%d packages but %d catalog entries", len(files), len(idx.Extensions))
	}
	for _, e := range idx.Extensions {
		if e.File != filepath.Base(e.File) {
			t.Errorf("%s: file must lie next to index.json", e.ID)
		}
		raw, err := os.ReadFile("../../../extensions/" + e.File)
		if err != nil {
			t.Errorf("%s: %v", e.ID, err)
			continue
		}
		if sum := fmt.Sprintf("%x", sha256.Sum256(raw)); e.SHA256 != sum {
			t.Errorf("%s: sha256 in index.json is %q, the file has %s (IRONWATCH_UPDATE_CATALOG=1 updates it)", e.File, e.SHA256, sum)
		}
		m, err := Parse(raw)
		if err != nil {
			t.Errorf("%s: %v", e.File, err)
			continue
		}
		if m.ID != e.ID || m.Version != e.Version {
			t.Errorf("%s: catalog says %s %s, package is %s %s", e.File, e.ID, e.Version, m.ID, m.Version)
		}
	}
}

// TestLiveFritzBox polls a real FRITZ!Box when IRONWATCH_LIVE_FRITZBOX is set to its address
// (optionally IRONWATCH_LIVE_FRITZBOX_USER/_PASSWORD). Without login only the UPnP values work.
func TestLiveFritzBox(t *testing.T) {
	addr := os.Getenv("IRONWATCH_LIVE_FRITZBOX")
	if addr == "" {
		t.Skip("IRONWATCH_LIVE_FRITZBOX not set")
	}
	m := loadFritzBox(t)
	res := Poll(context.Background(), m.Device, Values{"address": addr,
		"username": os.Getenv("IRONWATCH_LIVE_FRITZBOX_USER"), "password": os.Getenv("IRONWATCH_LIVE_FRITZBOX_PASSWORD")})
	for _, r := range res.Requests {
		t.Logf("request %-15s status %3d samples %2d error %q warning %q", r.ID, r.Status, r.Samples, r.Error, r.Warning)
	}
	for _, s := range res.Samples {
		t.Logf("  %s %v = %g", s.Name, s.Labels, s.Value)
	}
	t.Logf("up = %v", res.Up)
}

// fakeProxmox answers the Proxmox VE API calls of the package (shapes as returned by PVE 8/9).
func fakeProxmox(t *testing.T, token string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken="+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path + "?" + r.URL.RawQuery {
		case "/api2/json/version?":
			fmt.Fprint(w, `{"data":{"version":"9.2.21","release":"9.2","repoid":"4f6e0ac8"}}`)
		case "/api2/json/cluster/resources?type=node":
			fmt.Fprint(w, `{"data":[{"id":"node/pve01","type":"node","node":"pve01","status":"online","cpu":0.0815,"maxcpu":16,"mem":31138512896,"maxmem":40802189312,"disk":55834574848,"maxdisk":100861726720,"uptime":1209600,"level":""}]}`)
		case "/api2/json/cluster/resources?type=vm":
			fmt.Fprint(w, `{"data":[
				{"id":"qemu/107","type":"qemu","vmid":107,"name":"docker","node":"pve01","status":"running","template":0,"cpu":0.125,"maxcpu":4,"mem":3758096384,"maxmem":13287555072,"disk":0,"maxdisk":85899345920,"uptime":259200,"netin":123456789,"netout":98765432,"diskread":1,"diskwrite":2},
				{"id":"lxc/101","type":"lxc","vmid":101,"name":"wikiLAMP","node":"pve01","status":"stopped","cpu":0,"maxcpu":2,"mem":0,"maxmem":2147483648,"disk":0,"maxdisk":8589934592,"uptime":0,"netin":0,"netout":0},
				{"id":"qemu/9000","type":"qemu","vmid":9000,"name":"debian-template","node":"pve01","status":"stopped","template":1,"cpu":0,"maxcpu":2,"mem":0,"maxmem":2147483648,"disk":0,"maxdisk":10737418240,"uptime":0,"netin":0,"netout":0}]}`)
		case "/api2/json/cluster/resources?type=storage":
			fmt.Fprint(w, `{"data":[{"id":"storage/pve01/dataZFS","type":"storage","storage":"dataZFS","node":"pve01","status":"available","plugintype":"zfspool","shared":0,"disk":429496729600,"maxdisk":1099511627776}]}`)
		case "/api2/json/cluster/backup-info/not-backed-up?":
			fmt.Fprint(w, `{"data":[{"vmid":101,"name":"wikiLAMP","type":"lxc"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestProxmoxPackage(t *testing.T) {
	raw, err := os.ReadFile("../../../extensions/proxmox-ve.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	const id, secret = "ironwatch@pve!monitoring", "0b7c0f5a-1111-2222-3333-444455556666"
	srv := fakeProxmox(t, id+"="+secret)
	defer srv.Close()

	res := Poll(context.Background(), m.Device, Values{"url": srv.URL, "token_id": id, "token_secret": secret, "skip_tls_verify": "true"})
	if !res.Up {
		t.Fatalf("not up: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
		}
	}
	find := func(name, label, value string) *Sample {
		for i, s := range res.Samples {
			if s.Name == name && s.Labels[label] == value {
				return &res.Samples[i]
			}
		}
		return nil
	}
	for _, c := range []struct {
		name, label, value string
		want               float64
	}{
		{"pve_node_up", "node", "pve01", 1},
		{"pve_node_cpu_percent", "node", "pve01", 8.15},
		{"pve_guest_running", "name", "docker", 1},
		{"pve_guest_running", "name", "wikiLAMP", 0},
		{"pve_guest_cpu_percent", "name", "docker", 12.5},
		{"pve_guest_memory_total_bytes", "name", "docker", 13287555072},
		{"pve_storage_used_bytes", "storage", "dataZFS", 429496729600},
		{"pve_guest_not_backed_up", "name", "wikiLAMP", 1},
	} {
		s := find(c.name, c.label, c.value)
		if s == nil || math.Abs(s.Value-c.want) > 1e-9 {
			t.Errorf("%s{%s=%q} = %+v, want %v", c.name, c.label, c.value, s, c.want)
		}
	}
	if s := find("pve_guest_info", "name", "debian-template"); s == nil || s.Labels["template"] != "1" || s.Labels["type"] != "qemu" {
		t.Errorf("template info: %+v", s)
	}
	if s := find("pve_info", "version", "9.2.21"); s == nil {
		t.Error("version missing")
	}

	// a wrong secret is reported as a refused login
	res = Poll(context.Background(), m.Device, Values{"url": srv.URL, "token_id": id, "token_secret": "wrong", "skip_tls_verify": "true"})
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Errorf("wrong token: %+v", res.Requests)
	}
}

// govcExporterOutput is a /metrics page of govc_exporter 1.2.0 (intrinsec/govc-exporter) for a small
// vCenter: two hosts (one not responding), three VMs (one powered off) and two datastores.
const govcExporterOutput = `# HELP go_goroutines Number of goroutines that currently exist.
# TYPE go_goroutines gauge
go_goroutines 14
# HELP govc_ds_accessible datastore accessible
# TYPE govc_ds_accessible gauge
govc_ds_accessible{cluster="Prod",dc="DC1",maintenance_mode="normal",name="ds-ssd01",type="VMFS",vc="vcenter.example.local:443"} 1
govc_ds_accessible{cluster="NONE",dc="DC1",maintenance_mode="normal",name="nfs-backup",type="NFS",vc="vcenter.example.local:443"} 0
# HELP govc_ds_capacity_bytes datastore capacity in bytes
# TYPE govc_ds_capacity_bytes gauge
govc_ds_capacity_bytes{cluster="Prod",dc="DC1",maintenance_mode="normal",name="ds-ssd01",type="VMFS",vc="vcenter.example.local:443"} 2.199023255552e+12
govc_ds_capacity_bytes{cluster="NONE",dc="DC1",maintenance_mode="normal",name="nfs-backup",type="NFS",vc="vcenter.example.local:443"} 0
# HELP govc_ds_free_space_bytes datastore free space in bytes
# TYPE govc_ds_free_space_bytes gauge
govc_ds_free_space_bytes{cluster="Prod",dc="DC1",maintenance_mode="normal",name="ds-ssd01",type="VMFS",vc="vcenter.example.local:443"} 2.19902325555e+11
govc_ds_free_space_bytes{cluster="NONE",dc="DC1",maintenance_mode="normal",name="nfs-backup",type="NFS",vc="vcenter.example.local:443"} 0
# HELP govc_esx_avail_cpu_mhz esx total cpu in mhz
# TYPE govc_esx_avail_cpu_mhz counter
govc_esx_avail_cpu_mhz{cluster="Prod",connection_state="connected",dc="DC1",maintenance_mode="false",name="esx01.example.local",power_state="poweredOn",standby_mode="none",status="green",vc="vcenter.example.local:443",version="8.0.3"} 76800
govc_esx_avail_cpu_mhz{cluster="Prod",connection_state="notResponding",dc="DC1",maintenance_mode="false",name="esx02.example.local",power_state="unknown",standby_mode="none",status="red",vc="vcenter.example.local:443",version="8.0.3"} 76800
# HELP govc_esx_used_cpu_mhz esx cpu usage in mhz
# TYPE govc_esx_used_cpu_mhz gauge
govc_esx_used_cpu_mhz{cluster="Prod",connection_state="connected",dc="DC1",maintenance_mode="false",name="esx01.example.local",power_state="poweredOn",standby_mode="none",status="green",vc="vcenter.example.local:443",version="8.0.3"} 19200
govc_esx_used_cpu_mhz{cluster="Prod",connection_state="notResponding",dc="DC1",maintenance_mode="false",name="esx02.example.local",power_state="unknown",standby_mode="none",status="red",vc="vcenter.example.local:443",version="8.0.3"} 0
# HELP govc_esx_avail_mem_bytes esx total memory in bytes
# TYPE govc_esx_avail_mem_bytes gauge
govc_esx_avail_mem_bytes{cluster="Prod",connection_state="connected",dc="DC1",maintenance_mode="false",name="esx01.example.local",power_state="poweredOn",standby_mode="none",status="green",vc="vcenter.example.local:443",version="8.0.3"} 5.49755813888e+11
# HELP govc_esx_used_mem_bytes esx used memory in bytes
# TYPE govc_esx_used_mem_bytes gauge
govc_esx_used_mem_bytes{cluster="Prod",connection_state="connected",dc="DC1",maintenance_mode="false",name="esx01.example.local",power_state="poweredOn",standby_mode="none",status="green",vc="vcenter.example.local:443",version="8.0.3"} 4.12316860416e+11
# HELP govc_esx_uptime_seconds esx host uptime
# TYPE govc_esx_uptime_seconds counter
govc_esx_uptime_seconds{cluster="Prod",connection_state="connected",dc="DC1",maintenance_mode="false",name="esx01.example.local",power_state="poweredOn",standby_mode="none",status="green",vc="vcenter.example.local:443",version="8.0.3"} 3.1536e+06
govc_esx_uptime_seconds{cluster="Prod",connection_state="notResponding",dc="DC1",maintenance_mode="false",name="esx02.example.local",power_state="unknown",standby_mode="none",status="red",vc="vcenter.example.local:443",version="8.0.3"} 0
# HELP govc_scrape_collector_success govc_exporter: Whether a collector succeeded.
# TYPE govc_scrape_collector_success gauge
govc_scrape_collector_success{collector="ds"} 1
govc_scrape_collector_success{collector="esx"} 1
govc_scrape_collector_success{collector="vm"} 1
# HELP govc_vm_cpu_number_total vm number of cpu
# TYPE govc_vm_cpu_number_total counter
govc_vm_cpu_number_total{cluster="Prod",dc="DC1",esx="esx01.example.local",guestfullname="Microsoft Windows Server 2022 (64-bit)",hostname="dc01.example.local",name="dc01",overall_status="green",pool="Resources",power_state="poweredOn",tools_status="toolsOk",tools_version="12416"} 4
govc_vm_cpu_number_total{cluster="Prod",dc="DC1",esx="esx01.example.local",guestfullname="Ubuntu Linux (64-bit)",hostname="",name="web \"blue\"",overall_status="green",pool="Web",power_state="poweredOff",tools_status="toolsNotRunning",tools_version="12416"} 2
# HELP govc_vm_memory_bytes vm memory in bytes
# TYPE govc_vm_memory_bytes gauge
govc_vm_memory_bytes{cluster="Prod",dc="DC1",esx="esx01.example.local",guestfullname="Microsoft Windows Server 2022 (64-bit)",hostname="dc01.example.local",name="dc01",overall_status="green",pool="Resources",power_state="poweredOn",tools_status="toolsOk",tools_version="12416"} 8.589934592e+09
govc_vm_memory_bytes{cluster="Prod",dc="DC1",esx="esx01.example.local",guestfullname="Ubuntu Linux (64-bit)",hostname="",name="web \"blue\"",overall_status="green",pool="Web",power_state="poweredOff",tools_status="toolsNotRunning",tools_version="12416"} 4.294967296e+09
govc_vm_memory_bytes{cluster="NONE",dc="DC1",esx="esx02.example.local",guestfullname="",hostname="",name="db01",overall_status="gray",pool="Resources",power_state="poweredOn",tools_status="",tools_version=""} 1.7179869184e+10
# HELP govc_vm_overall_cpu_usage_mhz vm overall cpu usage in mhz
# TYPE govc_vm_overall_cpu_usage_mhz gauge
govc_vm_overall_cpu_usage_mhz{cluster="Prod",dc="DC1",esx="esx01.example.local",guestfullname="Microsoft Windows Server 2022 (64-bit)",hostname="dc01.example.local",name="dc01",overall_status="green",pool="Resources",power_state="poweredOn",tools_status="toolsOk",tools_version="12416"} 1250
# HELP govc_vm_host_memory_usage_bytes vm host memory usage in bytes
# TYPE govc_vm_host_memory_usage_bytes gauge
govc_vm_host_memory_usage_bytes{cluster="Prod",dc="DC1",esx="esx01.example.local",guestfullname="Microsoft Windows Server 2022 (64-bit)",hostname="dc01.example.local",name="dc01",overall_status="green",pool="Resources",power_state="poweredOn",tools_status="toolsOk",tools_version="12416"} 6.442450944e+09
# HELP govc_vm_ft_log_bandwidth vm ft log bandwidth
# TYPE govc_vm_ft_log_bandwidth gauge
govc_vm_ft_log_bandwidth{cluster="Prod",dc="DC1",esx="esx01.example.local",guestfullname="Microsoft Windows Server 2022 (64-bit)",hostname="dc01.example.local",name="dc01",overall_status="green",pool="Resources",power_state="poweredOn",tools_status="toolsOk",tools_version="12416"} -1
# HELP govc_vm_disk_capacity_bytes vm disk capacity bytes
# TYPE govc_vm_disk_capacity_bytes gauge
govc_vm_disk_capacity_bytes{cluster="Prod",dc="DC1",esx="esx01.example.local",guestfullname="Microsoft Windows Server 2022 (64-bit)",hostname="dc01.example.local",name="dc01",overall_status="green",pool="Resources",power_state="poweredOn",thin_provisioned="true",tools_status="toolsOk",tools_version="12416",vmdk="[ds-ssd01] dc01/dc01.vmdk"} 1.073741824e+11
`

func TestVSpherePackage(t *testing.T) {
	raw, err := os.ReadFile("../../../extensions/vmware-vsphere.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprint(w, govcExporterOutput)
	}))
	defer srv.Close()

	res := Poll(context.Background(), m.Device, Values{"url": srv.URL})
	if !res.Up {
		t.Fatalf("not up: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
		}
	}
	find := func(name string, labels map[string]string) *Sample {
	next:
		for i, s := range res.Samples {
			if s.Name != name {
				continue
			}
			for k, v := range labels {
				if s.Labels[k] != v {
					continue next
				}
			}
			return &res.Samples[i]
		}
		return nil
	}
	for _, c := range []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"govc_esx_uptime_seconds", map[string]string{"name": "esx01.example.local", "connection_state": "connected", "version": "8.0.3"}, 3153600},
		{"govc_esx_uptime_seconds", map[string]string{"name": "esx02.example.local", "connection_state": "notResponding"}, 0},
		{"govc_esx_used_mem_bytes", map[string]string{"name": "esx01.example.local"}, 412316860416},
		{"govc_esx_avail_cpu_mhz", map[string]string{"name": "esx01.example.local"}, 76800},
		{"govc_vm_memory_bytes", map[string]string{"name": "dc01", "power_state": "poweredOn", "esx": "esx01.example.local", "guestfullname": "Microsoft Windows Server 2022 (64-bit)"}, 8589934592},
		{"govc_vm_memory_bytes", map[string]string{"name": `web "blue"`, "power_state": "poweredOff"}, 4294967296},
		{"govc_vm_overall_cpu_usage_mhz", map[string]string{"name": "dc01"}, 1250},
		{"govc_vm_host_memory_usage_bytes", map[string]string{"name": "dc01"}, 6442450944},
		{"govc_ds_free_space_bytes", map[string]string{"name": "ds-ssd01", "type": "VMFS"}, 219902325555},
		{"govc_ds_capacity_bytes", map[string]string{"name": "ds-ssd01"}, 2199023255552},
		{"govc_ds_accessible", map[string]string{"name": "nfs-backup"}, 0},
		{"govc_scrape_collector_success", map[string]string{"collector": "vm"}, 1},
	} {
		s := find(c.name, c.labels)
		if s == nil || math.Abs(s.Value-c.want) > 1e-6 {
			t.Errorf("%s%v = %+v, want %v", c.name, c.labels, s, c.want)
		}
	}
	// include keeps only what the package uses: no Go runtime, FT or per-disk series
	for _, s := range res.Samples {
		if !strings.HasPrefix(s.Name, "govc_") || strings.Contains(s.Name, "_ft_") || s.Name == "govc_vm_disk_capacity_bytes" {
			t.Errorf("unexpected series %s", s.Name)
		}
	}
	// every query of the package refers only to metrics the request keeps
	inc := regexp.MustCompile(m.Device.Collect.Requests[0].Include)
	used := regexp.MustCompile(`govc_[a-z_]+`)
	var queries []string
	for _, f := range m.Device.Views.Facts {
		queries = append(queries, f.Query)
	}
	for _, c := range m.Device.Views.Charts {
		for _, s := range c.Series {
			queries = append(queries, s.Query)
		}
	}
	for _, a := range m.Device.Alerts {
		queries = append(queries, a.Query)
	}
	for _, d := range m.Dashboards {
		for _, p := range d.Panels {
			queries = append(queries, p.Query)
			for _, s := range p.Series {
				queries = append(queries, s.Query)
			}
		}
	}
	for _, q := range queries {
		for _, name := range used.FindAllString(q, -1) {
			if !inc.MatchString(name) {
				t.Errorf("query %q uses %s, which include drops", q, name)
			}
		}
	}

	// exporter not reachable → device down
	srv.Close()
	res = Poll(context.Background(), m.Device, Values{"url": srv.URL})
	if res.Up || res.Requests[0].Error == "" {
		t.Errorf("closed exporter: %+v", res.Requests)
	}
}

func TestMediaWikiPackage(t *testing.T) {
	raw, err := os.ReadFile("../../../extensions/mediawiki.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		if r.URL.Path != "/w/api.php" || r.URL.Query().Get("siprop") != "general|statistics" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"batchcomplete":true,"query":{"general":{"sitename":"Example Wiki","generator":"MediaWiki 1.43.11","phpversion":"8.3.36","dbversion":"10.11.19-MariaDB","readonly":false},
			"statistics":{"pages":2046,"articles":355,"edits":5071,"images":777,"users":53,"activeusers":5,"admins":2,"jobs":12}}}`)
	}))
	defer srv.Close()

	res := Poll(context.Background(), m.Device, Values{"url": srv.URL + "/w", "skip_tls_verify": "false"})
	if !res.Up || res.Requests[0].Warning != "" {
		t.Fatalf("%+v", res.Requests)
	}
	got := values(res.Samples)
	for name, want := range map[string]float64{"mediawiki_articles": 355, "mediawiki_edits_total": 5071, "mediawiki_active_users": 5, "mediawiki_jobs": 12, "mediawiki_readonly": 0} {
		if got[name].Value != want {
			t.Errorf("%s = %v, want %v", name, got[name].Value, want)
		}
	}
	if l := got["mediawiki_info"].Labels; l["version"] != "MediaWiki 1.43.11" || l["sitename"] != "Example Wiki" {
		t.Errorf("info: %v", l)
	}
	if auth[0] != "" {
		t.Errorf("no credentials configured, but sent %q", auth[0])
	}
	Poll(context.Background(), m.Device, Values{"url": srv.URL + "/w", "username": "proxy", "password": "pw"})
	if !strings.HasPrefix(auth[1], "Basic ") {
		t.Errorf("basic auth missing: %q", auth[1])
	}
}
