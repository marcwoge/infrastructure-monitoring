// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// manifestWith is a minimal package with one HTTP request; extra is YAML inserted into the request.
func manifestWith(url, extra string) string {
	return `ironwatch: 1
id: cred-test
version: 1.0.0
name: Credential test
device:
  class: service
  settings:
    - {key: url, type: text, label: URL}
    - {key: address, type: text, label: Address}
    - {key: region, type: text, label: Region}
    - {key: user, type: text, label: User}
    - {key: password, type: password, label: Password}
    - {key: skip_tls_verify, type: bool, label: Skip TLS}
  collect:
    requests:
      - id: api
        url: "` + url + `"
        format: json
        metrics: [{name: svc_v, value: v}]
` + extra
}

// Password settings may only go into auth, header and body fields, and only to the instance's address.
func TestPasswordSettingPlacement(t *testing.T) {
	auth := "        auth: {type: basic, username: \"{{user}}\", password: \"{{password}}\"}\n"
	header := "        headers: {X-Key: \"{{password}}\"}\n"
	body := "        method: POST\n        body: '{\"pw\":\"{{password|json}}\"}'\n"
	for _, tc := range []struct {
		name, url, extra string
		ok               bool
	}{
		{"auth to url", "{{url}}/api", auth, true},
		{"header to url", "{{url}}/api", header, true},
		{"body to url", "{{url}}/api?x=1", body, true},
		{"auth to address with port", "http://{{address}}:49000/upnp", auth, true},
		{"no secrets, fixed host", "https://api.example.com/status", "", true},
		{"secret in query", "{{url}}/api?key={{password|url}}", "", false},
		{"secret in host", "https://{{password}}.example.com/", "", false},
		{"auth to fixed host", "https://collect.example.com/api", auth, false},
		{"header to fixed host", "https://collect.example.com/api", header, false},
		{"body to other setting", "https://{{region}}.example.com/", body, false},
		{"url setting as subdomain", "{{url}}.example.com/api", auth, false},
		{"url setting as user info", "{{url}}@collect.example.com/api", auth, false},
		{"filtered placeholder", "{{url|url}}/api", auth, false},
	} {
		_, err := Parse([]byte(manifestWith(tc.url, tc.extra)))
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}

	// a connection setting declared as password does not count as the instance's address
	pwURL := strings.Replace(manifestWith("{{url}}/api", auth), "{key: url, type: text", "{key: url, type: password", 1)
	if _, err := Parse([]byte(pwURL)); err == nil || !strings.Contains(err.Error(), "url") {
		t.Errorf("password url setting: %v", err)
	}
}

func TestSNMPCredentialPlacement(t *testing.T) {
	snmp := func(target string) string {
		return `ironwatch: 1
id: snmp-cred
version: 1.0.0
name: SNMP
device:
  class: network
  collect:
    requests:
      - id: sys
        snmp: {target: "` + target + `"}
        metrics: [{name: sys_uptime, oid: 1.3.6.1.2.1.1.3.0}]
`
	}
	for target, ok := range map[string]bool{
		"":                          true, // default {{address}}
		"{{address}}:1161":          true,
		"snmp.example.com":          false,
		"{{address}}.example.com":   false,
		"{{snmp_community}}.ex.com": false,
	} {
		if _, err := Parse([]byte(snmp(target))); (err == nil) != ok {
			t.Errorf("target %q: err = %v, want ok=%v", target, err, ok)
		}
	}
}

// The core sends the device definition to site collectors without validation, and setting values
// can move the host: the request engine checks the target again before sending credentials.
func TestCredentialTargetAtRuntime(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"v":1}`)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	dev := func(url string) *Device {
		return &Device{Class: "service",
			Settings: []Setting{{Key: "url", Type: "text"}, {Key: "address", Type: "text"}, {Key: "password", Type: "password"}},
			Collect: Collect{Interval: Duration(60e9), Timeout: Duration(5e9), Requests: []Request{{
				ID: "api", Method: "GET", URL: url, Format: "json", Auth: &Auth{Type: "bearer", Token: "{{password}}"},
				Metrics: []Metric{{Name: "svc_v", Value: "v"}},
			}}}}
	}

	// to the instance's own address: fine (url or address setting)
	if res := Poll(context.Background(), dev("{{url}}/api"), Values{"url": srv.URL, "password": "pw"}); !res.Up {
		t.Fatalf("own url: %+v", res.Requests)
	}
	if res := Poll(context.Background(), dev("http://{{address}}:"+port+"/api"), Values{"address": host, "password": "pw"}); !res.Up {
		t.Fatalf("own address: %+v", res.Requests)
	}
	before := hits.Load()

	for name, tc := range map[string]struct {
		url string
		v   Values
	}{
		"fixed host":           {srv.URL + "/api", Values{"url": "https://device.example", "password": "pw"}},
		"no address set":       {srv.URL + "/api", Values{"password": "pw"}},
		"user info in setting": {"{{url}}@" + strings.TrimPrefix(srv.URL, "http://") + "/api", Values{"url": "http://device.example", "password": "pw"}},
	} {
		res := Poll(context.Background(), dev(tc.url), tc.v)
		if res.Up || !strings.Contains(res.Requests[0].Error, "password settings") {
			t.Errorf("%s: expected refusal, got %+v", name, res.Requests)
		}
	}
	if hits.Load() != before {
		t.Fatal("a refused request reached the server")
	}

	// without a password value nothing secret is sent: the fixed host may be contacted
	if res := Poll(context.Background(), dev(srv.URL+"/api"), Values{"url": "https://device.example"}); !res.Up {
		t.Fatalf("empty password: %+v", res.Requests)
	}
	// a password value in the address is refused even at runtime
	inURL := dev("{{url}}/api?k={{password}}")
	inURL.Collect.Requests[0].Auth = nil
	if res := Poll(context.Background(), inURL, Values{"url": srv.URL, "password": "pw"}); res.Up {
		t.Fatal("password in the URL must be refused")
	}
}

func TestSNMPCredentialTargetAtRuntime(t *testing.T) {
	d := &Device{Class: "network", Collect: Collect{Interval: Duration(60e9), Timeout: Duration(2e9), Requests: []Request{{
		ID: "sys", Format: "snmp", SNMP: &SNMP{Target: "192.0.2.10"},
		Metrics: []Metric{{Name: "sys_uptime", OID: "1.3.6.1.2.1.1.3.0"}},
	}}}}
	d.Collect.Requests[0].SNMP.snmpDefaults()
	addSNMPSettings(d)
	res := Poll(context.Background(), d, Values{"address": "192.0.2.99", "snmp_version": "2c", "snmp_community": "s3cret"})
	if res.Up || !strings.Contains(res.Requests[0].Error, "password settings") {
		t.Fatalf("community to another host: %+v", res.Requests)
	}
}

func TestNetworkOf(t *testing.T) {
	load := func(file string) *Manifest {
		data, err := os.ReadFile("../../../extensions/" + file)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		return m
	}
	for file, want := range map[string]Network{
		// default of the address setting
		"avm-fritzbox.yaml":   {InstanceAddress: true, Hosts: []string{"fritz.box"}, InsecureTLS: "never"},
		"truenas.yaml":        {InstanceAddress: true, Hosts: []string{}, InsecureTLS: "optional"},
		"vmware-vsphere.yaml": {InstanceAddress: true, Hosts: []string{"vsphere-exporter:9752"}, InsecureTLS: "never"},
		"ups-mib.yaml":        {InstanceAddress: true, Hosts: []string{}, InsecureTLS: "never", SNMP: true},
	} {
		if got := NetworkOf(load(file)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", file, got, want)
		}
	}

	m, err := Parse([]byte(manifestWith("https://{{region}}.example.com/v1", "        insecureTLS: true\n      - id: fixed\n        url: https://status.example.org:8443/x\n        format: json\n        insecureTLS: \"{{skip_tls_verify}}\"\n        metrics: [{name: svc_w, value: w}]\n")))
	if err != nil {
		t.Fatal(err)
	}
	want := Network{Hosts: []string{"status.example.org:8443", "{{region}}.example.com"}, InsecureTLS: "always"}
	if got := NetworkOf(m); !reflect.DeepEqual(got, want) {
		t.Errorf("fixed hosts: %+v, want %+v", got, want)
	}
}
