// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"ironwatch/internal/logproc"
)

func TestAccessLogPattern(t *testing.T) {
	re := regexp.MustCompile(AccessLogPattern)
	fields := func(line string) map[string]string {
		m := re.FindStringSubmatch(line)
		if m == nil {
			return nil
		}
		out := map[string]string{}
		for i, n := range re.SubexpNames() {
			if n != "" && m[i] != "" {
				out[n] = m[i]
			}
		}
		return out
	}
	for _, c := range []struct {
		line string
		want map[string]string
	}{
		{ // Apache/nginx combined; query strings are not kept
			`203.0.113.7 - - [24/Nov/2026:10:15:02 +0100] "GET /shop/cart?id=42&mail=a@b.de HTTP/1.1" 200 5120 "https://www.example.com/start?q=x" "Mozilla/5.0 (X11; Linux x86_64)"`,
			map[string]string{"client_ip": "203.0.113.7", "method": "GET", "path": "/shop/cart", "status": "200", "bytes": "5120",
				"referer": "https://www.example.com/start", "user_agent": "Mozilla/5.0 (X11; Linux x86_64)"},
		},
		{ // common log format, user, no body
			`::1 - alice [24/Nov/2026:10:15:02 +0000] "POST /login HTTP/2.0" 302 - `,
			map[string]string{"client_ip": "::1", "method": "POST", "path": "/login", "status": "302", "bytes": "-"},
		},
		{ // Apache vhost_combined (other_vhosts_access.log)
			`shop.example.com:443 198.51.100.4 - - [24/Nov/2026:10:15:02 +0100] "GET / HTTP/1.1" 503 299 "-" "curl/8.5.0"`,
			map[string]string{"vhost": "shop.example.com", "client_ip": "198.51.100.4", "method": "GET", "path": "/", "status": "503", "bytes": "299", "referer": "-", "user_agent": "curl/8.5.0"},
		},
		{ // invalid request (no method), e.g. a timeout
			`203.0.113.9 - - [24/Nov/2026:10:15:02 +0100] "-" 408 0 "-" "-"`,
			map[string]string{"client_ip": "203.0.113.9", "status": "408", "bytes": "0", "referer": "-", "user_agent": "-"},
		},
		{ // pseudonymized by a mask rule (hash mode) before the fields are extracted
			`<ip:1a2b3c4d5e6f> - - [24/Nov/2026:10:15:02 +0100] "GET /a HTTP/1.1" 404 12 "-" "bot"`,
			map[string]string{"client_ip": "<ip:1a2b3c4d5e6f>", "method": "GET", "path": "/a", "status": "404", "bytes": "12", "referer": "-", "user_agent": "bot"},
		},
		{`[Mon Nov 24 10:15:02.123 2026] [core:error] [pid 12] AH00037: Symbolic link not allowed`, nil}, // error log
	} {
		got := fields(c.line)
		if len(got) != len(c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.line, got, c.want)
			continue
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.line, k, got[k], v)
			}
		}
	}
	if names := re.SubexpNames()[1:]; strings.Join(names, ",") != strings.Join(AccessLogFields, ",") {
		t.Errorf("AccessLogFields %q != groups %q", AccessLogFields, names)
	}
}

func TestWebServerModules(t *testing.T) {
	target := Target{
		Kind: KindServer, AgentID: "web01", OS: "linux", Tenant: "acme",
		MetricsURL: "https://iw/ingest/metrics", LogsURL: "https://iw/ingest/logs", Token: "iw_abc",
		Modules: []Module{
			// a former "Auto: Apache" log files profile and the Apache module for the same path
			{Key: "l", Type: ModLogFiles, Paths: []string{"/var/log/apache2/*.log", "/opt/app/*.log"}},
			{Key: "a", Type: ModApache, Paths: []string{"/var/log/apache2/*.log"}},
			{Key: "b", Type: ModApache, Label: "intranet", Paths: []string{"/srv/intranet/logs/access.log"}, Secret: map[string]string{"dsn": "http://127.0.0.1:8080/status"}},
			{Key: "n", Type: ModNginx, Paths: []string{"/var/log/nginx/*.log"}},
			{Key: "x", Type: ModNginx, Label: "edge", Secret: map[string]string{"dsn": "http://127.0.0.1:9113/metrics"}},
		},
	}
	c := Generate(target).Content
	for _, want := range []string{
		`{"__path__" = "/var/log/apache2/*.log", "source" = "file", "webserver" = "apache"},`,
		`{"__path__" = "/var/log/nginx/*.log", "source" = "file", "webserver" = "nginx"},`,
		`{"__path__" = "/opt/app/*.log", "source" = "file"},`,
		"prometheus.exporter.apache \"apache_1\" {\n  scrape_uri = \"http://127.0.0.1/server-status?auto\"",
		`scrape_uri = "http://127.0.0.1:8080/status?auto"`,
		`replacement  = "intranet"`,
		`"__address__" = "127.0.0.1:9113"`, `"instance" = "edge"`,
		// fields after the rules, level from the status
		`forward_to = [loki.process.ironwatch_rules.receiver]`,
		`values = {vhost = "iwa_vhost", client_ip = "iwa_client_ip", method = "iwa_method", path = "iwa_path", status = "iwa_status", bytes = "iwa_bytes", referer = "iwa_referer", user_agent = "iwa_user_agent"}`,
		`hasPrefix \"5\" .iwa_status`,
	} {
		if !strings.Contains(c, want) {
			t.Errorf("config misses %s", want)
		}
	}
	// the match selector: a LogQL line filter in double quotes (Alloy's parser rejects backticks)
	if m := regexp.MustCompile(`selector = (".*")`).FindStringSubmatch(c); m == nil {
		t.Error("no selector")
	} else if sel, err := strconv.Unquote(m[1]); err != nil || sel != `{webserver=~".+"} |~ `+strconv.Quote(AccessLogPattern) {
		t.Errorf("selector %s (%v)", m[1], err)
	}
	if strings.Count(c, `"/var/log/apache2/*.log"`) != 1 {
		t.Error("a path must be read once (as the web server's log)")
	}
	if strings.Contains(c, "prometheus.exporter.nginx") || strings.Count(c, `prometheus.scrape "nginx_`) != 1 {
		t.Error("nginx: only the configured exporter is scraped")
	}

	// with a mask rule the address is pseudonymized before the fields are taken
	target.LogRules = []logproc.Rule{{Name: "IPs", Spec: logproc.Spec{Action: logproc.ActionMask, Mask: &logproc.Mask{Preset: logproc.PresetIPv4, Mode: logproc.ModeHash}}}}
	target.LogSalt = "s"
	c = Generate(target).Content
	if i, j := strings.Index(c, "stage.replace"), strings.Index(c, "stage.structured_metadata"); i < 0 || j < i {
		t.Error("masking must come before the access log fields")
	}

	// without web server logs no access stage; Apache status alone needs no logs
	target.LogRules = nil
	target.Modules = []Module{{Key: "a", Type: ModApache}}
	if c := Generate(target).Content; strings.Contains(c, "iwa_") || !strings.Contains(c, "prometheus.exporter.apache") {
		t.Error(c)
	}
}

func TestApacheStatusURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                                    DefaultApacheStatusURL,
		"ftp://x/":                            DefaultApacheStatusURL,
		"http://127.0.0.1:8080/server-status": "http://127.0.0.1:8080/server-status?auto",
		"https://u:p@localhost/status?auto":   "https://u:p@localhost/status?auto",
	} {
		if got := ApacheStatusURL(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestProxyModules(t *testing.T) {
	target := Target{
		Kind: KindServer, AgentID: "lb01", OS: "linux", Tenant: "acme",
		MetricsURL: "https://iw/ingest/metrics", LogsURL: "https://iw/ingest/logs", Token: "iw_abc",
		Modules: []Module{
			{Key: "h", Type: ModHAProxy},
			{Key: "t", Type: ModTraefik, Label: "edge", Secret: map[string]string{"dsn": "https://metrics:s3cret@127.0.0.1:8082/metrics"}},
			{Key: "c", Type: ModCaddy},
		},
	}
	c := Generate(target).Content
	for _, want := range []string{
		`prometheus.scrape "haproxy_0" {`,
		`targets         = [{"__address__" = "127.0.0.1:8405", "__scheme__" = "http", "__metrics_path__" = "/metrics", "instance" = "haproxy", "webserver" = "haproxy"}]`,
		`[{"__address__" = "127.0.0.1:8082", "__scheme__" = "https", "__metrics_path__" = "/metrics", "instance" = "edge", "webserver" = "traefik"}]`,
		"basic_auth {\n    username = \"metrics\"\n    password = \"s3cret\"",
		`[{"__address__" = "127.0.0.1:2019", "__scheme__" = "http", "__metrics_path__" = "/metrics", "instance" = "caddy", "webserver" = "caddy"}]`,
	} {
		if !strings.Contains(c, want) {
			t.Errorf("config misses %s\n%s", want, c)
		}
	}
	// metrics only: no log files, no access log fields
	if strings.Contains(c, "iwa_") || strings.Contains(c, `"webserver" = "haproxy"},`) {
		t.Error("proxy modules read no logs")
	}
	for _, typ := range []string{ModHAProxy, ModTraefik, ModCaddy} {
		if !IsProxy(typ) || !OptionalSecret(typ) || NeedsSecret(typ) || IsWebServer(typ) {
			t.Errorf("%s: wrong module class", typ)
		}
		if svc, ok := LookupService(typ); !ok || svc.Module != typ || svc.OS != "linux" {
			t.Errorf("%s: not detectable", typ)
		}
	}
	if ProxyMetricsURL(ModCaddy, " ") != "http://127.0.0.1:2019/metrics" || ProxyMetricsURL(ModHAProxy, "http://lb:9101/metrics") != "http://lb:9101/metrics" {
		t.Error("ProxyMetricsURL")
	}
}
