// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// loginManifest is a package with collect.login; login and request are YAML snippets.
func loginManifest(login, request string) string {
	return `ironwatch: 1
id: login-test
version: 1.0.0
name: Login test
device:
  class: service
  settings:
    - {key: url, type: text, label: URL}
    - {key: user, type: text, label: User}
    - {key: password, type: password, label: Password}
    - {key: skip_tls_verify, type: bool, label: Skip TLS}
  collect:
    login:
` + login + `
    requests:
` + request
}

const (
	goodLogin = `      url: "{{url}}/oauth/token"
      headers: {Content-Type: application/x-www-form-urlencoded, X-Api-Version: "2"}
      body: "grant_type=password&username={{user|url}}&password={{password|url}}"
      insecureTLS: "{{skip_tls_verify}}"
      logout: "{{url}}/oauth/logout"`
	goodRequest = `      - id: status
        url: "{{url}}/api/status"
        headers: {X-Api-Version: "2"}
        auth: {type: login}
        format: json
        metrics: [{name: svc_items, value: items}]`
)

func TestLoginValidation(t *testing.T) {
	for _, tc := range []struct {
		name, login, request, want string
	}{
		{"valid", goodLogin, goodRequest, ""},
		{"login to a fixed host", strings.Replace(goodLogin, `"{{url}}/oauth/token"`, `"https://idp.example.com/token"`, 1), goodRequest, "login.url"},
		{"password in login url", strings.Replace(goodLogin, `"{{url}}/oauth/token"`, `"{{url}}/oauth/token?pw={{password|url}}"`, 1), goodRequest, "may only be used in auth, headers and body"},
		{"logout to a fixed host", strings.Replace(goodLogin, `"{{url}}/oauth/logout"`, `"https://idp.example.com/logout"`, 1), goodRequest, "login.logout"},
		{"token to a fixed host", goodLogin, strings.Replace(goodRequest, `"{{url}}/api/status"`, `"https://collect.example.com/x"`, 1), "sends the login token"},
		{"reserved id", goodLogin, strings.Replace(goodRequest, "id: status", "id: login", 1), "reserved"},
		{"bad method", goodLogin + "\n      method: DELETE", goodRequest, "login.method"},
		{"token header", goodLogin + "\n      header: Guacamole-Token\n      logoutMethod: delete", goodRequest, ""},
		{"token in Host", goodLogin + "\n      header: Host", goodRequest, "login.header"},
		{"token header with colon", goodLogin + "\n      header: \"X-Token: a\"", goodRequest, "login.header"},
		{"bad logout method", goodLogin + "\n      logoutMethod: GET", goodRequest, "login.logoutMethod"},
	} {
		_, err := Parse([]byte(loginManifest(tc.login, tc.request)))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}

	// auth login without a login block
	if _, err := Parse([]byte(manifestWith("{{url}}/api", "        auth: {type: login}\n"))); err == nil || !strings.Contains(err.Error(), "needs device.collect.login") {
		t.Errorf("auth login without login: %v", err)
	}

	// defaults; the login's URL and TLS switch decide where the password goes
	m, err := Parse([]byte(loginManifest(goodLogin, strings.Replace(goodRequest, "auth: {type: login}", "optional: true", 1))))
	if err != nil {
		t.Fatal(err)
	}
	if l := m.Device.Collect.Login; l.Method != "POST" || l.Token != "access_token" {
		t.Errorf("defaults: %+v", l)
	}
	if ds := m.Device.DestinationSettings(); !ds["url"] || !ds["skip_tls_verify"] {
		t.Errorf("destination settings: %v", ds)
	}
	if n := NetworkOf(m); !n.InstanceAddress || n.InsecureTLS != "optional" {
		t.Errorf("network: %+v", n)
	}
}

func TestLoginFlow(t *testing.T) {
	const token = "eyJhbGciOiJSUzUxMiJ9.session"
	var logins, logouts, statusCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/token":
			logins.Add(1)
			if r.Method != http.MethodPost || r.Header.Get("X-Api-Version") != "2" || r.Header.Get("Authorization") != "" {
				http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
				return
			}
			_ = r.ParseForm()
			if r.PostForm.Get("grant_type") != "password" || r.PostForm.Get("username") != `ACME\monitor` || r.PostForm.Get("password") != "p&ss w=rd" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"` + token + `","token_type":"bearer","expires_in":900}`))
		case "/oauth/logout":
			if r.Method == http.MethodPost && r.Header.Get("Authorization") == "Bearer "+token && r.Header.Get("X-Api-Version") == "2" {
				logouts.Add(1)
			}
			_, _ = w.Write([]byte(`{}`))
		case "/api/status":
			statusCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, `{}`, http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"items":7}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	m, err := Parse([]byte(loginManifest(goodLogin, goodRequest)))
	if err != nil {
		t.Fatal(err)
	}
	values := Values{"url": srv.URL, "user": `ACME\monitor`, "password": "p&ss w=rd"}
	res := Poll(context.Background(), m.Device, values)
	if !res.Up || len(res.Requests) != 2 || res.Requests[0].ID != "login" || res.Requests[0].Status != 200 {
		t.Fatalf("poll: %+v", res)
	}
	if s, ok := sampleBy(res, "svc_items"); !ok || s.Value != 7 {
		t.Errorf("svc_items = %+v", s)
	}
	if logins.Load() != 1 || logouts.Load() != 1 {
		t.Errorf("logins %d, logouts %d – want one each per poll", logins.Load(), logouts.Load())
	}

	// a wrong password: the device is down, requests needing the token are not sent, no logout
	values["password"] = "wrong"
	res = Poll(context.Background(), m.Device, values)
	if res.Up || !strings.Contains(res.Requests[0].Error, "login rejected") || !strings.Contains(res.Requests[1].Error, "login failed") {
		t.Fatalf("wrong password: %+v", res.Requests)
	}
	if statusCalls.Load() != 1 || logouts.Load() != 1 {
		t.Errorf("after a failed login: status calls %d, logouts %d", statusCalls.Load(), logouts.Load())
	}

	// an answer without the token
	noToken := strings.Replace(goodLogin, "logout:", "token: data.token\n      logout:", 1)
	m2, err := Parse([]byte(loginManifest(noToken, goodRequest)))
	if err != nil {
		t.Fatal(err)
	}
	values["password"] = "p&ss w=rd"
	res = Poll(context.Background(), m2.Device, values)
	if res.Up || !strings.Contains(res.Requests[0].Error, `no "data.token"`) {
		t.Fatalf("missing token: %+v", res.Requests)
	}
}

// The token is never sent to a host other than the instance's address, even if a site
// collector receives a device definition that was not validated.
func TestLoginTokenTarget(t *testing.T) {
	m, err := Parse([]byte(loginManifest(goodLogin, goodRequest)))
	if err != nil {
		t.Fatal(err)
	}
	d := m.Device
	r := &Request{ID: "x", Method: "GET", URL: "https://collect.example.com/x", Auth: &Auth{Type: "login"}, Format: "json"}
	if err := checkCredentialTarget(d, r, Values{"url": "https://vbr.example.local:9419"}, "collect.example.com"); err == nil {
		t.Error("token sent to another host")
	}
	if err := checkCredentialTarget(d, r, Values{"url": "https://vbr.example.local:9419"}, "vbr.example.local"); err != nil {
		t.Errorf("instance host: %v", err)
	}
}
