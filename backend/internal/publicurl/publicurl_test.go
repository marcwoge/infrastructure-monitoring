// SPDX-License-Identifier: AGPL-3.0-only

package publicurl

import (
	"net/http/httptest"
	"testing"
)

func TestBase(t *testing.T) {
	for _, c := range []struct {
		proto, host, prefix, want string
	}{
		{"", "", "", "http://iw.local:8080"},
		{"https", "example.com", "", "https://example.com"},
		{"https", "example.com", "/ironwatch", "https://example.com/ironwatch"},
		{"https", "example.com", "/a/b-c_d.e", "https://example.com/a/b-c_d.e"},
		// malformed prefixes are ignored
		{"https", "example.com", "/ironwatch/", "https://example.com"},
		{"https", "example.com", "ironwatch", "https://example.com"},
		{"https", "example.com", "//evil.com", "https://example.com"},
		{"https", "example.com", "/a b", "https://example.com"},
		{"ftp", "example.com", "", "http://example.com"},
	} {
		r := httptest.NewRequest("GET", "http://iw.local:8080/api/v1/x", nil)
		if c.proto != "" {
			r.Header.Set("X-Forwarded-Proto", c.proto)
		}
		if c.host != "" {
			r.Header.Set("X-Forwarded-Host", c.host)
		}
		if c.prefix != "" {
			r.Header.Set(HeaderPrefix, c.prefix)
		}
		if got := Base(r); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

func TestPath(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if got := Path(r, "/api/v1/auth"); got != "/api/v1/auth" {
		t.Errorf("root: %q", got)
	}
	r.Header.Set(HeaderPrefix, "/ironwatch")
	if got := Path(r, "/"); got != "/ironwatch/" {
		t.Errorf("prefix: %q", got)
	}
}

func TestHTTPS(t *testing.T) {
	r := httptest.NewRequest("GET", "http://iw.local/", nil)
	if HTTPS(r) {
		t.Fatal("plain request reported as HTTPS")
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	if !HTTPS(r) {
		t.Fatal("X-Forwarded-Proto: https not recognized")
	}
}
