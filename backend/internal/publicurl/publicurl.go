// SPDX-License-Identifier: AGPL-3.0-only

// Package publicurl derives the address under which clients reach Ironwatch through the gateway:
// scheme and host from X-Forwarded-Proto/-Host, and the path prefix from X-Forwarded-Prefix when
// Ironwatch runs below a path of a reverse proxy (e.g. https://example.com/ironwatch/).
//
// The gateway removes these headers from client requests and sets them itself (see web/Caddyfile),
// so the core can trust them.
package publicurl

import (
	"net/http"
	"regexp"
)

// HeaderPrefix carries the path prefix the gateway stripped from the request ("" at the root).
const HeaderPrefix = "X-Forwarded-Prefix"

var validPrefix = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)

// Prefix returns the path prefix of the request without trailing slash, e.g. "/ironwatch",
// or "" when Ironwatch is served at the root of the host or the header is malformed.
func Prefix(r *http.Request) string {
	p := r.Header.Get(HeaderPrefix)
	if !validPrefix.MatchString(p) {
		return ""
	}
	return p
}

// HTTPS reports whether the client reached Ironwatch via HTTPS (TLS terminated by a reverse proxy).
func HTTPS(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// Base returns the public address of Ironwatch for this request, e.g. "https://example.com/ironwatch".
func Base(r *http.Request) string {
	proto := "http"
	if HTTPS(r) {
		proto = "https"
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	return proto + "://" + host + Prefix(r)
}

// Path maps an absolute server path ("/api/…") to the path the browser uses.
func Path(r *http.Request, p string) string {
	return Prefix(r) + p
}
