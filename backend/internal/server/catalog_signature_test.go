// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ironwatch/internal/catalog"
)

// signedCatalog is a test catalog server whose index, signature and availability the test changes.
type signedCatalog struct {
	mu       sync.Mutex
	index    []byte
	sig      []byte // nil = no signature file (404)
	sigFail  bool   // the signature file answers 500
	down     bool   // everything answers 500
	packages map[string][]byte
	serial   int64 // "serial" of the index (0 = none)
	indexHit atomic.Int64
	srv      *httptest.Server
}

func newSignedCatalog(t *testing.T) *signedCatalog {
	c := &signedCatalog{packages: map[string][]byte{}}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.down {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/c/index.json":
			c.indexHit.Add(1)
			_, _ = w.Write(c.index)
		case "/c/index.json.sig":
			switch {
			case c.sigFail:
				http.Error(w, "fail", http.StatusInternalServerError)
			case c.sig == nil:
				http.NotFound(w, r)
			default:
				_, _ = w.Write(c.sig)
			}
		default:
			if p, ok := c.packages[strings.TrimPrefix(r.URL.Path, "/c/")]; ok {
				_, _ = w.Write(p)
				return
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(c.srv.Close)
	orig := catalogClient.Transport
	catalogClient.Transport = c.srv.Client().Transport
	t.Cleanup(func() { catalogClient.Transport = orig })
	return c
}

// publish lists demo-api in the given version (package file demo-<version>.yaml).
func (c *signedCatalog) publish(version string) {
	pkg := []byte(strings.Replace(demoManifest, "version: 1.0.0", "version: "+version, 1))
	file := "demo-" + version + ".yaml"
	c.mu.Lock()
	defer c.mu.Unlock()
	doc := map[string]any{"ironwatch": 1, "extensions": []map[string]any{{
		"id": "demo-api", "name": map[string]string{"en": "Demo API"}, "version": version, "file": file,
		"sha256": fmt.Sprintf("%x", sha256.Sum256(pkg)),
	}}}
	if c.serial > 0 {
		doc["serial"] = c.serial
	}
	index, _ := json.Marshal(doc)
	c.packages[file] = pkg
	c.index = index
}

func (c *signedCatalog) sign(privText string) {
	priv, err := catalog.ParsePrivateKey(privText)
	if err != nil {
		panic(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sig = catalog.Sign(priv, c.index)
}

func (c *signedCatalog) set(fn func(c *signedCatalog)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn(c)
}

func signatureOf(t *testing.T, r resp) map[string]any {
	t.Helper()
	sig, ok := r.body["signature"].(map[string]any)
	if !ok {
		t.Fatalf("no signature: %s", r.raw)
	}
	return sig
}

// Publisher signatures: verified, unsigned and invalid catalogs; an invalid signature (or a missing one when
// required) blocks installs and updates.
func TestCatalogSignatures(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	c := newSignedCatalog(t)
	c.publish("1.0.0")
	pubA, privA, _ := catalog.GenerateKey()
	_, privB, _ := catalog.GenerateKey()
	catURL := c.srv.URL + "/c/index.json"

	// invalid keys and "require signature" without a key are refused
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL, "trustedKeys": []map[string]string{{"name": "x", "publicKey": "ed25519:AAAA"}}}, 422)
	if r := a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL, "requireSignature": true}, 422); !strings.Contains(string(r.raw), "requireSignature") {
		t.Fatalf("%s", r.raw)
	}

	// no trusted key: unsigned, installs are allowed and labelled
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL}, 200)
	r := a.expect("GET", "/api/v1/extension-catalog", nil, 200)
	if sig := signatureOf(t, r); sig["status"] != catalog.StatusUnsigned || sig["blocked"] != false {
		t.Fatalf("%s", r.raw)
	}
	a.expect("POST", "/api/v1/extension-catalog/demo-api/install", nil, 200)
	if r := a.expect("GET", "/api/v1/extensions", nil, 200); !strings.Contains(string(r.raw), `"signature":"unsigned"`) {
		t.Fatalf("%s", r.raw)
	}

	// a trusted key, catalog without signature file: still unsigned; required: blocked
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL, "trustedKeys": []map[string]string{{"name": "Example Publisher", "publicKey": pubA}}}, 200)
	if sig := signatureOf(t, a.expect("GET", "/api/v1/extension-catalog", nil, 200)); sig["status"] != catalog.StatusUnsigned || sig["blocked"] != false {
		t.Fatalf("%v", sig)
	}
	r = a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL, "requireSignature": true}, 200) // keys kept
	if keys, _ := r.body["trustedKeys"].([]any); len(keys) != 1 || r.body["requireSignature"] != true {
		t.Fatalf("%s", r.raw)
	}
	// a request without requireSignature keeps it (like trustedKeys)
	if r := a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL}, 200); r.body["requireSignature"] != true {
		t.Fatalf("requireSignature dropped: %s", r.raw)
	}
	if sig := signatureOf(t, a.expect("GET", "/api/v1/extension-catalog", nil, 200)); sig["status"] != catalog.StatusUnsigned || sig["blocked"] != true {
		t.Fatalf("%v", sig)
	}
	if r := a.expect("POST", "/api/v1/extension-catalog/demo-api/preview", nil, 403); !strings.Contains(string(r.raw), "signature_required") {
		t.Fatalf("%s", r.raw)
	}

	// signed with the trusted key: verified publisher, recorded with the package
	c.sign(privA)
	r = a.expect("GET", "/api/v1/extension-catalog", nil, 200)
	if sig := signatureOf(t, r); sig["status"] != catalog.StatusVerified || sig["publisher"] != "Example Publisher" || sig["blocked"] != false {
		t.Fatalf("%s", r.raw)
	}
	if r := a.expect("POST", "/api/v1/extension-catalog/demo-api/preview", nil, 200); r.body["signature"] != catalog.StatusVerified {
		t.Fatalf("%s", r.raw)
	}
	a.expect("POST", "/api/v1/extension-catalog/demo-api/install", nil, 200)
	inst, _ := e.srv.opt.Extensions.Get("demo-api")
	if inst.Signature != catalog.StatusVerified || inst.Publisher != "Example Publisher" {
		t.Fatalf("%+v", inst.ExtensionRecord)
	}

	// signed with another key, a changed index, or a signature that cannot be loaded: invalid, blocked
	for name, change := range map[string]func(*signedCatalog){
		"untrusted key": func(*signedCatalog) { c.sign(privB) },
		"changed index": func(c *signedCatalog) { c.index = append(c.index, ' ') },
		"load error":    func(c *signedCatalog) { c.sigFail = true },
	} {
		c.publish("1.0.0")
		c.sign(privA)
		c.set(func(c *signedCatalog) { c.sigFail = false })
		if name == "untrusted key" {
			change(c)
		} else {
			c.set(change)
		}
		r := a.expect("GET", "/api/v1/extension-catalog", nil, 200)
		if sig := signatureOf(t, r); sig["status"] != catalog.StatusInvalid || sig["blocked"] != true || sig["error"] == "" {
			t.Errorf("%s: %s", name, r.raw)
		}
		for _, op := range []string{"preview", "install"} {
			if r := a.expect("POST", "/api/v1/extension-catalog/demo-api/"+op, nil, 403); !strings.Contains(string(r.raw), "signature_invalid") {
				t.Errorf("%s %s: %s", name, op, r.raw)
			}
		}
	}
	// also without "require signature": an invalid signature always blocks
	c.set(func(c *signedCatalog) { c.sigFail = false })
	c.publish("1.0.0")
	c.sign(privB)
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL, "requireSignature": false}, 200)
	a.expect("POST", "/api/v1/extension-catalog/demo-api/install", nil, 403)

	// the built-in catalog needs no signature
	def := DefaultExtensionSettings()
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": def.CatalogURL, "requireSignature": true}, 200)
	if sig := signatureOf(t, a.expect("GET", "/api/v1/extension-catalog", nil, 200)); sig["status"] != catalog.StatusBuiltin || sig["blocked"] != false {
		t.Fatalf("%v", sig)
	}
}

// Update check: installed packages with a newer catalog version, from a cache that is refreshed hourly and kept
// while the catalog is unreachable.
func TestExtensionUpdates(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	c := newSignedCatalog(t)
	c.publish("1.0.0")
	pub, priv, _ := catalog.GenerateKey()
	c.sign(priv)
	catURL := c.srv.URL + "/c/index.json"
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL, "trustedKeys": []map[string]string{{"publicKey": pub}}}, 200)
	a.expect("POST", "/api/v1/extension-catalog/demo-api/install", nil, 200)
	ctx := t.Context()
	if u, err := e.srv.ExtensionUpdates(ctx); err != nil || len(u) != 0 {
		t.Fatalf("%+v %v", u, err)
	}

	// a new version in the catalog: found once the cached catalog is older than the check interval
	c.publish("1.1.0")
	c.sign(priv)
	if u, _ := e.srv.ExtensionUpdates(ctx); len(u) != 0 {
		t.Fatalf("cache not used: %+v", u)
	}
	oldInterval := catalogCheckInterval
	t.Cleanup(func() { catalogCheckInterval = oldInterval })
	catalogCheckInterval = 0
	u, err := e.srv.ExtensionUpdates(ctx)
	if err != nil || len(u) != 1 || u[0].ID != "demo-api" || u[0].Installed != "1.0.0" || u[0].Available != "1.1.0" {
		t.Fatalf("%+v %v", u, err)
	}
	// badge data in the list of installed packages and in the catalog
	if r := a.expect("GET", "/api/v1/extensions", nil, 200); !strings.Contains(string(r.raw), `"availableVersion":"1.1.0"`) {
		t.Fatalf("%s", r.raw)
	}
	if r := a.expect("GET", "/api/v1/extension-catalog", nil, 200); !strings.Contains(string(r.raw), `"updates":{"demo-api":"1.1.0"}`) {
		t.Fatalf("%s", r.raw)
	}

	// a second core instance on the same database sees the same updates without fetching the catalog
	catalogCheckInterval = time.Hour
	hits := c.indexHit.Load()
	other := New(e.srv.opt)
	if u, err := other.ExtensionUpdates(ctx); err != nil || len(u) != 1 || u[0].Available != "1.1.0" || c.indexHit.Load() != hits {
		t.Fatalf("%+v %v (fetched %d times)", u, err, c.indexHit.Load()-hits)
	}
	catalogCheckInterval = 0

	// the catalog is down: the versions of the last good check are used, so the alert stays as it is (no
	// resolve, no new message); the badge keeps them too
	c.set(func(c *signedCatalog) { c.down = true })
	if u, err := e.srv.ExtensionUpdates(ctx); err != nil || len(u) != 1 || u[0].Available != "1.1.0" {
		t.Fatalf("%+v %v", u, err)
	}
	if r := a.expect("GET", "/api/v1/extensions", nil, 200); !strings.Contains(string(r.raw), `"availableVersion":"1.1.0"`) {
		t.Fatalf("%s", r.raw)
	}
	c.set(func(c *signedCatalog) { c.down = false })

	// a failed load is not retried on every check
	catalogCheckInterval = time.Hour
	hits = c.indexHit.Load()
	for range 5 {
		_, _ = e.srv.ExtensionUpdates(ctx)
	}
	if c.indexHit.Load() != hits {
		t.Fatalf("catalog fetched %d times", c.indexHit.Load()-hits)
	}

	// an invalid signature (also a briefly failing .sig): the last good versions keep the alert, but no
	// badge while the catalog is blocked
	catalogCheckInterval = 0
	_, otherKey, _ := catalog.GenerateKey()
	c.sign(otherKey)
	if u, err := e.srv.ExtensionUpdates(ctx); err != nil || len(u) != 1 {
		t.Fatalf("%+v %v", u, err)
	}
	if cs := e.srv.catalogState(ctx); !cs.Blocked || cs.Versions["demo-api"] != "1.1.0" {
		t.Fatalf("%+v", cs)
	}
	if r := a.expect("GET", "/api/v1/extensions", nil, 200); strings.Contains(string(r.raw), "availableVersion") {
		t.Fatalf("%s", r.raw)
	}

	// upgraded by upload while the catalog stays blocked: the update alert can resolve
	a.expect("POST", "/api/v1/extensions", []byte(strings.Replace(demoManifest, "version: 1.0.0", "version: 1.1.0", 1)), 200)
	if u, err := e.srv.ExtensionUpdates(ctx); err != nil || len(u) != 0 {
		t.Fatalf("%+v %v", u, err)
	}

	// installed from the catalog: no update left
	c.sign(priv)
	a.expect("POST", "/api/v1/extension-catalog/demo-api/install", nil, 200)
	if u, err := e.srv.ExtensionUpdates(ctx); err != nil || len(u) != 0 {
		t.Fatalf("%+v %v", u, err)
	}
	if r := a.expect("GET", "/api/v1/extensions", nil, 200); strings.Contains(string(r.raw), "availableVersion") {
		t.Fatalf("%s", r.raw)
	}
}

// Rollback: a catalog never installs an older version over a newer one, and a signed index with a lower serial
// than seen before is refused.
func TestCatalogRollback(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	c := newSignedCatalog(t)
	pub, priv, _ := catalog.GenerateKey()
	catURL := c.srv.URL + "/c/index.json"
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL, "trustedKeys": []map[string]string{{"name": "P", "publicKey": pub}}}, 200)

	c.serial = 5
	c.publish("1.1.0")
	c.sign(priv)
	a.expect("POST", "/api/v1/extension-catalog/demo-api/install", nil, 200)

	// an older index (signed, without serial): the installed version is not replaced
	c.serial = 0
	c.publish("1.0.0")
	c.sign(priv)
	for _, op := range []string{"preview", "install"} {
		if r := a.expect("POST", "/api/v1/extension-catalog/demo-api/"+op, nil, 409); !strings.Contains(string(r.raw), "downgrade") {
			t.Fatalf("%s: %s", op, r.raw)
		}
	}
	// reinstalling the same version is allowed
	c.publish("1.1.0")
	c.sign(priv)
	a.expect("POST", "/api/v1/extension-catalog/demo-api/install", nil, 200)

	// a lower serial than seen before: invalid, blocked
	c.serial = 4
	c.publish("1.1.0")
	c.sign(priv)
	r := a.expect("GET", "/api/v1/extension-catalog", nil, 200)
	if sig := signatureOf(t, r); sig["status"] != catalog.StatusInvalid || sig["blocked"] != true || !strings.Contains(fmt.Sprint(sig["error"]), "serial 4") {
		t.Fatalf("%s", r.raw)
	}
	// the same or a higher serial is fine
	for _, serial := range []int64{5, 6} {
		c.serial = serial
		c.publish("1.1.0")
		c.sign(priv)
		if sig := signatureOf(t, a.expect("GET", "/api/v1/extension-catalog", nil, 200)); sig["status"] != catalog.StatusVerified {
			t.Fatalf("serial %d: %v", serial, sig)
		}
	}
	c.serial = 5
	c.publish("1.1.0")
	c.sign(priv)
	if sig := signatureOf(t, a.expect("GET", "/api/v1/extension-catalog", nil, 200)); sig["status"] != catalog.StatusInvalid {
		t.Fatalf("serial 5 after 6: %v", sig)
	}
	// a new publisher key starts its own serial
	pub2, priv2, _ := catalog.GenerateKey()
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": catURL, "trustedKeys": []map[string]string{{"name": "P2", "publicKey": pub2}}}, 200)
	c.serial = 1
	c.publish("1.1.0")
	c.sign(priv2)
	if sig := signatureOf(t, a.expect("GET", "/api/v1/extension-catalog", nil, 200)); sig["status"] != catalog.StatusVerified {
		t.Fatalf("new key: %v", sig)
	}
}
