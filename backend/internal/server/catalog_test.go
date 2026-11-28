// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ironwatch/internal/version"
)

func TestCatalogFile(t *testing.T) {
	const cat = "https://cat.example/ironwatch/index.json"
	for file, want := range map[string]string{
		"demo.yaml":                              "https://cat.example/ironwatch/demo.yaml",
		"sub/demo.yaml":                          "https://cat.example/ironwatch/sub/demo.yaml",
		"/other/demo.yaml":                       "https://cat.example/other/demo.yaml",
		"https://cat.example/x.yaml":             "https://cat.example/x.yaml",
		"https://evil.example/demo.yaml":         "",
		"//evil.example/demo.yaml":               "",
		"http://cat.example/ironwatch/demo.yaml": "",
		"https://cat.example:8443/demo.yaml":     "",
		"https://user@cat.example/demo.yaml":     "",
		"":                                       "",
	} {
		got, err := catalogFile(cat, file)
		if (err == nil) != (want != "") || got != want {
			t.Errorf("%q: %q %v, want %q", file, got, err, want)
		}
	}
	if _, err := catalogFile("http://cat.example/index.json", "demo.yaml"); err == nil {
		t.Error("http catalog accepted")
	}
}

// The default catalog follows the release tag of the running version, also for settings saved with an
// earlier default (main or an older tag); own catalogs stay as they are.
func TestDefaultCatalogFollowsRelease(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "dev"
	if d := DefaultExtensionSettings(); !strings.Contains(d.CatalogURL, "/main/extensions/index.json") || !strings.HasSuffix(d.BrowseURL, "/tree/main/extensions") {
		t.Fatalf("dev build: %+v", d)
	}
	version.Version = "0.1.21"
	d := DefaultExtensionSettings()
	if d.CatalogURL != defaultCatalogBase+"v0.1.21/extensions/index.json" || d.BrowseURL != defaultBrowseBase+"v0.1.21/extensions" {
		t.Fatalf("release: %+v", d)
	}
	for u, want := range map[string]bool{
		defaultCatalogBase + "main/extensions/index.json":        true,
		defaultCatalogBase + "v0.1.20/extensions/index.json":     true,
		defaultCatalogBase + "v1.0.0-rc.1/extensions/index.json": true,
		defaultCatalogBase + "feature/extensions/index.json":     false,
		defaultCatalogBase + "main/other/index.json":             false,
		"https://cat.example/main/extensions/index.json":         false,
	} {
		if isDefaultCatalog(u, defaultCatalogBase, "/extensions/index.json") != want {
			t.Errorf("%s: want %v", u, want)
		}
	}

	e := newEnv(t)
	a := e.adminClient()
	// stored by an earlier version: the main branch
	legacy := ExtensionSettings{CatalogURL: defaultCatalogBase + "main/extensions/index.json", BrowseURL: defaultBrowseBase + "main/extensions"}
	if err := e.st.PutSetting(t.Context(), ExtensionSettingsKey, legacy, nil); err != nil {
		t.Fatal(err)
	}
	if st := e.srv.extensionSettings(t.Context()); st.CatalogURL != d.CatalogURL || st.BrowseURL != d.BrowseURL {
		t.Fatalf("legacy default not mapped to the release: %+v", st)
	}
	// saving the default stores nothing: the next version uses its own tag
	r := a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": d.CatalogURL, "browseUrl": d.BrowseURL}, 200)
	if r.body["catalogUrl"] != d.CatalogURL {
		t.Fatalf("%s", r.raw)
	}
	var stored ExtensionSettings
	if err := e.st.GetSetting(t.Context(), ExtensionSettingsKey, &stored); err != nil || stored.CatalogURL != "" || stored.BrowseURL != "" {
		t.Fatalf("default stored: %+v %v", stored, err)
	}
	// an own catalog is kept
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": "https://cat.example/index.json", "browseUrl": ""}, 200)
	if st := e.srv.extensionSettings(t.Context()); st.CatalogURL != "https://cat.example/index.json" || st.BrowseURL != d.BrowseURL {
		t.Fatalf("%+v", st)
	}
}

// Catalog packages are installed only from https, from the catalog's own server and with a matching sha256.
func TestCatalogIntegrity(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	pkg := []byte(demoManifest)
	sum := fmt.Sprintf("%x", sha256.Sum256(pkg))
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pkg) }))
	defer other.Close()
	var index []byte
	cat := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/c/index.json":
			_, _ = w.Write(index)
		case "/c/demo.yaml":
			_, _ = w.Write(pkg)
		case "/c/moved.yaml":
			http.Redirect(w, r, strings.Replace(other.URL, "https://", "http://", 1)+"/demo.yaml", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cat.Close()
	// both test servers use the same certificate of net/http/httptest
	orig := catalogClient.Transport
	catalogClient.Transport = cat.Client().Transport
	t.Cleanup(func() { catalogClient.Transport = orig })

	type entry struct {
		ID      string            `json:"id"`
		Name    map[string]string `json:"name"`
		Version string            `json:"version"`
		File    string            `json:"file"`
		SHA256  string            `json:"sha256,omitempty"`
	}
	entries := []entry{
		{"nosum", map[string]string{"en": "x"}, "1.0.0", "demo.yaml", ""},
		{"badsum", map[string]string{"en": "x"}, "1.0.0", "demo.yaml", strings.Repeat("0", 64)},
		{"foreign", map[string]string{"en": "x"}, "1.0.0", other.URL + "/demo.yaml", sum},
		{"plain", map[string]string{"en": "x"}, "1.0.0", strings.Replace(cat.URL, "https://", "http://", 1) + "/c/demo.yaml", sum},
		{"redirect", map[string]string{"en": "x"}, "1.0.0", "moved.yaml", sum},
		{"good", map[string]string{"en": "x"}, "1.0.0", "demo.yaml", strings.ToUpper(sum)},
	}
	index, _ = json.Marshal(map[string]any{"ironwatch": 1, "extensions": entries})

	// the catalog itself only over https
	if r := a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": strings.Replace(cat.URL, "https://", "http://", 1) + "/c/index.json"}, 422); !strings.Contains(string(r.raw), "catalogUrl") {
		t.Fatalf("%s", r.raw)
	}
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": cat.URL + "/c/index.json"}, 200)
	if r := a.expect("GET", "/api/v1/extension-catalog", nil, 200); r.body["error"] != nil || len(r.body["extensions"].([]any)) != len(entries) {
		t.Fatalf("%s", r.raw)
	}
	for id, msg := range map[string]string{
		"nosum":    "sha256",
		"badsum":   "checksum",
		"foreign":  "catalog's server",
		"plain":    "catalog's server",
		"redirect": "non-https",
	} {
		r := a.expect("POST", "/api/v1/extension-catalog/"+id+"/install", nil, 502)
		if !strings.Contains(string(r.raw), msg) {
			t.Errorf("%s: %s", id, r.raw)
		}
	}
	if r := a.expect("GET", "/api/v1/extensions", nil, 200); strings.Contains(string(r.raw), "demo-api") {
		t.Fatal("package installed despite failed checks")
	}
	a.expect("POST", "/api/v1/extension-catalog/good/install", nil, 200)

	// a catalog stored over http by an earlier version is refused
	if err := e.st.PutSetting(t.Context(), ExtensionSettingsKey, ExtensionSettings{CatalogURL: "http://cat.example/index.json"}, nil); err != nil {
		t.Fatal(err)
	}
	if r := a.expect("GET", "/api/v1/extension-catalog", nil, 200); !strings.Contains(fmt.Sprint(r.body["error"]), "https") {
		t.Fatalf("%s", r.raw)
	}
}

type failTransport struct{}

func (failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network in this test")
}

// The default catalog is built into the binary: listing and installing work without network access.
func TestBuiltinCatalog(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	orig := catalogClient.Transport
	catalogClient.Transport = failTransport{}
	t.Cleanup(func() { catalogClient.Transport = orig })

	r := a.expect("GET", "/api/v1/extension-catalog", nil, 200)
	if r.body["error"] != nil || !strings.Contains(string(r.raw), `"mantisbt"`) {
		t.Fatalf("%s", r.raw)
	}
	a.expect("POST", "/api/v1/extension-catalog/mantisbt/install", nil, 200)
	if r := a.expect("GET", "/api/v1/extensions", nil, 200); !strings.Contains(string(r.raw), `"mantisbt"`) {
		t.Fatalf("not installed: %s", r.raw)
	}
	// an own catalog is still fetched from its server
	a.expect("PUT", "/api/v1/settings/extensions", map[string]any{"catalogUrl": "https://cat.example/index.json"}, 200)
	if r := a.expect("GET", "/api/v1/extension-catalog", nil, 200); !strings.Contains(fmt.Sprint(r.body["error"]), "no network") {
		t.Fatalf("%s", r.raw)
	}
}
