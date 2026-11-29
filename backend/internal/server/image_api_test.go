// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
)

const (
	testNginxID  = "sha256:a8758716bb6aa4d90071160d27028fe4eaee7ce8166221a97d30440c8eac2be6"
	testBackupID = "sha256:0f5e2b3c4d1a6978e8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3928170f6e5d4c3b2"
)

// imagePost sends a helper request (agent token and key); gz compresses the body like the helper.
func imagePost(t *testing.T, e *env, tok, key, path string, body []byte, gz bool) (int, string) {
	t.Helper()
	if gz {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write(body)
		_ = w.Close()
		body = b.Bytes()
	}
	req, _ := http.NewRequest("POST", e.ts.URL+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(agentcfg.KeyHeader, key)
	req.Header.Set("X-Requested-With", "ironwatch")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw)
}

func fixtureFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "imagescan", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestImageScanAPI(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	ctx := context.Background()
	tid := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	tok := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "servers"}, 201).body["token"].(string)

	// docker01 registers (agent key with its first module)
	_, _, hdr := moduleWithHeader(t, e, tok, agentcfg.KeyRequest, "role=server&os=linux&id=docker01")
	key := hdr.Get(agentcfg.KeyHeader)
	inventory := fixtureFile(t, "inventory.txt")

	// not assigned yet: refused, nothing stored
	if st, _ := imagePost(t, e, tok, key, "/agent/images?id=docker01", inventory, false); st != 409 {
		t.Fatalf("without module: %d", st)
	}
	// the module with a rescan interval out of bounds, then valid
	a.expect("POST", "/api/v1/agent-profiles", map[string]any{"name": "Images", "tenantId": tid, "enabled": true,
		"modules": []map[string]any{{"type": "imagescan", "scanHours": 1000}}}, 422)
	profile := a.expect("POST", "/api/v1/agent-profiles", map[string]any{"name": "Images", "tenantId": tid, "enabled": true, "os": "linux",
		"modules": []map[string]any{{"type": "imagescan", "scanHours": 12}}}, 200)
	profileID := itoa(int64(profile.body["id"].(float64)))
	if st, mod, _ := moduleWithHeader(t, e, tok, key, "role=server&os=linux&id=docker01"); st != 200 || !strings.Contains(mod, agentcfg.ImageScanMarker+" 12h") {
		t.Fatalf("module without marker: %d\n%s", st, mod)
	}

	// authentication: wrong key, unknown agent, bad token
	if st, _ := imagePost(t, e, tok, agentcfg.KeyPrefix+strings.Repeat("0", 48), "/agent/images?id=docker01", inventory, false); st != 403 {
		t.Fatalf("wrong key: %d", st)
	}
	if st, _ := imagePost(t, e, tok, key, "/agent/images?id=ghost", inventory, false); st != 403 {
		t.Fatalf("unknown agent: %d", st)
	}
	if st, _ := imagePost(t, e, "nope", key, "/agent/images?id=docker01", inventory, false); st != 401 {
		t.Fatalf("bad token: %d", st)
	}

	// the image list: both kept images are to be scanned, the image of the running container first
	st, body := imagePost(t, e, tok, key, "/agent/images?id=docker01", inventory, true)
	if st != 200 || body != "scan "+testNginxID+"\nscan "+testBackupID+"\n" {
		t.Fatalf("image list: %d %q", st, body)
	}
	// reports: bad JSON, a report about another image, an unknown image
	if st, _ := imagePost(t, e, tok, key, "/agent/images/report?id=docker01&image="+testNginxID, []byte("{}"), false); st != 400 {
		t.Fatalf("bad report: %d", st)
	}
	if st, _ := imagePost(t, e, tok, key, "/agent/images/report?id=docker01&image="+testBackupID, fixtureFile(t, "trivy-nginx.json"), false); st != 409 {
		t.Fatalf("report of another image: %d", st)
	}
	if st, _ := imagePost(t, e, tok, key, "/agent/images/report?id=docker01&error=failed&image=sha256:"+strings.Repeat("9", 64), nil, false); st != 404 {
		t.Fatalf("unknown image: %d", st)
	}
	if st, b := imagePost(t, e, tok, key, "/agent/images/report?id=docker01&trivy=0.58.1&image="+testNginxID, fixtureFile(t, "trivy-nginx.json"), true); st != 204 {
		t.Fatalf("report: %d %s", st, b)
	}
	if st, b := imagePost(t, e, tok, key, "/agent/images/sbom?id=docker01&image="+testNginxID, fixtureFile(t, "sbom-nginx.cdx.json"), true); st != 204 {
		t.Fatalf("sbom: %d %s", st, b)
	}
	if st, _ := imagePost(t, e, tok, key, "/agent/images/report?id=docker01&error=timeout&image="+testBackupID, nil, false); st != 204 {
		t.Fatalf("timeout: %d", st)
	}
	// the hand-out is used up: no second report, no SBOM for a failed scan
	if st, _ := imagePost(t, e, tok, key, "/agent/images/report?id=docker01&image="+testNginxID, fixtureFile(t, "trivy-nginx.json"), false); st != 409 {
		t.Fatalf("report not asked for: %d", st)
	}
	if st, _ := imagePost(t, e, tok, key, "/agent/images/sbom?id=docker01&image="+testBackupID, fixtureFile(t, "sbom-nginx.cdx.json"), false); st != 409 {
		t.Fatalf("SBOM after a failed scan: %d", st)
	}
	// all scanned within the interval: nothing more to do
	if st, body := imagePost(t, e, tok, key, "/agent/images?id=docker01", inventory, false); st != 200 || body != "" {
		t.Fatalf("second image list: %d %q", st, body)
	}

	// web UI: images and their state
	var list struct {
		Hosts  []map[string]any
		Images []map[string]any
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/images", nil, 200).raw, &list)
	if len(list.Hosts) != 1 || list.Hosts[0]["status"] != "ok" || list.Hosts[0]["trivyVersion"] != "0.58.1" || list.Hosts[0]["images"] != 2.0 {
		t.Fatalf("hosts: %v", list.Hosts)
	}
	if len(list.Images) != 2 {
		t.Fatalf("images (dangling ones are not kept): %v", list.Images)
	}
	nginx := list.Images[0]
	vulns := nginx["vulns"].(map[string]any)
	if nginx["imageId"] != testNginxID || nginx["running"] != true || nginx["os"] != "debian 12.4" || nginx["sbomComponents"] != 3.0 ||
		vulns["critical"] != 1.0 || vulns["high"] != 1.0 || vulns["pending"] != 1.0 || nginx["fixable"] != 3.0 {
		t.Fatalf("nginx image: %v", nginx)
	}
	if list.Images[1]["scanError"] != "timeout" {
		t.Fatalf("backup image: %v", list.Images[1])
	}
	// vulnerabilities, shaped like those of the security module
	var vl struct {
		Vulnerabilities []map[string]any
		Total           int
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/images/vulnerabilities?severity=critical,high", nil, 200).raw, &vl)
	if vl.Total != 2 || vl.Vulnerabilities[0]["id"] != "CVE-2023-45853" || vl.Vulnerabilities[1]["fixed"] != "1:9.2p1-2+deb12u3" {
		t.Fatalf("vulnerabilities: %+v", vl)
	}
	img := vl.Vulnerabilities[1]["image"].(map[string]any)
	if img["host"] != "docker01" || img["tags"].([]any)[0] != "nginx:1.25.3" || img["containers"].([]any)[0].(map[string]any)["name"] != "proxy-old" {
		t.Fatalf("image of a finding: %v", img)
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/images/vulnerabilities?q=healthcheck", nil, 200).raw, &vl)
	if vl.Total != 1 || vl.Vulnerabilities[0]["id"] != "GHSA-qppj-fm5r-hxr3" {
		t.Fatalf("search: %+v", vl)
	}
	// the SBOM download
	id := itoa(int64(nginx["id"].(float64)))
	r := a.expect("GET", "/api/v1/security/images/"+id+"/sbom", nil, 200)
	if !bytes.Contains(r.raw, []byte(`"bomFormat": "CycloneDX"`)) {
		t.Fatalf("sbom: %.200s", r.raw)
	}

	// tenant scope: a viewer of another tenant sees nothing
	v := e.loginAs(a, "viewer-other", "viewer", []string{"other"})
	_ = json.Unmarshal(v.expect("GET", "/api/v1/security/images", nil, 200).raw, &list)
	if len(list.Hosts) != 0 || len(list.Images) != 0 {
		t.Fatalf("other tenant sees images: %v", list)
	}
	v.expect("GET", "/api/v1/security/images/"+id+"/sbom", nil, 404)
	_ = json.Unmarshal(v.expect("GET", "/api/v1/security/images/vulnerabilities", nil, 200).raw, &vl)
	if len(vl.Vulnerabilities) != 0 {
		t.Fatalf("other tenant sees vulnerabilities: %v", vl)
	}

	// system page
	if err := e.st.UpsertHost(ctx, store.HostRecord{Tenant: "acme", Host: "docker01", OS: "linux", LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	hosts, _ := e.st.ListHosts(ctx)
	var hostResp struct {
		Status *store.ImageHostStatus
		Images []store.ContainerImage
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/hosts/"+itoa(hosts[0].ID)+"/images", nil, 200).raw, &hostResp)
	if hostResp.Status == nil || len(hostResp.Images) != 2 {
		t.Fatalf("system page: %+v", hostResp)
	}

	// without trivy: the list is kept up to date, nothing to scan; an image gone is removed with its findings
	st, body = imagePost(t, e, tok, key, "/agent/images?id=docker01", []byte("status trivy_missing\nimage "+testNginxID+" nginx:1.25.3 -\n"), false)
	if st != 200 || body != "" {
		t.Fatalf("trivy missing: %d %q", st, body)
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/images", nil, 200).raw, &list)
	if list.Hosts[0]["status"] != "trivy_missing" || len(list.Images) != 1 || list.Images[0]["vulns"].(map[string]any)["critical"] != 1.0 {
		t.Fatalf("after trivy_missing: %v %v", list.Hosts, list.Images)
	}
	// Docker unreachable: the last images stay
	imagePost(t, e, tok, key, "/agent/images?id=docker01", []byte("status docker_missing\n"), false)
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/images", nil, 200).raw, &list)
	if list.Hosts[0]["status"] != "docker_missing" || len(list.Images) != 1 {
		t.Fatalf("after docker_missing: %v %v", list.Hosts, list.Images)
	}

	// the module is unassigned: the next report is refused and the findings are gone
	a.expect("DELETE", "/api/v1/agent-profiles/"+profileID, nil, 204)
	if st, _ := imagePost(t, e, tok, key, "/agent/images?id=docker01", inventory, false); st != 409 {
		t.Fatalf("after unassigning: %d", st)
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/images", nil, 200).raw, &list)
	if len(list.Hosts) != 0 || len(list.Images) != 0 {
		t.Fatalf("findings kept after unassigning: %v %v", list.Hosts, list.Images)
	}

	// deleting the agent removes its findings too
	if err := e.st.SetImageInventory(ctx, "acme", "docker01", store.ImageScanOK, "", []store.ImageInventory{{ImageID: testNginxID, Tags: []string{"nginx:1"}}}); err != nil {
		t.Fatal(err)
	}
	a.expect("DELETE", "/api/v1/agents/"+itoa(int64(agentByName(t, a, "docker01")["id"].(float64))), nil, 204)
	if systems, err := e.st.ImageScanSystems(ctx); err != nil || len(systems) != 0 {
		t.Fatalf("image scans kept after deleting the agent: %v %v", systems, err)
	}
	if images, err := e.st.ListContainerImages(ctx, "", ""); err != nil || len(images) != 0 {
		t.Fatalf("images kept after deleting the agent: %v %v", images, err)
	}
}

// The alert rule: images of running containers with critical vulnerabilities that have a fix (or exploited ones).
func TestImageVulnRule(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := e.st.SetImageInventory(ctx, "acme", "docker01", store.ImageScanOK, "0.58.1", []store.ImageInventory{
		{ImageID: testNginxID, Tags: []string{"nginx:1.25.3"}, Containers: []store.ImageContainer{{Name: "web", Running: true}}},
		{ImageID: testBackupID, Tags: []string{"backup:3.2"}, Containers: []store.ImageContainer{{Name: "backup"}}},
	}); err != nil {
		t.Fatal(err)
	}
	vulns := []store.ImageVuln{
		{CVE: "CVE-2024-0001", Package: "a", Installed: "1", Fixed: "2", Severity: "critical", Score: 9.8},
		{CVE: "CVE-2024-0001", Package: "b", Installed: "1", Fixed: "2", Severity: "critical", Score: 9.8},
		{CVE: "CVE-2024-0002", Package: "c", Installed: "1", Severity: "critical", Score: 9.1}, // no fix
		{CVE: "CVE-2024-0003", Package: "d", Installed: "1", Fixed: "2", Severity: "high", Score: 8},
	}
	// reports only for images handed out
	if err := e.st.SaveImageScan(ctx, "acme", "docker01", testNginxID, store.ImageScanResult{Vulns: vulns}); err != store.ErrNotRequested {
		t.Fatalf("report not asked for: %v", err)
	}
	if ids, err := e.st.ImagesToScan(ctx, "acme", "docker01", time.Now(), 10); err != nil || len(ids) != 2 || ids[0] != testNginxID {
		t.Fatalf("to scan: %v %v", ids, err)
	}
	// asked for: not handed out again for a while
	if ids, err := e.st.ImagesToScan(ctx, "acme", "docker01", time.Now(), 10); err != nil || len(ids) != 0 {
		t.Fatalf("handed out twice: %v %v", ids, err)
	}
	for _, id := range []string{testNginxID, testBackupID} {
		if err := e.st.SaveImageScan(ctx, "acme", "docker01", id, store.ImageScanResult{Vulns: vulns}); err != nil {
			t.Fatal(err)
		}
	}
	findings, total, err := e.st.ImageFindings(ctx, store.ImageFindingQuery{RunningOnly: true, Severities: []string{"critical"}, Limit: 1})
	if err != nil || len(findings) != 1 || total != 3 {
		t.Fatalf("running critical findings: %d of %d, %v", len(findings), total, err)
	}
	findings, _, err = e.st.ImageFindings(ctx, store.ImageFindingQuery{RunningOnly: true, Severities: []string{"critical"}})
	if err != nil || len(findings) != 3 {
		t.Fatalf("running critical findings: %d %v", len(findings), err)
	}
	// the alert source: critical with a fix, or exploited (KEV), selected in the database; exploited first
	findings, _, err = e.st.ImageFindings(ctx, store.ImageFindingQuery{RunningOnly: true, Alerting: true, KEV: []string{"CVE-2024-0003"}})
	if err != nil || len(findings) != 3 || findings[0].CVE != "CVE-2024-0003" || findings[1].CVE != "CVE-2024-0001" {
		t.Fatalf("alerting findings: %+v %v", findings, err)
	}
	// tenant scope in the database
	if f, total, err := e.st.ImageFindings(ctx, store.ImageFindingQuery{Tenants: []string{"other"}}); err != nil || len(f) != 0 || total != 0 {
		t.Fatalf("other tenant: %d %d %v", len(f), total, err)
	}
	// default order: running containers before others of the same severity; by severity: severity and score only
	crit := store.ImageFindingQuery{Severities: []string{"critical"}}
	if f, _, err := e.st.ImageFindings(ctx, crit); err != nil || f[0].Image.ImageID != testNginxID || f[1].Image.ImageID != testNginxID {
		t.Fatalf("priority order: %+v %v", f, err)
	}
	crit.BySeverity = true
	if f, _, err := e.st.ImageFindings(ctx, crit); err != nil || f[0].CVE != "CVE-2024-0001" || f[0].Image.ImageID != testBackupID {
		t.Fatalf("severity order: %+v %v", f, err)
	}
	for _, f := range findings {
		if f.Image.ImageID != testNginxID {
			t.Fatalf("stopped container's image listed: %+v", f)
		}
	}
	if alerting.Unit(alerting.KindImageVuln) != "" || alerting.ResolveDelay(alerting.KindImageVuln) == 0 {
		t.Fatal("rule unit or resolve delay")
	}
}

// Uploads of the image scan helper get longer deadlines than the server's short read timeout – through the whole
// middleware chain (the status recorder must let http.ResponseController reach the connection).
func TestImageUploadDeadline(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	tid := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	tok := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "servers"}, 201).body["token"].(string)
	_, _, hdr := moduleWithHeader(t, e, tok, agentcfg.KeyRequest, "role=server&os=linux&id=docker01")
	key := hdr.Get(agentcfg.KeyHeader)
	a.expect("POST", "/api/v1/agent-profiles", map[string]any{"name": "Images", "tenantId": tid, "enabled": true, "os": "linux",
		"modules": []map[string]any{{"type": "imagescan"}}}, 200)

	// a server with the production timeouts shortened: the body arrives after the read timeout
	ts := httptest.NewUnstartedServer(e.srv.Handler())
	ts.Config.ReadTimeout = 300 * time.Millisecond
	ts.Config.WriteTimeout = 300 * time.Millisecond
	ts.Start()
	defer ts.Close()

	inventory := fixtureFile(t, "inventory.txt")
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(inventory[:20])
		time.Sleep(900 * time.Millisecond)
		_, _ = pw.Write(inventory[20:])
		_ = pw.Close()
	}()
	req, _ := http.NewRequest("POST", ts.URL+"/agent/images?id=docker01", pr)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(agentcfg.KeyHeader, key)
	req.Header.Set("X-Requested-With", "ironwatch")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("slow upload: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(body), "scan "+testNginxID) {
		t.Fatalf("slow upload: %d %s", res.StatusCode, body)
	}
}
