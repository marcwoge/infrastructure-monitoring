// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/imagescan"
	"ironwatch/internal/store"
	"ironwatch/internal/threatintel"
)

// Container image scanning (agent module "imagescan"). The root helper image-scan of a Linux agent reports the
// local Docker images (POST /agent/images), gets back which of them to scan, runs the trivy installed on the system
// and sends each report (POST /agent/images/report) and the CycloneDX SBOM derived from it (POST /agent/images/sbom).
// It authenticates like the agent's updater: agent token and agent key.

const (
	maxInventoryBody = 1 << 20
	maxReportBody    = 64 << 20 // uncompressed; reports of large images with all packages are a few MB
	maxSBOMBody      = 32 << 20 // uncompressed
	// maxReportVulns limits the findings kept per image (the most severe ones)
	maxReportVulns = 20000
	// scansPerRun limits the scans the helper runs one after another per hourly run
	scansPerRun = 10
	// uploadTimeout replaces the server's read and write timeouts for helper uploads (large reports on slow links)
	uploadTimeout = 10 * time.Minute
)

// imageAgent authenticates an image scan helper; it answers the request on failure.
func (s *Server) imageAgent(w http.ResponseWriter, r *http.Request) (tenant, host string, hours int, ok bool) {
	host = r.URL.Query().Get("id")
	tenant, err := s.opt.AgentAuth.AuthorizeServer(r, host)
	var denied *agentcfg.Denied
	switch {
	case errors.Is(err, agentcfg.ErrUnauthorized):
		apiError(w, http.StatusUnauthorized, "unauthenticated", "invalid or revoked token")
		return "", "", 0, false
	case errors.As(err, &denied):
		apiError(w, http.StatusForbidden, denied.Code, denied.Msg)
		return "", "", 0, false
	case err != nil:
		s.internalError(w, err)
		return "", "", 0, false
	}
	hours, assigned, err := s.opt.AgentAuth.ImageScanHours(r.Context(), tenant, host)
	if err != nil {
		s.internalError(w, err)
		return "", "", 0, false
	}
	if !assigned {
		// the module was removed: its findings (and alerts) go too
		if err := s.opt.Store.DeleteImageScans(r.Context(), tenant, host); err != nil {
			s.log.Warn("remove image scans", "tenant", tenant, "host", host, "err", err)
		}
		apiError(w, http.StatusConflict, "not_assigned", "the module \"container image scanning\" is not assigned to this system")
		return "", "", 0, false
	}
	return tenant, host, hours, true
}

// extendDeadlines replaces the server's short read and write timeouts for an upload: reports of large images take a
// while on slow links.
func extendDeadlines(w http.ResponseWriter) error {
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(uploadTimeout)); err != nil {
		return err
	}
	return rc.SetWriteDeadline(time.Now().Add(uploadTimeout + time.Minute))
}

// body reads a request body, gzip-compressed if the helper says so, up to limit bytes (uncompressed), with the
// upload deadlines.
func (s *Server) body(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if err := extendDeadlines(w); err != nil {
		s.log.Warn("image upload: cannot extend the request deadlines", "path", r.URL.Path, "err", err)
	}
	var rd io.Reader = r.Body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(io.LimitReader(r.Body, limit))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		rd = gz
	}
	b, err := io.ReadAll(io.LimitReader(rd, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("body larger than %d bytes", limit)
	}
	return b, nil
}

// POST /agent/images?id=<host> – the helper's image list (text, see package imagescan). The answer names the images
// to scan now, one "scan <image ID>" per line.
func (s *Server) agentImages(w http.ResponseWriter, r *http.Request) {
	tenant, host, hours, ok := s.imageAgent(w, r)
	if !ok {
		return
	}
	b, err := s.body(w, r, maxInventoryBody)
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	inv, err := imagescan.ParseInventory(bytes.NewReader(b))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	ctx := r.Context()
	if err := s.opt.Store.SetImageInventory(ctx, tenant, host, inv.Status, inv.TrivyVersion, inv.Images); err != nil {
		s.internalError(w, err)
		return
	}
	var scan []string
	if inv.Status == store.ImageScanOK {
		if scan, err = s.opt.Store.ImagesToScan(ctx, tenant, host, time.Now().Add(-time.Duration(hours)*time.Hour), scansPerRun); err != nil {
			s.internalError(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	var out strings.Builder
	for _, id := range scan {
		out.WriteString("scan " + id + "\n")
	}
	_, _ = io.WriteString(w, out.String())
}

// imageParam returns the image ID of a report request; it answers the request on failure.
func imageParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.URL.Query().Get("image")
	if !imagescan.ValidImageID(id) {
		apiError(w, http.StatusBadRequest, "bad_request", "image must be an image ID (sha256:…)")
		return "", false
	}
	return id, true
}

// POST /agent/images/report?id=<host>&image=<image ID>[&error=timeout|failed][&trivy=<version>] – a Trivy JSON
// report, or (with error) the note that the scan did not finish.
func (s *Server) agentImageReport(w http.ResponseWriter, r *http.Request) {
	tenant, host, _, ok := s.imageAgent(w, r)
	if !ok {
		return
	}
	imageID, ok := imageParam(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	res := store.ImageScanResult{TrivyVersion: trivyVersion(q.Get("trivy"))}
	switch e := q.Get("error"); e {
	case "":
		b, err := s.body(w, r, maxReportBody)
		if err != nil {
			apiError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		rep, err := imagescan.ParseReport(b)
		if err != nil {
			apiError(w, http.StatusBadRequest, "bad_report", err.Error())
			return
		}
		// the helper scans by tag: if the tag was moved to another image meanwhile, this report is not about it
		if rep.ImageID != "" && rep.ImageID != imageID {
			apiError(w, http.StatusConflict, "image_changed", "the report is about another image ("+rep.ImageID+")")
			return
		}
		res.OS, res.Vulns = rep.OS, capVulns(rep.Vulns, maxReportVulns)
	case "timeout", "failed":
		res.Error = e
	default:
		apiError(w, http.StatusBadRequest, "bad_request", "error must be timeout or failed")
		return
	}
	err := s.opt.Store.SaveImageScan(r.Context(), tenant, host, imageID, res)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "unknown_image", "report the image list first")
		return
	}
	if errors.Is(err, store.ErrNotRequested) {
		apiError(w, http.StatusConflict, "not_requested", "Ironwatch did not ask for a scan of this image")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if len(res.Vulns) > 0 {
		s.kickThreatIntel()
	}
	w.WriteHeader(http.StatusNoContent)
}

// capVulns keeps the n most severe findings.
func capVulns(v []store.ImageVuln, n int) []store.ImageVuln {
	if len(v) <= n {
		return v
	}
	sort.SliceStable(v, func(i, j int) bool {
		if sevRank[v[i].Severity] != sevRank[v[j].Severity] {
			return sevRank[v[i].Severity] < sevRank[v[j].Severity]
		}
		return v[i].Score > v[j].Score
	})
	return v[:n]
}

// kickThreatIntel loads KEV and EPSS once the first image findings arrive (a fresh installation without the security
// module has no CVEs to look up before): at most once an hour while the data was never loaded.
func (s *Server) kickThreatIntel() {
	st := s.opt.ThreatIntel.Status()
	if s.opt.RefreshThreatIntel == nil || !st.Enabled || !st.UpdatedAt.IsZero() {
		return
	}
	now := time.Now().Unix()
	last := s.intelKick.Load()
	if now-last < 3600 || !s.intelKick.CompareAndSwap(last, now) {
		return
	}
	s.opt.RefreshThreatIntel()
}

// trivyVersion returns v if it looks like a version ("" otherwise).
func trivyVersion(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if len(v) == 0 || len(v) > 40 || strings.Trim(v, "0123456789.-+abcdefghijklmnopqrstuvwxyz") != "" {
		return ""
	}
	return v
}

// POST /agent/images/sbom?id=<host>&image=<image ID> – the image's software bill of materials (CycloneDX JSON).
func (s *Server) agentImageSBOM(w http.ResponseWriter, r *http.Request) {
	tenant, host, _, ok := s.imageAgent(w, r)
	if !ok {
		return
	}
	imageID, ok := imageParam(w, r)
	if !ok {
		return
	}
	b, err := s.body(w, r, maxSBOMBody)
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	n, err := imagescan.ParseSBOM(b)
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_sbom", err.Error())
		return
	}
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	_, _ = zw.Write(b)
	_ = zw.Close()
	err = s.opt.Store.SaveImageSBOM(r.Context(), tenant, host, imageID, gz.Bytes(), n)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "unknown_image", "report the image list first")
		return
	}
	if errors.Is(err, store.ErrNotRequested) {
		apiError(w, http.StatusConflict, "not_requested", "send the SBOM right after the image's report")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- web UI ----------

// imageRef adds the system page to image API responses.
type imageView struct {
	store.ContainerImage
	HostID int64 `json:"hostId,omitempty"`
}

type imageHostView struct {
	store.ImageHostStatus
	HostID int64 `json:"hostId,omitempty"`
	Images int   `json:"images"`
}

// imageFindingRow is one vulnerability of an image, shaped like the security module's (vulnRow): the same
// severities, CVSS score, KEV/EPSS data and fix information.
type imageFindingRow struct {
	store.ImageVuln
	Image imageView        `json:"image"`
	Intel threatintel.Info `json:"intel"`
}

// hostIDs maps tenant|host to the ID of the system page.
func (s *Server) hostIDs(ctx context.Context) (map[string]int64, error) {
	hosts, err := s.opt.Store.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]int64, len(hosts))
	for _, h := range hosts {
		out[h.Tenant+"|"+strings.ToLower(h.Host)] = h.ID
	}
	return out, nil
}

// GET /api/v1/security/images – the image scan state of all systems and their images.
func (s *Server) listImages(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc := requestScope(r)
	ids, err := s.hostIDs(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	statuses, err := s.opt.Store.ImageHostStatuses(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	images, err := s.opt.Store.ListContainerImages(ctx, "", "")
	if err != nil {
		s.internalError(w, err)
		return
	}
	perHost := map[string]int{}
	outImages := []imageView{}
	for _, im := range images {
		if !sc.allows(im.Tenant) {
			continue
		}
		perHost[im.Tenant+"|"+im.Host]++
		outImages = append(outImages, imageView{ContainerImage: im, HostID: ids[im.Tenant+"|"+strings.ToLower(im.Host)]})
	}
	hosts := []imageHostView{}
	for _, h := range statuses {
		if sc.allows(h.Tenant) {
			hosts = append(hosts, imageHostView{ImageHostStatus: h, HostID: ids[h.Tenant+"|"+strings.ToLower(h.Host)], Images: perHost[h.Tenant+"|"+h.Host]})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts, "images": outImages})
}

// GET /api/v1/security/images/vulnerabilities?tenant=&host=&severity=&q=&exploited=1&running=1&sort=&limit= –
// vulnerabilities of images, ordered like the security module's: exploited first, then EPSS, severity, CVSS.
func (s *Server) imageVulnerabilities(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc := requestScope(r)
	q := r.URL.Query()
	fq := store.ImageFindingQuery{Text: strings.TrimSpace(q.Get("q")), RunningOnly: q.Get("running") == "1", Limit: 200}
	if !sc.all {
		fq.Tenants = sc.list()
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 500 {
		fq.Limit = n
	}
	if host := strings.TrimSpace(q.Get("host")); host != "" {
		fq.Tenant, fq.Host = q.Get("tenant"), host
	}
	for _, sev := range strings.Split(q.Get("severity"), ",") {
		if sev = strings.ToLower(strings.TrimSpace(sev)); sev != "" {
			fq.Severities = append(fq.Severities, sev)
		}
	}
	byPriority := q.Get("sort") != "severity"
	fq.BySeverity = !byPriority
	exploitedOnly := q.Get("exploited") == "1"
	// the exploited CVEs are only needed for the filter or the priority order, and only with KEV data loaded
	if (byPriority || exploitedOnly) && s.opt.ThreatIntel.Status().KEVCount > 0 {
		all, err := s.opt.Store.ImageCVEs(ctx)
		if err != nil {
			s.internalError(w, err)
			return
		}
		kev := s.opt.ThreatIntel.Exploited(all)
		if byPriority {
			fq.KEV = kev // exploited first, in the database (before the limit)
		}
		if exploitedOnly {
			fq.CVEs = kev
		}
	}
	if exploitedOnly {
		if fq.CVEs == nil {
			fq.CVEs = []string{} // no catalogue loaded: nothing is known to be exploited
		}
		fq.Severities = nil // exploited vulnerabilities whatever their CVSS severity
	}
	list, total, err := s.opt.Store.ImageFindings(ctx, fq)
	if err != nil {
		s.internalError(w, err)
		return
	}
	ids, err := s.hostIDs(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := make([]imageFindingRow, 0, len(list))
	for _, f := range list {
		f.Score = math.Round(f.Score*10) / 10
		out = append(out, imageFindingRow{ImageVuln: f.ImageVuln, Intel: s.opt.ThreatIntel.Lookup(f.CVE),
			Image: imageView{ContainerImage: f.Image, HostID: ids[f.Image.Tenant+"|"+strings.ToLower(f.Image.Host)]}})
	}
	if byPriority {
		// EPSS is not in the database: order the page (already exploited first, running, severity) by it too
		sort.SliceStable(out, func(i, j int) bool { return imagePriorityLess(out[i], out[j]) })
	}
	writeJSON(w, http.StatusOK, map[string]any{"vulnerabilities": out, "total": total, "intel": s.opt.ThreatIntel.Status()})
}

// imagePriorityLess orders like priorityLess, and images of running containers before others.
func imagePriorityLess(a, b imageFindingRow) bool {
	if a.Intel.KEV != b.Intel.KEV {
		return a.Intel.KEV
	}
	if a.Image.Running != b.Image.Running {
		return a.Image.Running
	}
	if a.Intel.EPSS != b.Intel.EPSS {
		return a.Intel.EPSS > b.Intel.EPSS
	}
	if sevRank[a.Severity] != sevRank[b.Severity] {
		return sevRank[a.Severity] < sevRank[b.Severity]
	}
	return a.Score > b.Score
}

// GET /api/v1/security/images/{id}/sbom – an image's software bill of materials (CycloneDX JSON).
func (s *Server) imageSBOM(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	im, gz, err := s.opt.Store.ImageSBOM(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (!requestScope(r).allows(im.Tenant) || gz == nil)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		s.internalError(w, err)
		return
	}
	defer zr.Close()
	name := strings.TrimPrefix(im.ImageID, "sha256:")[:12]
	if len(im.Tags) > 0 {
		name = im.Tags[0]
	}
	name = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' {
			return c
		}
		return '_'
	}, im.Host+"_"+name)
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.cdx.json"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.Copy(w, zr)
}

// GET /api/v1/hosts/{id}/images – image scan state and images of one system.
func (s *Server) hostImages(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	host, err := s.opt.Store.HostByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !requestScope(r).allows(host.Tenant)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	statuses, err := s.opt.Store.ImageHostStatuses(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	var status *store.ImageHostStatus
	for _, st := range statuses {
		if st.Tenant == host.Tenant && strings.EqualFold(st.Host, host.Host) {
			status = &st
			break
		}
	}
	if status == nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": nil, "images": []store.ContainerImage{}})
		return
	}
	images, err := s.opt.Store.ListContainerImages(r.Context(), status.Tenant, status.Host)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status, "images": images})
}
