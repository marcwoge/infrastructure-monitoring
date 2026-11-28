// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/extensions"
)

// Endpoints for the runner on site collectors (ironwatch-runner). The runner
// authenticates with the agent token of its tenant and the agent key of its collector (agentcfg.KeyHeader)
// and names its collector; only instances of that tenant assigned to that collector are handed out or accepted.

const maxResultBody = 16 << 20

var collectorIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// collectorCaller checks token and collector name; it answers the request on failure.
func (s *Server) collectorCaller(w http.ResponseWriter, r *http.Request) (tenant, collector string, ok bool) {
	if s.opt.Extensions == nil {
		apiError(w, http.StatusServiceUnavailable, "unavailable", "")
		return "", "", false
	}
	collector = r.URL.Query().Get("id")
	if !collectorIDPattern.MatchString(collector) {
		apiError(w, http.StatusBadRequest, "bad_request", "id (collector name) required")
		return "", "", false
	}
	// the token must be valid for collectors, and the collector bound to this installation (its key)
	tenant, err := s.opt.AgentAuth.AuthorizeCollector(r, collector)
	var denied *agentcfg.Denied
	switch {
	case errors.Is(err, agentcfg.ErrUnauthorized):
		// also the central collector: it is the Ironwatch server itself and polls without a runner
		apiError(w, http.StatusUnauthorized, "unauthenticated", "invalid or revoked token")
		return "", "", false
	case errors.As(err, &denied):
		apiError(w, http.StatusForbidden, denied.Code, denied.Msg)
		return "", "", false
	case err != nil:
		s.internalError(w, err)
		return "", "", false
	}
	return tenant, collector, true
}

func (s *Server) collectorConfig(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	cfg, err := s.opt.Extensions.ConfigFor(r.Context(), tenant, collector)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func decodeResult(w http.ResponseWriter, r *http.Request) (extensions.RemoteResult, bool) {
	var res extensions.RemoteResult
	if err := json.NewDecoder(io.LimitReader(r.Body, maxResultBody)).Decode(&res); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return res, false
	}
	return res, true
}

func (s *Server) collectorResults(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	res, ok := decodeResult(w, r)
	if !ok {
		return
	}
	err := s.opt.Extensions.AcceptResult(r.Context(), tenant, collector, res)
	if errors.Is(err, extensions.ErrNotAssigned) {
		apiError(w, http.StatusForbidden, "not_assigned", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) collectorJobs(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.opt.Extensions.TakeJobs(tenant, collector)})
}

func (s *Server) collectorJobResult(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	res, ok := decodeResult(w, r)
	if !ok {
		return
	}
	if err := s.opt.Extensions.FinishJob(tenant, collector, r.PathValue("job"), res); err != nil {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// runnerBinary serves the runner for the collector installer (linux amd64/arm64).
func (s *Server) runnerBinary(w http.ResponseWriter, r *http.Request) { s.serveBinary(w, r, "runner") }

// watchdogBinary serves the watchdog for its installer (linux amd64/arm64).
func (s *Server) watchdogBinary(w http.ResponseWriter, r *http.Request) {
	s.serveBinary(w, r, "watchdog")
}

// binaryArchs are the architectures for which runner and watchdog are bundled.
var binaryArchs = []string{"amd64", "arm64"}

func (s *Server) binaryPath(name, arch string) string {
	return filepath.Join(s.opt.RunnerDir, "ironwatch-"+name+"-linux-"+arch)
}

// binarySums returns the SHA-256 (hex) of the bundled binary name ("runner", "watchdog") per architecture,
// for the installers that download it (missing binaries are left out).
func (s *Server) binarySums(name string) map[string]string {
	out := map[string]string{}
	for _, arch := range binaryArchs {
		if sum, err := s.sums.get(s.binaryPath(name, arch)); err == nil {
			out[arch] = sum
		}
	}
	return out
}

// sumCache remembers file checksums; an entry is recomputed when size or modification time change.
type sumCache struct {
	mu      sync.Mutex
	entries map[string]cachedSum
}

type cachedSum struct {
	size int64
	mod  time.Time
	sum  string
}

func (c *sumCache) get(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	e, ok := c.entries[path]
	c.mu.Unlock()
	if ok && e.size == fi.Size() && e.mod.Equal(fi.ModTime()) {
		return e.sum, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]cachedSum{}
	}
	c.entries[path] = cachedSum{size: fi.Size(), mod: fi.ModTime(), sum: sum}
	c.mu.Unlock()
	return sum, nil
}

func (s *Server) serveBinary(w http.ResponseWriter, r *http.Request, name string) {
	arch := r.PathValue("arch")
	if arch != "amd64" && arch != "arm64" {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	path := s.binaryPath(name, arch)
	f, err := os.Open(path)
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "runner not bundled in this build")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="ironwatch-`+name+`"`)
	_, _ = io.Copy(w, f)
}
