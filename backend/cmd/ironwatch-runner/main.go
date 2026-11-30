// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// ironwatch-runner polls extension devices on a site collector: devices that the
// Ironwatch server cannot reach itself. It fetches its assignments from Ironwatch,
// polls the devices in the local network with the same engine as the server and
// sends the results back. It also runs the network discovery configured for its
// collector (sweep of the configured ranges, see package discovery) and reads the
// reports of Greenbone installations assigned to it (see package greenbone). It
// also reads the neighbours (LLDP, CDP) of its SNMP devices for the topology map.
// Connections to Ironwatch are outbound only.
//
// Configuration (environment):
//
//	IRONWATCH_URL             address of Ironwatch, e.g. https://monitoring.example.com
//	IRONWATCH_COLLECTOR_NAME  name of this collector (as registered by the collector)
//	IRONWATCH_TOKEN_FILE      file with the agent token (default /etc/ironwatch/token)
//	IRONWATCH_KEY_FILE        file with the collector's agent key, issued to the collector on its first
//	                          configuration fetch (default /etc/ironwatch/key/agent-key; optional)
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ironwatch/internal/discovery"
	"ironwatch/internal/extensions"
	"ironwatch/internal/greenbone"
	"ironwatch/internal/topology"
	"ironwatch/internal/version"
)

const (
	configEvery = time.Minute
	jobsEvery   = 3 * time.Second
	retryEvery  = 10 * time.Second
	parallel    = 8
)

type runner struct {
	base, name, tokenFile, keyFile string
	http                           *http.Client
	log                            *slog.Logger

	mu        sync.Mutex
	instances map[int64]extensions.RemoteInstance
	next      map[int64]time.Time
	running   map[int64]bool

	// discovering: a discovery run is in progress (one at a time)
	discovering atomic.Bool
	// fetching: Greenbone reports are being read (one batch at a time)
	fetching atomic.Bool
	// walking: neighbour walks are in progress (one batch at a time)
	walking atomic.Bool
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	r := &runner{
		base:      strings.TrimRight(os.Getenv("IRONWATCH_URL"), "/"),
		name:      os.Getenv("IRONWATCH_COLLECTOR_NAME"),
		tokenFile: envOr("IRONWATCH_TOKEN_FILE", "/etc/ironwatch/token"),
		keyFile:   envOr("IRONWATCH_KEY_FILE", "/etc/ironwatch/key/agent-key"),
		http:      &http.Client{Timeout: 30 * time.Second},
		log:       log,
		instances: map[int64]extensions.RemoteInstance{},
		next:      map[int64]time.Time{},
		running:   map[int64]bool{},
	}
	if u, err := url.Parse(r.base); err != nil || (u.Scheme != "http" && u.Scheme != "https") || r.name == "" {
		log.Error("IRONWATCH_URL (http/https) and IRONWATCH_COLLECTOR_NAME are required")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("ironwatch-runner started", "version", version.Get().Version, "ironwatch", r.base, "collector", r.name)
	r.run(ctx)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func (r *runner) run(ctx context.Context) {
	sem := make(chan struct{}, parallel)
	cfgTick := time.NewTicker(configEvery)
	jobTick := time.NewTicker(jobsEvery)
	pollTick := time.NewTicker(time.Second)
	defer cfgTick.Stop()
	defer jobTick.Stop()
	defer pollTick.Stop()
	// until the first assignment list arrives (e.g. the collector has not registered yet), retry quickly
	for !r.refresh(ctx) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryEvery):
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-cfgTick.C:
			r.refresh(ctx)
			r.discover(ctx)
			r.greenbone(ctx)
			r.walkNeighbors(ctx)
		case <-jobTick.C:
			r.jobs(ctx, sem)
		case <-pollTick.C:
			r.due(ctx, sem)
		}
	}
}

// call sends an authenticated request to Ironwatch; out may be nil.
func (r *runner) call(ctx context.Context, method, path string, body, out any) error {
	token, err := os.ReadFile(r.tokenFile)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, method, r.base+path+sep+"id="+url.QueryEscape(r.name), rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	// the collector's agent key proves that this runner belongs to the collector's installation
	// (collectors installed before Ironwatch 0.1.17 have none)
	if key, err := os.ReadFile(r.keyFile); err == nil && len(bytes.TrimSpace(key)) > 0 {
		req.Header.Set("X-Ironwatch-Agent-Key", strings.TrimSpace(string(key)))
	}
	req.Header.Set("User-Agent", "ironwatch-runner/"+version.Get().Version)
	req.Header.Set("X-Requested-With", "ironwatch") // expected by the API for all non-GET requests
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s %s: HTTP %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// refresh loads the assignments; it reports whether that worked.
func (r *runner) refresh(ctx context.Context) bool {
	var cfg extensions.RemoteConfig
	if err := r.call(ctx, http.MethodGet, "/agent/extensions", nil, &cfg); err != nil {
		if !errors.Is(err, context.Canceled) {
			r.log.Warn("assignments not loaded", "err", err)
		}
		return false
	}
	defer r.log.Debug("assignments loaded", "devices", len(cfg.Instances))
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[int64]bool{}
	for _, inst := range cfg.Instances {
		if inst.Device == nil {
			continue
		}
		if _, known := r.instances[inst.ID]; !known {
			r.log.Info("device assigned", "name", inst.Name, "extension", inst.ExtensionID)
		}
		r.instances[inst.ID] = inst
		seen[inst.ID] = true
	}
	for id, inst := range r.instances {
		if !seen[id] {
			r.log.Info("device removed", "name", inst.Name)
			delete(r.instances, id)
			delete(r.next, id)
			extensions.ReleaseInstance(id) // end long-lived connections (MQTT) of the device
		}
	}
	return true
}

func (r *runner) due(ctx context.Context, sem chan struct{}) {
	now := time.Now()
	r.mu.Lock()
	var todo []extensions.RemoteInstance
	for id, inst := range r.instances {
		if r.running[id] || now.Before(r.next[id]) {
			continue
		}
		r.running[id] = true
		r.next[id] = now.Add(time.Duration(max(inst.Interval, 10)) * time.Second)
		todo = append(todo, inst)
	}
	r.mu.Unlock()
	for _, inst := range todo {
		sem <- struct{}{}
		go func() {
			defer func() {
				<-sem
				r.mu.Lock()
				delete(r.running, inst.ID)
				r.mu.Unlock()
			}()
			res := extensions.Poll(extensions.WithInstance(ctx, inst.ID), inst.Device, inst.Values)
			if err := r.call(ctx, http.MethodPost, "/agent/extensions/results", toRemote(inst.ID, res), nil); err != nil && ctx.Err() == nil {
				r.log.Warn("result not delivered", "name", inst.Name, "err", err)
			}
		}()
	}
}

func (r *runner) jobs(ctx context.Context, sem chan struct{}) {
	var resp struct {
		Jobs []extensions.Job `json:"jobs"`
	}
	if err := r.call(ctx, http.MethodGet, "/agent/extensions/jobs", nil, &resp); err != nil {
		return // reported by refresh; jobs are polled often
	}
	for _, job := range resp.Jobs {
		if job.Instance.Device == nil {
			continue
		}
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			r.log.Info("connection test", "name", job.Instance.Name)
			res := extensions.Poll(extensions.WithTest(ctx), job.Instance.Device, job.Instance.Values)
			if err := r.call(ctx, http.MethodPost, "/agent/extensions/jobs/"+url.PathEscape(job.ID), toRemote(job.Instance.ID, res), nil); err != nil {
				r.log.Warn("test result not delivered", "err", err)
			}
		}()
	}
}

// reportRetries: waits before the next attempt to deliver a discovery report (about 30 minutes in all); Ironwatch
// considers a run without a report lost after store.StaleDiscoveryRun.
var reportRetries = []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 10 * time.Minute}

// discover asks Ironwatch for a due discovery run and starts it in the background.
func (r *runner) discover(ctx context.Context) {
	if r.discovering.Load() {
		return
	}
	var resp struct {
		Job *discovery.Job `json:"job"`
	}
	if err := r.call(ctx, http.MethodPost, "/agent/discovery/claim", nil, &resp); err != nil {
		r.log.Debug("discovery not available", "err", err) // e.g. an older Ironwatch
		return
	}
	if resp.Job == nil {
		return
	}
	job := *resp.Job
	r.discovering.Store(true)
	go func() {
		defer r.discovering.Store(false)
		r.log.Info("network discovery started", "subnets", job.Subnets, "ports", len(job.Ports), "rate", job.Rate)
		// a run that takes too long (e.g. an unreachable DNS server for every reverse lookup) is cut short and
		// reported as such
		rctx, cancel := context.WithTimeout(ctx, discovery.MaxRunDuration)
		defer cancel()
		sc := &discovery.Scanner{Net: &discovery.SystemNetwork{}, Log: r.log}
		rep := sc.Run(rctx, job)
		if ctx.Err() != nil {
			return // shutting down
		}
		r.log.Info("network discovery finished", "devices", len(rep.Devices), "scanned", rep.Scanned, "err", rep.Error)
		for attempt := 0; ; attempt++ {
			err := r.call(ctx, http.MethodPost, "/agent/discovery/report", rep, nil)
			if err == nil || ctx.Err() != nil {
				return
			}
			if attempt == len(reportRetries) {
				r.log.Error("discovery report not delivered, giving up", "err", err)
				return
			}
			r.log.Warn("discovery report not delivered, retrying", "err", err, "in", reportRetries[attempt])
			select {
			case <-ctx.Done():
				return
			case <-time.After(reportRetries[attempt]):
			}
		}
	}()
}

// greenbone asks Ironwatch for due Greenbone fetches and runs them one after another in the background.
func (r *runner) greenbone(ctx context.Context) {
	if r.fetching.Load() {
		return
	}
	var resp struct {
		Jobs []greenbone.Job `json:"jobs"`
	}
	if err := r.call(ctx, http.MethodPost, "/agent/greenbone/claim", nil, &resp); err != nil {
		r.log.Debug("greenbone not available", "err", err) // e.g. an older Ironwatch
		return
	}
	if len(resp.Jobs) == 0 {
		return
	}
	r.fetching.Store(true)
	go func() {
		defer r.fetching.Store(false)
		for _, job := range resp.Jobs {
			rep := greenbone.Fetch(ctx, job, nil)
			if ctx.Err() != nil {
				return
			}
			r.log.Info("greenbone reports read", "connection", job.Connection, "reports", len(rep.Reports), "results", len(rep.Results), "err", rep.Error)
			for attempt := 0; ; attempt++ {
				err := r.upload(ctx, "/agent/greenbone/report", rep)
				if err == nil || ctx.Err() != nil {
					break
				}
				if attempt == 3 {
					r.log.Error("greenbone report not delivered, giving up", "err", err)
					break
				}
				r.log.Warn("greenbone report not delivered, retrying", "err", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(reportRetries[attempt]):
				}
			}
		}
	}()
}

// walkNeighbors asks Ironwatch for the devices due for a neighbour walk (read-only SNMP walks of LLDP-MIB and
// CISCO-CDP-MIB) and reports what it read.
func (r *runner) walkNeighbors(ctx context.Context) {
	if r.walking.Load() {
		return
	}
	var job topology.Job
	if err := r.call(ctx, http.MethodPost, "/agent/topology/claim", nil, &job); err != nil {
		r.log.Debug("topology not available", "err", err) // e.g. an older Ironwatch
		return
	}
	if len(job.Targets) == 0 {
		return
	}
	r.walking.Store(true)
	go func() {
		defer r.walking.Store(false)
		rep := topology.Report{}
		for _, t := range job.Targets {
			res := topology.Walk(ctx, t, nil)
			if ctx.Err() != nil {
				return
			}
			if res.Error != "" {
				r.log.Warn("neighbour walk failed", "device", t.Name, "err", res.Error)
			}
			rep.Results = append(rep.Results, res)
		}
		if err := r.call(ctx, http.MethodPost, "/agent/topology/report", rep, nil); err != nil {
			r.log.Warn("neighbour report not delivered", "err", err) // the devices are handed out again later
		}
	}()
}

// upload sends a large JSON body gzip-compressed with a long timeout.
func (r *runner) upload(ctx context.Context, path string, body any) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(body); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	token, err := os.ReadFile(r.tokenFile)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.base+path+"?id="+url.QueryEscape(r.name), &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	if key, err := os.ReadFile(r.keyFile); err == nil && len(bytes.TrimSpace(key)) > 0 {
		req.Header.Set("X-Ironwatch-Agent-Key", strings.TrimSpace(string(key)))
	}
	req.Header.Set("User-Agent", "ironwatch-runner/"+version.Get().Version)
	req.Header.Set("X-Requested-With", "ironwatch")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("POST %s: HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

func toRemote(id int64, res extensions.Result) extensions.RemoteResult {
	return extensions.RemoteResult{InstanceID: id, Up: res.Up, DurationMs: res.Duration.Milliseconds(), Samples: res.Samples, Requests: res.Requests}
}
