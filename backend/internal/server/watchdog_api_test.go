// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/upstream"
	"ironwatch/internal/watchdog"
)

func TestWatchdogAPI(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()

	hook := a.expect("POST", "/api/v1/notification-channels", map[string]any{"name": "Ops", "type": "webhook", "enabled": true,
		"minSeverity": "warning", "locale": "en", "sendResolved": true,
		"config": map[string]any{"url": "https://hooks.example/x"}, "secret": map[string]any{"authorization": "Bearer top-secret"}}, 201)
	hookID := hook.body["id"].(float64)
	push := a.expect("POST", "/api/v1/notification-channels", map[string]any{"name": "Push", "type": "ntfy", "enabled": true,
		"minSeverity": "warning", "locale": "en", "sendResolved": true, "config": map[string]any{"topic": "ops"}, "secret": map[string]any{}}, 201)
	pushID := push.body["id"].(float64)

	r := a.expect("GET", "/api/v1/settings/watchdog", nil, 200)
	if r.body["hasToken"] != false || r.body["settings"].(map[string]any)["intervalSeconds"] != float64(watchdog.DefaultInterval) {
		t.Fatalf("defaults: %s", r.raw)
	}
	good := map[string]any{"enabled": true, "channelIds": []float64{hookID}, "intervalSeconds": 30, "failAfter": 2, "repeatMinutes": 60, "locale": "en"}
	for field, v := range map[string]any{"intervalSeconds": 5, "failAfter": 0, "repeatMinutes": -1, "locale": "fr", "channelIds": []float64{pushID}} {
		bad := map[string]any{}
		for k, x := range good {
			bad[k] = x
		}
		bad[field] = v
		if r := a.call("PUT", "/api/v1/settings/watchdog", bad); r.status != 422 || r.body["field"] != field {
			t.Fatalf("%s=%v accepted: %d %s", field, v, r.status, r.raw)
		}
	}
	if r := a.call("PUT", "/api/v1/settings/watchdog", map[string]any{"enabled": true, "channelIds": []float64{}, "intervalSeconds": 30,
		"failAfter": 2, "repeatMinutes": 60, "locale": "en"}); r.body["field"] != "channelIds" {
		t.Fatalf("enabled without channels: %s", r.raw)
	}
	a.expect("PUT", "/api/v1/settings/watchdog", good, 200)

	// no token yet: the watchdog is not reported as component
	if _, ok := e.srv.WatchdogComponent(context.Background()); ok {
		t.Fatal("component without token")
	}
	tok := a.expect("POST", "/api/v1/settings/watchdog/token", nil, 201).body["token"].(string)
	if !strings.HasPrefix(tok, "iww_") || len(tok) != 47 {
		t.Fatalf("token %q", tok)
	}
	if r := a.expect("GET", "/api/v1/settings/watchdog", nil, 200); strings.Contains(string(r.raw), tok) || r.body["tokenPrefix"] != tok[:10] {
		t.Fatalf("token leaked or prefix missing: %s", r.raw)
	}

	if st, _ := agentCall(t, e, "iww_wrong", "GET", "/watchdog/status", nil); st != 401 {
		t.Fatalf("wrong token: %d", st)
	}
	st, raw := agentCall(t, e, tok, "GET", "/watchdog/status", nil)
	var status watchdog.Status
	_ = json.Unmarshal(raw, &status)
	if st != 200 || !status.OK || !status.Database {
		t.Fatalf("status: %d %s", st, raw)
	}
	st, raw = agentCall(t, e, tok, "GET", "/watchdog/config", nil)
	var cfg watchdog.Config
	_ = json.Unmarshal(raw, &cfg)
	if st != 200 || len(cfg.Channels) != 1 || cfg.Channels[0].Name != "Ops" || !strings.Contains(string(cfg.Channels[0].Secret), "top-secret") ||
		cfg.IntervalSeconds != 30 || cfg.FailAfter != 2 || cfg.Locale != "en" {
		t.Fatalf("config: %d %s", st, raw)
	}
	// the webhook URL is sealed now; the watchdog (possibly an older version) still gets it in the config
	if !strings.Contains(string(cfg.Channels[0].Config), `"url":"https://hooks.example/x"`) || !strings.Contains(string(cfg.Channels[0].Secret), "https://hooks.example/x") {
		t.Fatalf("webhook URL for the watchdog: %s", raw)
	}

	// contact recorded → component up; long silence → down
	if c, ok := e.srv.WatchdogComponent(context.Background()); !ok || c.State != upstream.StateUp {
		t.Fatalf("component after contact: %+v %v", c, ok)
	}
	e.srv.wdMu.Lock()
	e.srv.wdContact.at = time.Now().Add(-10 * time.Minute)
	e.srv.wdMu.Unlock()
	e.srv.started = time.Now().Add(-time.Hour)
	if c, _ := e.srv.WatchdogComponent(context.Background()); c.State != upstream.StateDown {
		t.Fatalf("silent watchdog not reported: %+v", c)
	}

	// a new token revokes the old one; disabling stops all access
	tok2 := a.expect("POST", "/api/v1/settings/watchdog/token", nil, 201).body["token"].(string)
	if st, _ := agentCall(t, e, tok, "GET", "/watchdog/status", nil); st != 401 {
		t.Fatalf("old token still valid: %d", st)
	}
	good["enabled"] = false
	a.expect("PUT", "/api/v1/settings/watchdog", good, 200)
	if st, _ := agentCall(t, e, tok2, "GET", "/watchdog/status", nil); st != 401 {
		t.Fatalf("disabled watchdog accepted: %d", st)
	}

	// viewers must not touch the watchdog settings
	tmp := a.expect("POST", "/api/v1/users", map[string]string{"username": "viewer1", "role": "viewer"}, 201).body["temporaryPassword"].(string)
	v := e.client()
	v.expect("POST", "/api/v1/auth/login", map[string]string{"username": "viewer1", "password": tmp}, 200)
	v.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "viewer-own-password"}, 200)
	v.expect("GET", "/api/v1/settings/watchdog", nil, 403)
}
