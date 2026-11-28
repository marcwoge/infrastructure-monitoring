// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// ironwatch-watchdog watches Ironwatch from a second host. It checks the server at a
// fixed interval and reports an outage directly through the notification channels
// chosen in the web UI – without Ironwatch, so it still works when the server,
// its database or its alert engine fails. The configuration (channels, interval,
// language) is fetched from Ironwatch and cached locally for that case.
//
// Configuration (environment):
//
//	IRONWATCH_URL                 address of Ironwatch, e.g. https://monitoring.example.com
//	IRONWATCH_WATCHDOG_TOKEN_FILE file with the watchdog token (default /etc/ironwatch/watchdog-token)
//	IRONWATCH_WATCHDOG_STATE      cached configuration (default /var/lib/ironwatch-watchdog/config.json)
//	IRONWATCH_WATCHDOG_HOST       name of this host in messages (default: hostname)
package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // time zones for messages, also in minimal containers

	"ironwatch/internal/notify"
	"ironwatch/internal/version"
	"ironwatch/internal/watchdog"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	base := strings.TrimRight(os.Getenv("IRONWATCH_URL"), "/")
	if u, err := url.Parse(base); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		log.Error("IRONWATCH_URL (http/https) is required")
		os.Exit(2)
	}
	tokenFile := envOr("IRONWATCH_WATCHDOG_TOKEN_FILE", "/etc/ironwatch/watchdog-token")
	host := os.Getenv("IRONWATCH_WATCHDOG_HOST")
	if host == "" {
		host, _ = os.Hostname()
	}
	client := &http.Client{Timeout: 30 * time.Second}
	a := &watchdog.Agent{
		BaseURL:   base,
		Token:     func() (string, error) { b, err := os.ReadFile(tokenFile); return strings.TrimSpace(string(b)), err },
		StateFile: envOr("IRONWATCH_WATCHDOG_STATE", "/var/lib/ironwatch-watchdog/config.json"),
		Host:      host,
		HTTP:      client,
		Log:       log,
		Now:       time.Now,
		Build: func(ch watchdog.Channel) (notify.Sender, error) {
			return notify.Build(ch.Type, ch.Config, ch.Secret, notify.Options{HTTPClient: client})
		},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("ironwatch-watchdog started", "version", version.Get().Version, "ironwatch", base, "host", host)
	a.Run(ctx)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
