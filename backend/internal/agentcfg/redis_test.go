// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"strings"
	"testing"
)

func TestRedisConnection(t *testing.T) {
	for in, want := range map[string][3]string{
		"localhost:6379":                         {"localhost:6379", "", ""},
		" redis://127.0.0.1:6380 ":               {"redis://127.0.0.1:6380", "", ""},
		"redis://ironwatch:p%40ss@db:6379/0":     {"redis://db:6379", "ironwatch", "p@ss"},
		"rediss://:only-password@cache.lan:6380": {"rediss://cache.lan:6380", "", "only-password"},
		"valkey://mon:pw@[::1]:6379":             {"valkey://[::1]:6379", "mon", "pw"},
	} {
		addr, user, pw, err := RedisConnection(in)
		if err != nil || addr != want[0] || user != want[1] || pw != want[2] {
			t.Errorf("%q: %q %q %q %v", in, addr, user, pw, err)
		}
	}
	for _, bad := range []string{"", "http://host:6379", "redis://user@host:6379", "redis://", "user:pw@host:6379", "a b"} {
		if _, _, _, err := RedisConnection(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if ValidateDSN(ModMongoDB, "mongodb+srv://u:p@cluster.example.com") != nil || ValidateDSN(ModMongoDB, "postgres://x") == nil ||
		ValidateDSN(ModRedis, "redis://u@h") == nil || ValidateDSN(ModMySQL, "anything") != nil {
		t.Error("ValidateDSN")
	}
}

func TestGenerateRedisMongoDB(t *testing.T) {
	cfg := Generate(samples()["linux-server"]).Content
	for _, want := range []string{
		`prometheus.exporter.redis "redis_4" {`,
		`redis_addr         = "redis://localhost:6379"`,
		`redis_user         = "ironwatch"`,
		`redis_password     = "s3cr\"et"`,
		`config_command     = "-"`,
		`targets = prometheus.exporter.redis.redis_4.targets`,
		`replacement  = "cache"`,
		`prometheus.exporter.mongodb "mongodb_5" {`,
		`mongodb_uri              = "mongodb://ironwatch:pw@localhost:27017/admin"`,
		`collect_all              = false`,
		`targets = prometheus.exporter.mongodb.mongodb_5.targets`,
		`replacement  = "mongodb"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(cfg, "ironwatch:s3cr") {
		t.Error("the Redis password must not stay in the address")
	}
	// an invalid connection (e.g. stored before validation) is left out instead of breaking the configuration
	bad := Generate(Target{Kind: KindServer, OS: "linux", Modules: []Module{{Key: "r", Type: ModRedis, Secret: map[string]string{"dsn": "redis://u@h"}}}}).Content
	if strings.Contains(bad, "redis") {
		t.Error(bad)
	}
}
