// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"slices"
	"testing"

	"ironwatch/internal/store"
)

func TestDiscovery(t *testing.T) {
	if got := ParseFound(" postgres,docker,evil;rm,docker-access,docker,"); !slices.Equal(got, []string{"docker", "docker-access", "postgres"}) {
		t.Fatalf("%q", got)
	}
	keys := func(s []Suggestion) []string {
		var out []string
		for _, x := range s {
			out = append(out, x.Key)
		}
		return out
	}
	lin := store.Agent{OS: "linux", Discovered: []string{"docker", "postgres", "mysql", "nginx", "iis"}}
	s := Suggestions(lin, nil)
	if !slices.Equal(keys(s), []string{"docker", "postgres", "mysql", "nginx"}) {
		t.Fatalf("IIS is Windows-only: %q", keys(s))
	}
	if !s[0].NeedsAccess || !s[1].NeedsDSN || s[1].DefaultDSN == "" || s[2].DefaultDSN != "" || s[3].NeedsDSN {
		t.Errorf("%+v", s)
	}
	// covered modules are not suggested again; log files only when all paths are there
	covered := []Module{{Type: ModDocker}, {Type: ModPostgres}, {Type: ModLogFiles, Paths: []string{"/var/log/app/*.log"}}}
	lin.Discovered = append(lin.Discovered, FlagDockerAccess)
	if got := keys(Suggestions(lin, covered)); !slices.Equal(got, []string{"mysql", "nginx"}) {
		t.Errorf("%q", got)
	}
	// a web server whose logs are only collected as log files is suggested again (access statistics, status)
	covered = append(covered, Module{Type: ModLogFiles, Paths: []string{"/var/log/nginx/*.log"}})
	if got := keys(Suggestions(lin, covered)); !slices.Equal(got, []string{"mysql", "nginx"}) {
		t.Errorf("%q", got)
	}
	covered = append(covered, Module{Type: ModNginx, Paths: []string{"/var/log/nginx/*.log"}})
	if got := keys(Suggestions(lin, covered)); !slices.Equal(got, []string{"mysql"}) {
		t.Errorf("%q", got)
	}
	// Apache (Debian: apache, RHEL: httpd) becomes the Apache module
	if svc, _ := LookupService("httpd"); svc.Module != ModApache || svc.Paths[0] != "/var/log/httpd/*log" {
		t.Errorf("%+v", svc)
	}
	// Redis and MongoDB need a connection with credentials (no passwordless default)
	rm := Suggestions(store.Agent{OS: "linux", Discovered: ParseFound("mongodb,redis")}, nil)
	if !slices.Equal(keys(rm), []string{"redis", "mongodb"}) || !rm[0].NeedsDSN || rm[0].DefaultDSN != "" || rm[1].Module != ModMongoDB {
		t.Errorf("%+v", rm)
	}
	// Windows: no passwordless default for databases
	win := store.Agent{OS: "windows", Discovered: []string{"postgres", "iis", "mssql", "docker"}}
	ws := Suggestions(win, nil)
	if !slices.Equal(keys(ws), []string{"postgres", "mssql", "iis"}) || ws[0].DefaultDSN != "" {
		t.Errorf("%+v", ws)
	}
}
