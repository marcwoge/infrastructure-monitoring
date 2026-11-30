// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"ironwatch/internal/store"
)

// scope describes which tenants the current user may see. Users without a
// tenant restriction (and all admins) also see the platform itself.
type scope struct {
	all     bool
	tenants map[string]bool
}

func userScope(u store.User) scope {
	if u.Role == store.RoleCustomer && u.Tenants == nil {
		return scope{tenants: map[string]bool{}} // customers never see all tenants, not even when misconfigured
	}
	if u.Role == store.RoleAdmin || u.Tenants == nil {
		return scope{all: true}
	}
	m := map[string]bool{}
	for _, t := range u.Tenants {
		m[t] = true
	}
	return scope{tenants: m}
}

func requestScope(r *http.Request) scope { return userScope(currentUser(r)) }

func (s scope) allows(tenant string) bool { return s.all || s.tenants[tenant] }

func (s scope) list() []string {
	out := make([]string, 0, len(s.tenants))
	for t := range s.tenants {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// promMatcher returns a PromQL matcher restricting the tenant label ("" = no restriction).
func (s scope) promMatcher() string {
	if s.all {
		return ""
	}
	if len(s.tenants) == 0 {
		return `tenant="__none__"`
	}
	parts := make([]string, 0, len(s.tenants))
	for _, t := range s.list() {
		parts = append(parts, regexp.QuoteMeta(t))
	}
	return "tenant=~" + strconv.Quote("^("+strings.Join(parts, "|")+")$")
}

// logsFilter returns a LogsQL filter restricting the tenant field ("" = no restriction).
func (s scope) logsFilter() string {
	if s.all {
		return ""
	}
	if len(s.tenants) == 0 {
		return `tenant:="__none__"`
	}
	quoted := make([]string, 0, len(s.tenants))
	for _, t := range s.list() {
		quoted = append(quoted, strconv.Quote(t))
	}
	return "tenant:in(" + strings.Join(quoted, ", ") + ")"
}

func filterHosts(sc scope, hosts []store.HostRecord) []store.HostRecord {
	out := hosts[:0:0]
	for _, h := range hosts {
		if sc.allows(h.Tenant) {
			out = append(out, h)
		}
	}
	return out
}

func filterAlerts(sc scope, alerts []store.Alert) []store.Alert {
	out := alerts[:0:0]
	for _, a := range alerts {
		if sc.allows(a.Tenant) {
			out = append(out, a)
		}
	}
	return out
}
