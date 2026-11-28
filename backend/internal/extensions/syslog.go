// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"

	"ironwatch/internal/logproc"
	"ironwatch/internal/store"
)

// SyslogSender is an instance of a network device package whose address is an IP address:
// syslog lines from that address get the instance name as host.
type SyslogSender struct {
	Name, Tenant, Address string
	Collector             string // '' = central collector
}

// Syslog returns the syslog rules of the active packages, each scoped to the package's
// enabled instances, and the instances whose sender address is known.
func (m *Manager) Syslog(ctx context.Context) ([]logproc.Rule, []SyslogSender, error) {
	list, err := m.st.ListExtensionInstances(ctx)
	if err != nil {
		return nil, nil, err
	}
	return syslogFor(m.Active, list)
}

func syslogFor(active func(string) (*Manifest, bool), list []store.ExtensionInstance) ([]logproc.Rule, []SyslogSender, error) {
	type scope struct{ tenants, hosts, ips []string }
	scopes := map[string]*scope{}
	var order []string
	var senders []SyslogSender
	for _, inst := range list {
		man, ok := active(inst.ExtensionID)
		if !ok || man.Device == nil || !inst.Enabled {
			continue
		}
		ip := ""
		if man.Device.Class == "network" {
			if ip = senderIP(inst.Settings["address"]); ip != "" {
				senders = append(senders, SyslogSender{Name: inst.Name, Tenant: inst.TenantSlug, Address: ip, Collector: inst.Collector})
			}
		}
		if len(man.Device.Syslog) == 0 {
			continue
		}
		sc := scopes[man.ID]
		if sc == nil {
			sc = &scope{}
			scopes[man.ID] = sc
			order = append(order, man.ID)
		}
		if !slices.Contains(sc.tenants, inst.TenantSlug) {
			sc.tenants = append(sc.tenants, inst.TenantSlug)
		}
		sc.hosts = append(sc.hosts, inst.Name)
		if ip != "" && !slices.Contains(sc.ips, ip) {
			sc.ips = append(sc.ips, ip)
		}
	}
	var rules []logproc.Rule
	for _, id := range order {
		man, _ := active(id)
		sc := scopes[id]
		for _, sr := range man.Device.Syslog {
			r := sr.rule()
			r.Name = "package " + man.ID + ": " + sr.ID
			r.Spec.Scope = logproc.Scope{Tenants: sc.tenants, Hosts: sc.hosts, Sources: []string{"syslog"}}
			r.SourceIPs = sc.ips
			rules = append(rules, r)
		}
	}
	return rules, senders, nil
}

// senderIP returns the IP address of an address setting ("10.0.0.5", "10.0.0.5:161", "[fd00::1]:161"),
// or "" for host names: the collector sees the sender's address, not its name.
func senderIP(addr string) string {
	addr = strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(addr); err == nil {
		addr = h
	}
	ip, err := netip.ParseAddr(strings.Trim(addr, "[]"))
	if err != nil {
		return ""
	}
	return ip.Unmap().String()
}
