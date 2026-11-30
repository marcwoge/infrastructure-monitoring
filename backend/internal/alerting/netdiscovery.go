// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"strings"
	"time"

	"ironwatch/internal/store"
)

// KindUnknownDevice: network discovery found a device that is neither monitored nor marked as ignored or known by
// an administrator. Only sites with the alert switched on count. A device counts while it was seen within two
// intervals of its site (the source decides), so missing one run – switched off, or a run cut short – does not
// resolve the alert and fire it again. The subject is the device's identity (its MAC address, else its IP address),
// so a new address from DHCP keeps the alert.
const KindUnknownDevice = "unknown_device"

// unknownDeviceResolveDelay: a safety margin against a briefly unreadable device list.
const unknownDeviceResolveDelay = 30 * time.Minute

// UnknownDevice is a device seen recently by a site with the alert switched on.
type UnknownDevice struct {
	Tenant, Collector string
	// Ident identifies the device: its MAC address, or "ip:" and its address when it has none or a randomised one
	Ident            string
	IP, MAC          string
	Vendor, Hostname string
	Type             string // guessed device type ("" = unknown)
}

// UnknownDeviceSource lists unknown devices (implemented by the platform).
type UnknownDeviceSource interface {
	UnknownDevices(ctx context.Context) ([]UnknownDevice, error)
}

func unknownDeviceViolations(ctx context.Context, src Source, hosts []store.HostRecord) ([]Violation, error) {
	us, ok := src.(UnknownDeviceSource)
	if !ok {
		return nil, nil
	}
	list, err := us.UnknownDevices(ctx)
	if err != nil {
		return nil, err
	}
	sites := map[string]string{}
	for _, h := range hosts {
		sites[h.Tenant+"|"+strings.ToLower(h.Host)] = h.Site
	}
	out := make([]Violation, 0, len(list))
	for _, d := range list {
		var lines []string
		add := func(label, v string) {
			if v != "" {
				lines = append(lines, label+": "+v)
			}
		}
		add("IP", d.IP)
		add("MAC", d.MAC)
		add("vendor", d.Vendor)
		add("hostname", d.Hostname)
		add("type", d.Type)
		// the collector names the network, the subject the device (stable when its address changes)
		subject := strings.TrimPrefix(d.Ident, "ip:")
		if subject == "" {
			subject = d.IP
		}
		out = append(out, Violation{
			Tenant: d.Tenant, Site: sites[d.Tenant+"|"+strings.ToLower(d.Collector)], Host: d.Collector,
			Subject: subject, Value: 1, Details: strings.Join(lines, "\n"),
		})
	}
	return out, nil
}
