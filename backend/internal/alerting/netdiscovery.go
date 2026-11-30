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
// an administrator. Only sites with the alert switched on count. The alert stays open while later runs find the
// device (one notification, not one per run) and resolves when it is reviewed or no longer found.
const KindUnknownDevice = "unknown_device"

// unknownDeviceResolveDelay: a device that does not answer one run (e.g. switched off overnight) resolves its alert
// only after this time; a site runs at most hourly, so a device back by the next run keeps its alert.
const unknownDeviceResolveDelay = 2 * time.Hour

// UnknownDevice is a device found in the last run of a site with the alert switched on.
type UnknownDevice struct {
	Tenant, Collector string
	IP, MAC           string
	Vendor, Hostname  string
	Type              string // guessed device type ("" = unknown)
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
		add("MAC", d.MAC)
		add("vendor", d.Vendor)
		add("hostname", d.Hostname)
		add("type", d.Type)
		// the subject is the address: the collector names the network, the address the device
		out = append(out, Violation{
			Tenant: d.Tenant, Site: sites[d.Tenant+"|"+strings.ToLower(d.Collector)], Host: d.Collector,
			Subject: d.IP, Value: 1, Details: strings.Join(lines, "\n"),
		})
	}
	return out, nil
}
