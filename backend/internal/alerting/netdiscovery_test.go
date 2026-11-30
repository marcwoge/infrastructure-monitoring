// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"testing"
	"time"

	"ironwatch/internal/store"
)

type unknownSource struct{ *fakeSource }

func (*unknownSource) UnknownDevices(context.Context) ([]UnknownDevice, error) {
	return []UnknownDevice{
		{Tenant: "acme", Collector: "Collector-HQ", Ident: "00:11:32:aa:bb:cc", IP: "192.168.10.23", MAC: "00:11:32:aa:bb:cc", Vendor: "Synology Incorporated", Type: "nas"},
		{Tenant: "acme", Collector: "collector-branch", Ident: "ip:192.168.20.5", IP: "192.168.20.5"},
	}, nil
}

func TestUnknownDeviceViolations(t *testing.T) {
	hosts := []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "collector-hq"}}
	v, err := violations(context.Background(), &unknownSource{&fakeSource{}}, store.Rule{Kind: KindUnknownDevice}, hosts, time.Now())
	if err != nil || len(v) != 2 {
		t.Fatalf("%v %+v", err, v)
	}
	if v[0].Tenant != "acme" || v[0].Site != "hq" || v[0].Host != "Collector-HQ" || v[0].Subject != "00:11:32:aa:bb:cc" ||
		v[0].Details != "IP: 192.168.10.23\nMAC: 00:11:32:aa:bb:cc\nvendor: Synology Incorporated\ntype: nas" {
		t.Fatalf("%+v", v[0])
	}
	// without a MAC address (routed network) the address is the subject
	if v[1].Site != "" || v[1].Subject != "192.168.20.5" || v[1].Details != "IP: 192.168.20.5" {
		t.Fatalf("%+v", v[1])
	}
	// without the source (older platform) nothing fires
	if v, err := violations(context.Background(), &fakeSource{}, store.Rule{Kind: KindUnknownDevice}, hosts, time.Now()); err != nil || len(v) != 0 {
		t.Fatalf("%v %+v", err, v)
	}
	if Unit(KindUnknownDevice) != "" || ResolveDelay(KindUnknownDevice) != unknownDeviceResolveDelay {
		t.Fatal("unit or resolve delay")
	}
	if msg := headlineOf("en", store.Alert{RuleKind: KindUnknownDevice, Host: "collector-hq"}, "192.168.10.23", "1"); msg != "collector-hq: unknown device 192.168.10.23 in the network" {
		t.Fatalf("headline: %s", msg)
	}
	if msg := headlineOf("de", store.Alert{RuleKind: KindUnknownDevice, Host: "collector-hq"}, "192.168.10.23", "1"); msg != "collector-hq: unbekanntes Gerät 192.168.10.23 im Netzwerk" {
		t.Fatalf("headline: %s", msg)
	}
}
