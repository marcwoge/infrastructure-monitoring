// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"os"
	"reflect"
	"testing"
)

func TestDestinationSettings(t *testing.T) {
	m, err := Parse([]byte(snmpPackage))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Device.DestinationSettings(); !reflect.DeepEqual(got, map[string]bool{"address": true}) {
		t.Fatalf("snmp: %v", got)
	}
	raw, err := os.ReadFile("../../../extensions/proxmox-ve.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if m, err = Parse(raw); err != nil {
		t.Fatal(err)
	}
	// URL and TLS check decide where the token goes; the token itself is not a destination
	if got := m.Device.DestinationSettings(); !reflect.DeepEqual(got, map[string]bool{"url": true, "skip_tls_verify": true}) {
		t.Fatalf("proxmox: %v", got)
	}
	// MQTT: broker, TLS switch, CA (another CA lets another broker pass) and certificate check
	if raw, err = os.ReadFile("../../../extensions/mqtt-sensors.yaml"); err != nil {
		t.Fatal(err)
	}
	if m, err = Parse(raw); err != nil {
		t.Fatal(err)
	}
	if got := m.Device.DestinationSettings(); !reflect.DeepEqual(got, map[string]bool{"address": true, "tls": true, "ca": true, "skip_tls_verify": true}) {
		t.Fatalf("mqtt: %v", got)
	}
}
