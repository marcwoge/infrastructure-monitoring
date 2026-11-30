// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

// DestinationSettings returns the keys of the settings that decide where the stored
// secrets of an instance are sent: settings used in request URLs (login and logout included),
// SNMP, NUT, Modbus, BACnet and MQTT targets, the MQTT TLS switch and CA certificate (a CA of an
// attacker's choice would let another broker pass as the instance's) and the TLS check switch (turning verification off would let a man in the
// middle read them).
// Changing one of them on a saved instance requires entering the secrets again.
func (d *Device) DestinationSettings() map[string]bool {
	keys := map[string]bool{}
	add := func(t string) {
		for _, m := range placeholder.FindAllStringSubmatch(t, -1) {
			keys[m[1]] = true
		}
	}
	for _, r := range d.Collect.httpRequests() {
		add(r.URL)
		add(string(r.Insecure))
	}
	for _, r := range d.Collect.Requests {
		if r.SNMP != nil {
			s := *r.SNMP
			s.snmpDefaults()
			add(s.Target)
		}
		if r.NUT != nil {
			n := *r.NUT
			n.nutDefaults()
			add(n.Target)
		}
		if r.Modbus != nil {
			m := Modbus{Target: r.Modbus.Target, Unit: r.Modbus.Unit}
			m.modbusDefaults()
			add(m.Target)
		}
		if r.BACnet != nil {
			b := BACnet{Target: r.BACnet.Target}
			b.bacnetDefaults()
			add(b.Target)
		}
		if r.MQTT != nil {
			m := MQTT{Target: r.MQTT.Target}
			m.mqttDefaults()
			add(m.Target)
			add(string(r.MQTT.TLS))
			add(r.MQTT.CA)
		}
	}
	return keys
}
