// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Password settings (type "password") hold credentials of the monitored device or service. A
// package may send them only where they belong: in auth, header and body fields (never in the
// URL, where they end up in logs of proxies and servers), and only to the address the
// administrator entered for the instance – its connection setting "url", "address" or "host".
// A package can therefore not send device credentials to a host of its own choosing.

// connectionKeys are the settings that hold the address of an instance.
var connectionKeys = []string{"url", "address", "host"}

// passwordKeys returns the keys of the password settings of a device.
func passwordKeys(d *Device) map[string]bool {
	out := map[string]bool{}
	if d == nil {
		return out
	}
	for _, s := range d.Settings {
		if s.Type == "password" {
			out[s.Key] = true
		}
	}
	return out
}

// isConnectionKey reports whether key is a connection setting of d (declared, not a password).
func isConnectionKey(d *Device, key string) bool {
	known := false
	for _, k := range connectionKeys {
		known = known || k == key
	}
	if !known {
		return false
	}
	for _, s := range d.Settings {
		if s.Key == key {
			return s.Type != "password"
		}
	}
	return false
}

// referencedSecrets returns the password settings referenced by the templates.
func referencedSecrets(secrets map[string]bool, templates ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range templates {
		for _, m := range placeholder.FindAllStringSubmatch(t, -1) {
			if secrets[m[1]] && !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	sort.Strings(out)
	return out
}

// credentialFields are the templates of a request that may carry password settings.
func (r *Request) credentialFields() []string {
	var out []string
	if r.Format == "snmp" {
		if s := r.SNMP; s != nil {
			out = append(out, s.Community, s.User, s.AuthPassword, s.PrivPassword, s.Context, s.Version, s.AuthProtocol, s.PrivProtocol)
		}
		return out
	}
	if r.Format == "nut" || r.Format == "modbus" || r.Format == "bacnet" {
		return nil // NUT, Modbus and BACnet requests read anonymously
	}
	if r.Format == "mqtt" {
		if m := r.MQTT; m != nil {
			out = append(out, m.Username, m.Password, m.ClientCert, m.ClientKey)
		}
		return out
	}
	out = append(out, r.Body)
	for _, v := range r.Headers {
		out = append(out, v)
	}
	if a := r.Auth; a != nil {
		out = append(out, a.Username, a.Password, a.Token)
	}
	return out
}

// targetTemplate is the template naming the host of a request (URL or SNMP target).
func (r *Request) targetTemplate() string {
	if r.Format == "snmp" {
		if r.SNMP == nil {
			return "{{address}}"
		}
		return r.SNMP.Target
	}
	if r.Format == "nut" {
		if r.NUT == nil {
			return "{{address}}"
		}
		return r.NUT.Target
	}
	if r.Format == "modbus" {
		if r.Modbus == nil || strings.TrimSpace(r.Modbus.Target) == "" {
			return "{{address}}"
		}
		return r.Modbus.Target
	}
	if r.Format == "bacnet" {
		if r.BACnet == nil || strings.TrimSpace(r.BACnet.Target) == "" {
			return "{{address}}"
		}
		return r.BACnet.Target
	}
	if r.Format == "mqtt" {
		if r.MQTT == nil || strings.TrimSpace(r.MQTT.Target) == "" {
			return "{{address}}"
		}
		return r.MQTT.Target
	}
	return r.URL
}

// instanceTarget matches a target whose host is exactly one setting, e.g. "{{url}}/api",
// "http://{{address}}:49000/x" or (SNMP) "{{address}}:161".
var instanceTarget = regexp.MustCompile(`^(?i:https?://)?\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}(?::(?:[0-9]+|\{\{\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\}\}))?(?:[/?#]|$)`)

// targetsInstance reports whether the template sends the request to the instance's address.
func targetsInstance(d *Device, tpl string) bool {
	m := instanceTarget.FindStringSubmatch(strings.TrimSpace(tpl))
	return m != nil && isConnectionKey(d, m[1])
}

// validateCredentials checks where a request may send password settings (see above).
func validateCredentials(d *Device, r *Request, p string, fail func(string, ...any)) {
	secrets := passwordKeys(d)
	if len(secrets) == 0 {
		return
	}
	target := "url"
	if r.Format == "snmp" {
		target = "snmp.target"
	}
	if r.Format == "nut" {
		target = "nut.target"
	}
	if r.Format == "modbus" {
		target = "modbus.target"
	}
	if r.Format == "bacnet" {
		target = "bacnet.target"
	}
	tls := ""
	if r.Format == "mqtt" {
		target = "mqtt.target"
		if r.MQTT != nil {
			// switching TLS off would send the credentials in clear text, so it is no place for them either
			tls = string(r.MQTT.TLS)
		}
	}
	if keys := referencedSecrets(secrets, r.targetTemplate(), string(r.Insecure), tls); len(keys) > 0 {
		fail("%s.%s: password settings (%s) may only be used in auth, headers and body", p, target, strings.Join(keys, ", "))
		return
	}
	if keys := referencedSecrets(secrets, r.credentialFields()...); len(keys) > 0 && !targetsInstance(d, r.targetTemplate()) {
		fail("%s.%s: the request sends password settings (%s), so it must go to the instance's own address – a setting \"url\", \"address\" or \"host\" such as {{url}}/api", p, target, strings.Join(keys, ", "))
	}
}

// instanceHosts are the host names the instance's connection settings point to.
func instanceHosts(d *Device, v Values) map[string]bool {
	out := map[string]bool{}
	for _, k := range connectionKeys {
		if !isConnectionKey(d, k) {
			continue
		}
		val := strings.TrimSpace(v[k])
		if val == "" {
			continue
		}
		host := val
		if u, err := url.Parse(val); err == nil && u.Host != "" {
			host = u.Hostname()
		} else if h, _, err := net.SplitHostPort(val); err == nil {
			host = h
		}
		if h := normHost(host); h != "" {
			out[h] = true
		}
	}
	return out
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")), ".")
}

// checkCredentialTarget refuses to send password settings of the instance to any host other
// than the instance's own address (enforced again at runtime: the device definition reaches
// site collectors without validation, and a setting value may move the host, e.g.
// "{{url}}@other.example").
func checkCredentialTarget(d *Device, r *Request, v Values, host string) error {
	secrets := passwordKeys(d)
	used := false
	for _, k := range referencedSecrets(secrets, r.credentialFields()...) {
		used = used || v[k] != ""
	}
	inTarget := false
	for _, k := range referencedSecrets(secrets, r.targetTemplate()) {
		inTarget = inTarget || v[k] != ""
	}
	if inTarget {
		return fmt.Errorf("password settings may not be used in the address of a request")
	}
	// the session token of collect.login is a credential of the instance as well
	token := r.Auth != nil && r.Auth.Type == "login"
	if !used && !token {
		return nil
	}
	if !instanceHosts(d, v)[normHost(host)] {
		if !used {
			return fmt.Errorf("the login token may only be sent to the instance's own address, not to %s", host)
		}
		return fmt.Errorf("password settings may only be sent to the instance's own address, not to %s", host)
	}
	return nil
}

// Network describes which hosts a package contacts and how it handles TLS. It is shown before a
// package is installed, so administrators see where requests (and credentials) go.
type Network struct {
	// InstanceAddress: requests go to the address entered for each instance ({{url}}, {{address}}, {{host}}).
	InstanceAddress bool `json:"instanceAddress"`
	// Hosts the package names itself: fixed hosts, hosts built from other settings and the
	// default values of the connection settings.
	Hosts []string `json:"hosts"`
	// InsecureTLS: "never", "optional" (a setting of the instance switches certificate checks off)
	// or "always" (at least one request never checks certificates).
	InsecureTLS string `json:"insecureTls"`
	// SNMP: some requests are SNMP queries (UDP) instead of HTTP.
	SNMP bool `json:"snmp,omitempty"`
	// NUT: some requests use the Network UPS Tools protocol (TCP 3493) instead of HTTP.
	NUT bool `json:"nut,omitempty"`
	// Modbus: some requests read Modbus TCP registers (TCP 502, read-only) instead of HTTP.
	Modbus bool `json:"modbus,omitempty"`
	// BACnet: some requests read BACnet/IP objects (UDP 47808, read-only) instead of HTTP.
	BACnet bool `json:"bacnet,omitempty"`
	// MQTT: some requests subscribe to topics of an MQTT broker (TCP 1883/8883, never publish).
	MQTT bool `json:"mqtt,omitempty"`
}

// NetworkOf summarises the network access of a package.
func NetworkOf(m *Manifest) Network {
	n := Network{Hosts: []string{}, InsecureTLS: "never"}
	if m == nil || m.Device == nil {
		return n
	}
	d := m.Device
	hosts := map[string]bool{}
	for _, r := range d.Collect.httpRequests() {
		if r.Format == "snmp" {
			n.SNMP = true
		} else if r.Format == "nut" {
			n.NUT = true
		} else if r.Format == "modbus" {
			n.Modbus = true
		} else if r.Format == "bacnet" {
			n.BACnet = true
		} else {
			if r.Format == "mqtt" {
				n.MQTT = true
			}
			switch ins := strings.TrimSpace(string(r.Insecure)); {
			case ins == "true":
				n.InsecureTLS = "always"
			case placeholder.MatchString(ins) && n.InsecureTLS == "never":
				n.InsecureTLS = "optional"
			}
		}
		tpl := strings.TrimSpace(r.targetTemplate())
		if targetsInstance(d, tpl) {
			n.InstanceAddress = true
			continue
		}
		if h := hostOfTemplate(tpl); h != "" {
			hosts[h] = true
		}
	}
	if n.InstanceAddress {
		for _, s := range d.Settings {
			if !isConnectionKey(d, s.Key) || strings.TrimSpace(s.Default) == "" {
				continue
			}
			def := strings.TrimSpace(s.Default)
			if u, err := url.Parse(def); err == nil && u.Host != "" {
				def = u.Host
			}
			hosts[def] = true
		}
	}
	for h := range hosts {
		n.Hosts = append(n.Hosts, h)
	}
	sort.Strings(n.Hosts)
	return n
}

// hostOfTemplate returns the host part of a URL or SNMP target template, as written in the
// package (placeholders included).
func hostOfTemplate(tpl string) string {
	rest := tpl
	if i := strings.Index(rest, "://"); i >= 0 && !strings.Contains(rest[:i], "{{") {
		rest = rest[i+3:]
	}
	// placeholders may contain "|", but never "/", "?" or "#"
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}
