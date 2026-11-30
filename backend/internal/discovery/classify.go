// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package discovery

import (
	"slices"
	"strings"
)

// Device types the classification can name (the UI translates them).
const (
	TypeFirewall   = "firewall"
	TypeRouter     = "router"
	TypeNetwork    = "network" // switch, access point or other network device
	TypeUPS        = "ups"
	TypePDU        = "pdu"
	TypeSensor     = "sensor"
	TypeNAS        = "nas"
	TypeHypervisor = "hypervisor"
	TypeBackup     = "backup"
	TypeBMC        = "bmc"
	TypeServer     = "server"
	TypeWindows    = "windows"
	TypeLinux      = "linux"
	TypePrinter    = "printer"
	TypeCamera     = "camera"
	TypePhone      = "phone"
	TypeIndustrial = "industrial" // Modbus, meters, controllers
	TypeVM         = "vm"
	TypeUnknown    = ""
)

// PackageMatch is a catalog package that fits a device; Port is the port its web interface or API answered on
// (0 = the package's default).
type PackageMatch struct {
	ID   string `json:"id"`
	Port int    `json:"port,omitempty"`
}

// Guess is the classification of a device.
type Guess struct {
	Type     string         `json:"type"`
	Packages []PackageMatch `json:"packages"`
}

// Identity is what the classification looks at.
type Identity struct {
	Vendor   string // of the MAC address
	Hostname string
	Ports    []int
	SNMP     *SNMPIdentity
}

// rule: the first rule matching decides the type; packages of all matching rules are collected.
type rule struct {
	enterprise string   // sysObjectID below 1.3.6.1.4.1.<enterprise>
	descr      []string // sysDescr contains one of them (case-insensitive)
	vendor     []string // MAC vendor contains one of them (case-insensitive)
	port       int      // this TCP port is open
	typ        string
	packages   []string
}

// rules are checked in order: specific SNMP identities first, then ports, then MAC vendors.
var rules = []rule{
	// SNMP: sysObjectID enterprise, optionally narrowed by sysDescr
	{enterprise: "318", descr: []string{"rack pdu", "rpdu", "switched pdu", "metered pdu"}, typ: TypePDU, packages: []string{"apc-rpdu"}},
	{enterprise: "318", descr: []string{"environmental", "netbotz", "universal i/o", "ap9641"}, typ: TypeSensor, packages: []string{"apc-environment"}},
	{enterprise: "318", typ: TypeUPS, packages: []string{"apc-ups"}},
	{enterprise: "5528", typ: TypeSensor, packages: []string{"apc-environment"}},
	{enterprise: "534", descr: []string{"epdu", "pdu"}, typ: TypePDU, packages: []string{"eaton-epdu"}},
	{enterprise: "534", typ: TypeUPS, packages: []string{"ups-mib"}},
	{enterprise: "705", typ: TypeUPS, packages: []string{"ups-mib"}},
	{enterprise: "6574", typ: TypeNAS, packages: []string{"synology-dsm"}},
	{descr: []string{"pfsense"}, typ: TypeFirewall, packages: []string{"pfsense"}},
	{descr: []string{"opnsense"}, typ: TypeFirewall, packages: []string{"opnsense"}},
	{descr: []string{"truenas", "freenas"}, typ: TypeNAS, packages: []string{"truenas"}},
	{enterprise: "674", descr: []string{"idrac", "remote access controller"}, typ: TypeBMC, packages: []string{"redfish-bmc"}},
	{enterprise: "232", descr: []string{"integrated lights-out", "ilo"}, typ: TypeBMC, packages: []string{"redfish-bmc"}},
	{enterprise: "6876", typ: TypeHypervisor, packages: []string{"vmware-vsphere"}},
	{enterprise: "12356", typ: TypeFirewall},
	{enterprise: "25461", typ: TypeFirewall},
	{enterprise: "2620", typ: TypeFirewall},
	{enterprise: "13742", typ: TypePDU, packages: []string{"entity-sensor"}},
	{enterprise: "9", typ: TypeNetwork, packages: []string{"entity-sensor"}},
	{enterprise: "2636", typ: TypeNetwork, packages: []string{"entity-sensor"}},
	{enterprise: "30065", typ: TypeNetwork, packages: []string{"entity-sensor"}},
	{enterprise: "14988", typ: TypeRouter},
	{enterprise: "41112", typ: TypeNetwork, packages: []string{"unifi-network"}},
	{enterprise: "4413", typ: TypeNetwork, packages: []string{"unifi-network"}},
	{enterprise: "2011", typ: TypeNetwork},
	{enterprise: "25506", typ: TypeNetwork},
	{enterprise: "11", descr: []string{"jetdirect", "laserjet", "officejet", "printer"}, typ: TypePrinter},
	{enterprise: "11", descr: []string{"switch", "procurve", "aruba"}, typ: TypeNetwork, packages: []string{"entity-sensor"}},
	{enterprise: "47196", typ: TypeNetwork},
	{enterprise: "2435", typ: TypePrinter},
	{enterprise: "1602", typ: TypePrinter},
	{enterprise: "1347", typ: TypePrinter},
	{enterprise: "367", typ: TypePrinter},
	{enterprise: "253", typ: TypePrinter},
	{enterprise: "18334", typ: TypePrinter},
	{enterprise: "641", typ: TypePrinter},
	{enterprise: "311", typ: TypeWindows},
	{descr: []string{"windows"}, typ: TypeWindows},
	{descr: []string{"linux"}, typ: TypeLinux},

	// ports of management interfaces
	{port: 8006, typ: TypeHypervisor, packages: []string{"proxmox-ve"}},
	{port: 8007, typ: TypeBackup, packages: []string{"proxmox-backup-server"}},
	{port: 9419, typ: TypeBackup, packages: []string{"veeam-backup"}},
	{port: 3493, typ: TypeUPS, packages: []string{"nut-ups"}},
	{port: 49000, vendor: []string{"avm"}, typ: TypeRouter, packages: []string{"avm-fritzbox"}},
	{port: 502, typ: TypeIndustrial},
	{port: 9100, typ: TypePrinter},
	{port: 631, typ: TypePrinter},
	{port: 3389, typ: TypeWindows},

	// MAC vendors
	{vendor: []string{"synology"}, typ: TypeNAS, packages: []string{"synology-dsm"}},
	{vendor: []string{"ubiquiti"}, typ: TypeNetwork, packages: []string{"unifi-network"}},
	{vendor: []string{"avm audiovisuelles", "avm gmbh"}, typ: TypeRouter, packages: []string{"avm-fritzbox"}},
	{vendor: []string{"american power conversion", "schneider electric"}, typ: TypeUPS, packages: []string{"apc-ups"}},
	{vendor: []string{"eaton"}, typ: TypeUPS, packages: []string{"ups-mib"}},
	{vendor: []string{"proxmox"}, typ: TypeVM},
	{vendor: []string{"vmware"}, typ: TypeVM},
	{vendor: []string{"microsoft"}, typ: TypeVM},
	{vendor: []string{"netgate"}, typ: TypeFirewall, packages: []string{"pfsense"}},
	{vendor: []string{"deciso"}, typ: TypeFirewall, packages: []string{"opnsense"}},
	{vendor: []string{"fortinet", "palo alto", "sophos", "watchguard", "check point", "sonicwall"}, typ: TypeFirewall},
	{vendor: []string{"cisco", "juniper", "arista", "routerboard", "mikrotik", "netgear", "tp-link", "zyxel", "lancom", "hirschmann", "extreme networks", "aruba", "d-link"}, typ: TypeNetwork},
	{vendor: []string{"brother", "canon", "kyocera", "ricoh", "xerox", "lexmark", "konica", "sharp corporation", "epson"}, typ: TypePrinter},
	{vendor: []string{"hikvision", "axis communications", "dahua", "mobotix"}, typ: TypeCamera},
	{vendor: []string{"yealink", "snom", "polycom", "gigaset", "grandstream", "auerswald"}, typ: TypePhone},
	{vendor: []string{"raspberry pi"}, typ: TypeLinux},
	{vendor: []string{"supermicro", "super micro"}, typ: TypeServer},

	// last resort: remote shell only
	{port: 22, typ: TypeLinux},
}

// enterpriseOf returns the enterprise number of a sysObjectID ("" = not below 1.3.6.1.4.1).
func enterpriseOf(oid string) string {
	oid = strings.TrimPrefix(strings.TrimSpace(oid), ".")
	rest, ok := strings.CutPrefix(oid, "1.3.6.1.4.1.")
	if !ok {
		return ""
	}
	e, _, _ := strings.Cut(rest, ".")
	return e
}

func containsAny(s string, subs []string) bool {
	s = strings.ToLower(s)
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func (r rule) matches(id Identity, enterprise string) bool {
	if r.enterprise == "" && r.descr == nil && r.vendor == nil && r.port == 0 {
		return false
	}
	if r.enterprise != "" && r.enterprise != enterprise {
		return false
	}
	if r.descr != nil && (id.SNMP == nil || !containsAny(id.SNMP.Descr, r.descr)) {
		return false
	}
	if r.vendor != nil && !containsAny(id.Vendor, r.vendor) {
		return false
	}
	if r.port != 0 && !slices.Contains(id.Ports, r.port) {
		return false
	}
	return true
}

// packagePorts: the port a package's URL setting needs when the device answered on it.
var packagePorts = map[string]int{"proxmox-ve": 8006, "proxmox-backup-server": 8007, "veeam-backup": 9419}

// Classify guesses the device type and the catalog packages that fit.
func Classify(id Identity) Guess {
	g := Guess{Packages: []PackageMatch{}}
	enterprise := ""
	if id.SNMP != nil {
		enterprise = enterpriseOf(id.SNMP.ObjectID)
	}
	typed := false
	for _, r := range rules {
		if !r.matches(id, enterprise) {
			continue
		}
		// the first match decides type and packages; later matches add the packages of services on their own
		// port (e.g. Proxmox VE on a host already known as Linux)
		if typed && r.port == 0 {
			continue
		}
		if !typed {
			g.Type, typed = r.typ, true
		}
		for _, p := range r.packages {
			if slices.ContainsFunc(g.Packages, func(m PackageMatch) bool { return m.ID == p }) {
				continue
			}
			m := PackageMatch{ID: p}
			if port := packagePorts[p]; port != 0 && slices.Contains(id.Ports, port) {
				m.Port = port
			}
			g.Packages = append(g.Packages, m)
		}
	}
	return g
}

// CatalogPackages lists every package the rules can suggest (checked against the catalog by a test).
func CatalogPackages() []string {
	var out []string
	for _, r := range rules {
		for _, p := range r.packages {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}
