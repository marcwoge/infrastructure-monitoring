// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

// Windows server roles (agent modules "adds", "windns", "windhcp", "hyperv"). The scheduled task "Ironwatch server
// roles" of the Windows installer writes the series: replication per partner and naming context from repadmin
// (labels partner, partition), DHCP scopes (label scope), Hyper-V VMs (label vm).

const (
	// KindADReplication: replication from a partner domain controller failed more than the threshold (UnitCount)
	// times in a row.
	KindADReplication = "ad_replication"
	// KindADSysvol: the domain controller does not share SYSVOL and NETLOGON (or SYSVOL is not ready).
	KindADSysvol = "ad_sysvol"
	// KindDHCPScopeFull: an active DHCP scope has handed out more than the threshold (percent) of its addresses.
	KindDHCPScopeFull = "dhcp_scope_full"
	// KindDHCPFailover: a DHCP failover relationship is not in the state Normal.
	KindDHCPFailover = "dhcp_failover"
	// KindHyperVReplication: Hyper-V Replica reports the replication health of a VM as critical.
	KindHyperVReplication = "hyperv_replication"
	// KindVMHeartbeat: a running Hyper-V VM's heartbeat was lost (the guest hangs or crashed).
	KindVMHeartbeat = "vm_heartbeat"
	// KindHyperVCheckpoint: the oldest checkpoint of a VM is older than the threshold (days).
	KindHyperVCheckpoint = "hyperv_checkpoint"
	// KindRoleQuery: the query of an assigned server role fails (its PowerShell module is missing, it times out, …),
	// so that role's alerts cannot fire.
	KindRoleQuery = "role_query_failed"
)

// UnitCount is the unit of thresholds that count events (failures in a row).
const UnitCount = "count"

const (
	adReplicationQuery = `max by (tenant, site, host, partner) (ironwatch_ad_replication_failures)`

	adSysvolQuery = `min by (tenant, site, host) (ironwatch_ad_sysvol_shared)`

	dhcpFailoverQuery = `min by (tenant, site, host, relationship) (ironwatch_dhcp_failover_normal)`

	// label role: Active Directory, DNS server, DHCP server, Hyper-V
	roleQueryQuery = `min by (tenant, site, host, role) (ironwatch_server_role_query_ok)`

	// only active scopes carry a use in percent
	dhcpScopeQuery = `max by (tenant, site, host, scope) (ironwatch_dhcp_scope_in_use_percent)`

	hypervReplicationQuery = `max by (tenant, site, host, vm) (ironwatch_hyperv_replication_critical)`

	// rated only for running VMs whose heartbeat was there (OK) or got lost
	vmHeartbeatQuery = `min by (tenant, site, host, vm) (ironwatch_hyperv_vm_heartbeat_ok)`

	hypervCheckpointQuery = `max by (tenant, site, host, vm) (ironwatch_hyperv_checkpoint_oldest_age_days)`
)
