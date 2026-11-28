// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import "fmt"

// Disk and RAID health (agent module "diskhealth"). The installers' helper writes the same series on both systems:
// on Linux from smartctl, /proc/mdstat and zpool status, on Windows from Get-PhysicalDisk, the reliability counters
// and Storage Spaces. Disks carry the labels device (the current name) and serial (the disk's identity), arrays the
// labels array and kind (md, zfs, storage_space, storage_pool).

const (
	// KindDiskSMART: a disk reports its SMART overall health as failed, or a pre-failure attribute is at or below
	// its threshold (NVMe: critical warning; Windows: health Unhealthy or Warning).
	KindDiskSMART = "disk_smart"
	// KindDiskSectors: reallocated or pending sectors (NVMe and Windows: uncorrected media errors) grew by more than
	// the threshold within DiskSectorsWindow.
	KindDiskSectors = "disk_sectors"
	// KindDiskWear: an SSD has used more than the threshold (percent) of its rated endurance.
	KindDiskWear = "disk_wear"
	// KindDiskTemperature: a disk is hotter than the threshold (°C).
	KindDiskTemperature = "disk_temperature"
	// KindRAIDDegraded: a software RAID array, ZFS pool or Storage Space lost redundancy or is not running.
	KindRAIDDegraded = "raid_degraded"
	// KindRAIDRebuild: an array is being rebuilt (md recovery/resync/reshape, ZFS resilver, Storage Spaces repair).
	KindRAIDRebuild = "raid_rebuild"
)

// DiskSectorsWindow is the time within which growing sector counts are reported; the alert resolves when the counts
// stayed the same for this long.
const DiskSectorsWindow = "24h"

const (
	diskSMARTQuery = `max by (tenant, site, host, device) ({__name__=~"ironwatch_disk_smart_failed|ironwatch_disk_prefail"})`

	diskWearQuery = `max by (tenant, site, host, device) (ironwatch_disk_wear_percent)`

	diskTemperatureQuery = `max by (tenant, site, host, device) (ironwatch_disk_temperature_celsius)`

	raidDegradedQuery = `max by (tenant, site, host, array) (ironwatch_raid_degraded)`

	raidRebuildQuery = `max by (tenant, site, host, array) (ironwatch_raid_rebuilding)`
)

// diskGrowth is the growth of a disk's count within DiskSectorsWindow: the current value minus the lowest within the
// window. It is compared per serial (the disk's identity), not per device name: the kernel may name the disks
// differently after a reboot, and the healthy disk would then be compared with the values of the failing one. A disk
// seen for the first time starts at 0 (delta and increase would count all its old sectors in VictoriaMetrics), and
// pending sectors that fall again (rewritten or reallocated) are no growth. The result carries the current device
// name for the alert; the label m keeps the three counts of a disk apart for "or".
func diskGrowth(metric, m string) string {
	return fmt.Sprintf(`label_replace(
      max by (tenant, site, host, serial, device) (%[1]s)
        - on (tenant, site, host, serial) group_left
      min by (tenant, site, host, serial) (min_over_time(%[1]s[%[2]s])),
      "m", %[3]q, "", "")`, metric, DiskSectorsWindow, m)
}

// diskSectorsQuery: growth of the reallocated and pending sectors and media errors per disk.
var diskSectorsQuery = `max by (tenant, site, host, device) (
    ` + diskGrowth("ironwatch_disk_reallocated_sectors", "reallocated") + `
  or ` + diskGrowth("ironwatch_disk_pending_sectors", "pending") + `
  or ` + diskGrowth("ironwatch_disk_media_errors", "media") + `)`

// UnitCelsius is the unit of KindDiskTemperature.
const UnitCelsius = "°C"
