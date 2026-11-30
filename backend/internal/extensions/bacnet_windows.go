// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

//go:build windows

package extensions

import "syscall"

// setBroadcast allows a socket to send to broadcast addresses (BACnet Who-Is on the local subnet)
// and to share the BACnet port with other BACnet software on the host.
func setBroadcast(fd uintptr) error {
	if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}
	return syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
}
