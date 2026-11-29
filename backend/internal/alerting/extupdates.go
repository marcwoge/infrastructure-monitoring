// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import "context"

// KindExtensionUpdate: the extension catalog offers a newer version of an installed package. The alert of one
// version is notified once (it is no critical alert, so it is not repeated) and resolves when the update is
// installed; a later version is a new alert with its own notification.
const KindExtensionUpdate = "extension_update"

// ExtensionUpdate is an installed package with a newer version in the catalog.
type ExtensionUpdate struct {
	ID        string // package id
	Installed string // installed version
	Available string // newest version in the catalog
}

// ExtensionUpdateSource compares the installed packages with the catalog (implemented by the platform).
type ExtensionUpdateSource interface {
	ExtensionUpdates(ctx context.Context) ([]ExtensionUpdate, error)
}

func extensionUpdateViolations(ctx context.Context, src Source) ([]Violation, error) {
	us, ok := src.(ExtensionUpdateSource)
	if !ok {
		return nil, nil
	}
	list, err := us.ExtensionUpdates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Violation, 0, len(list))
	for _, u := range list {
		// the version is part of the subject (and so of the fingerprint): one alert per new version
		out = append(out, Violation{Tenant: PlatformTenant, Host: u.ID, Subject: u.Available})
	}
	return out, nil
}
