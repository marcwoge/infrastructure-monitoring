// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"

	"ironwatch/internal/store"
)

// retireInstanceHost removes the system an extension instance reported under its old name (renamed, moved to
// another tenant or deleted): nothing reports it any more, so it would stay as "unreachable". It stays when anything
// else still reports under that name in the tenant – an agent, a device or another instance.
func (s *Server) retireInstanceHost(ctx context.Context, tenant, name string) {
	if tenant == "" || name == "" {
		return
	}
	if _, err := s.opt.Store.AgentByName(ctx, tenant, name); err == nil || !errors.Is(err, store.ErrNotFound) {
		return
	}
	devices, err := s.opt.Store.ListDevices(ctx)
	if err != nil {
		return
	}
	for _, d := range devices {
		if d.TenantSlug == tenant && d.Name == name {
			return
		}
	}
	instances, err := s.opt.Store.ListExtensionInstances(ctx)
	if err != nil {
		return
	}
	for _, i := range instances {
		if i.TenantSlug == tenant && i.Name == name {
			return
		}
	}
	hosts, err := s.opt.Store.ListHosts(ctx)
	if err != nil {
		return
	}
	for _, h := range hosts {
		if h.Tenant == tenant && h.Host == name {
			if _, err := s.opt.Store.DeleteHost(ctx, h.ID); err != nil && s.log != nil {
				s.log.Warn("system of a renamed or deleted extension instance not removed", "tenant", tenant, "host", name, "err", err)
			}
			return
		}
	}
}
