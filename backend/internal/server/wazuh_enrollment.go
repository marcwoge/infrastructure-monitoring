// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"net/http"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/security"
)

// Wazuh agent enrollment: the manager accepts new agents only with the enrollment password (wazuh-authd,
// authd.pass from the init service). Admins insert it into the install commands; the installers ask Ironwatch
// with the agent token for the Wazuh group of the token's tenant and enroll the agent into it, which ties the
// agent's findings to that tenant (security.Binding).

// groupMaker creates Wazuh agent groups (implemented by security.Client).
type groupMaker interface {
	EnsureGroups(ctx context.Context, groups []string) error
}

// wazuhInstallable reports whether the installers set up the Wazuh agent (same condition as installer.Render).
func (s *Server) wazuhInstallable(ctx context.Context) (bool, error) {
	if s.opt.WazuhAdminPassword == "" {
		return false, nil
	}
	is, err := s.loadIntegrations(ctx)
	return err == nil && is.Wazuh.Enabled, err
}

// GET /agent/wazuh – the Wazuh agent group of the caller's tenant, created if missing (installers, agent token).
func (s *Server) agentWazuh(w http.ResponseWriter, r *http.Request) {
	tenant, central, err := s.opt.AgentAuth.Identify(r)
	if errors.Is(err, agentcfg.ErrUnauthorized) || (err == nil && central) {
		apiError(w, http.StatusUnauthorized, "unauthenticated", "invalid or revoked token")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	ok, err := s.wazuhInstallable(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	if !ok {
		apiError(w, http.StatusNotFound, "security_unavailable", "the security module (Wazuh) is not installed or switched off")
		return
	}
	group := security.TenantGroup(tenant)
	if group == "" {
		s.internalError(w, errors.New("tenant slug is no valid Wazuh group: "+tenant))
		return
	}
	if g, ok := s.opt.Security.(groupMaker); ok {
		if err := g.EnsureGroups(r.Context(), []string{group}); err != nil {
			s.securityFailed(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"group": group})
}

// POST /api/v1/settings/integrations/wazuh/enrollment-password – the Wazuh agent enrollment password for the
// install commands. Every reveal is audited.
func (s *Server) revealWazuhEnrollmentPassword(w http.ResponseWriter, r *http.Request) {
	if s.opt.WazuhEnrollmentPassword == "" {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	s.audit(r, "settings.wazuh_enrollment_password_revealed", "", nil)
	writeJSON(w, http.StatusOK, map[string]string{"password": s.opt.WazuhEnrollmentPassword})
}
