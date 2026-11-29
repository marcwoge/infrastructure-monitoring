// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"ironwatch/internal/auth"
	"ironwatch/internal/store"
)

// Agent tokens are shared by all hosts of a tenant, and agents name themselves (?id=). To keep one
// compromised host from fetching the configuration of others (DSNs, SNMP credentials, extension values),
// an agent ID is bound on first contact (trust on first use):
//
//   - to its kind: an ID registered as server cannot fetch a collector configuration and vice versa;
//   - to a per-agent key, issued in the response header KeyHeader on first contact. The updater stores it
//     and sends it with every request; requests for that ID without the key are refused.
//
// Agents installed before 0.1.17 cannot store a key. They stay bound by kind only, until they are
// reinstalled or the admin requires keys (setting RequireKeySetting).
//
// Tokens also have a type: a server token cannot fetch collector configurations and vice versa
// (tokens created before 0.1.17 are valid for both).

// KeyHeader carries the per-agent key: in requests the stored key, or KeyRequest from an updater that can
// store a key but has none yet; in responses the key issued to the agent.
const KeyHeader = "X-Ironwatch-Agent-Key"

// KeyRequest is sent in KeyHeader by updaters that have no key yet.
const KeyRequest = "new"

// KeyPrefix makes leaked agent keys recognizable.
const KeyPrefix = "ik_"

// RequireKeySetting (bool): refuse agents without per-agent key (installed before 0.1.17).
const RequireKeySetting = "agents.require_key"

// Token kinds (store.AgentToken.Kind).
const (
	TokenServer    = "server"
	TokenCollector = "collector"
	TokenAny       = "any" // created before 0.1.17
)

// Denied is returned when a valid token may not act for the requested agent ID (answered with 403).
type Denied struct {
	Code, Msg string
}

func (d *Denied) Error() string { return d.Msg }

// claim is a binding to store once the agent's configuration is ready.
type claim struct {
	kind    string
	keyHash []byte // nil: bind without key
	key     string // issued to the agent
}

// authorize checks that the caller may act as agent id of the given kind. With register (module fetch)
// an unknown or released ID may be bound; the returned claim must then be stored with commit.
// The site collector's runner (register=false) can only act for collectors already bound.
func (s *Service) authorize(ctx context.Context, r *http.Request, c caller, id, kind string, register bool) (*claim, error) {
	if c.central {
		return nil, nil
	}
	switch {
	case c.tokenKind == TokenServer && kind == KindCollector:
		return nil, &Denied{"token_kind", "this is a server token – site collectors need a collector token (Settings → Tenants)"}
	case c.tokenKind == TokenCollector && kind != KindCollector:
		return nil, &Denied{"token_kind", "this is a site collector token – servers need a server token (Settings → Tenants)"}
	}
	presented := strings.TrimSpace(r.Header.Get(KeyHeader))
	canStore := presented != "" // updaters since 0.1.17
	requireKey := s.requireKey(ctx)

	b, err := s.st.AgentBinding(ctx, c.tenant, id)
	if errors.Is(err, store.ErrNotFound) {
		b, err = store.AgentBinding{}, nil
	}
	if err != nil {
		return nil, err
	}
	if !b.Bound {
		if !register && kind == KindServer {
			return nil, &Denied{"unknown_agent", "unknown agent – it registers itself on its first configuration fetch"}
		}
		if !register {
			return nil, &Denied{"unknown_collector", "start the collector first – it registers itself"}
		}
		if canStore {
			return newClaim(kind)
		}
		if requireKey {
			return nil, keyRequired()
		}
		return &claim{kind: kind}, nil
	}
	if b.Kind != kind {
		return nil, &Denied{"kind_mismatch", fmt.Sprintf("agent ID %q is registered as %s – to change that, reset its binding in Settings → Agents", id, b.Kind)}
	}
	if b.KeyHash != nil {
		if presented == "" || presented == KeyRequest || subtle.ConstantTimeCompare(auth.HashToken(presented), b.KeyHash) != 1 {
			return nil, &Denied{"key_mismatch", fmt.Sprintf("agent ID %q belongs to another installation – if this system was reinstalled, reset its binding in Settings → Agents", id)}
		}
		return nil, nil
	}
	// bound without key (installed before 0.1.17)
	if canStore && register {
		return newClaim(kind) // reinstalled with a current installer: gets its key now
	}
	if requireKey {
		return nil, keyRequired()
	}
	return nil, nil
}

func keyRequired() *Denied {
	return &Denied{"key_required", "this agent was installed before Ironwatch 0.1.17 and has no agent key – run the installer again"}
}

func newClaim(kind string) (*claim, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	key := KeyPrefix + hex.EncodeToString(b)
	return &claim{kind: kind, keyHash: auth.HashToken(key), key: key}, nil
}

// commit stores a claim; a request that lost the race for the ID gets Denied.
func (s *Service) commit(ctx context.Context, c caller, id string, cl *claim, ip string) error {
	err := s.st.ClaimAgent(ctx, c.tenant, id, cl.kind, cl.keyHash, c.tokenID)
	if errors.Is(err, store.ErrConflict) {
		return &Denied{"key_mismatch", fmt.Sprintf("agent ID %q was just registered by another installation", id)}
	}
	if err == nil {
		// every new binding is visible in the audit log, so an ID taken by the wrong installation (pre-registered
		// with a leaked tenant token, #83) is noticed – together with the refusals of the real agent below
		s.auditAgent(ctx, "agent.bound", c, id, map[string]any{"kind": cl.kind, "withKey": cl.keyHash != nil, "tokenId": c.tokenID}, ip)
	}
	return err
}

// auditAgent writes an agent event to the audit log (actor: the agent ID); failures are only logged.
func (s *Service) auditAgent(ctx context.Context, action string, c caller, id string, details map[string]any, ip string) {
	if err := s.st.Audit(ctx, nil, "agent:"+id, action, c.tenant+"/"+id, details, ip); err != nil {
		s.log.Warn("audit log entry failed", "action", action, "err", err)
	}
}

// auditRefusal records a refused agent in the audit log – once per ID and reason an hour, since a locked-out
// agent retries every minute.
func (s *Service) auditRefusal(r *http.Request, c caller, id string, d *Denied) {
	switch d.Code {
	case "key_mismatch", "kind_mismatch", "key_required":
	default:
		return
	}
	k := c.tenant + "|" + id + "|" + d.Code
	s.refusedMu.Lock()
	if s.refusedAt == nil {
		s.refusedAt = map[string]time.Time{}
	}
	if t, ok := s.refusedAt[k]; ok && time.Since(t) < time.Hour {
		s.refusedMu.Unlock()
		return
	}
	if len(s.refusedAt) > 10000 { // bound memory
		for key, t := range s.refusedAt {
			if time.Since(t) >= time.Hour {
				delete(s.refusedAt, key)
			}
		}
	}
	s.refusedAt[k] = time.Now()
	s.refusedMu.Unlock()
	s.auditAgent(r.Context(), "agent.refused", c, id, map[string]any{"reason": d.Code, "path": r.URL.Path}, requestIP(r))
}

// requestIP is the client address the gateway determined (X-Ironwatch-Client-IP), else the connection's.
func requestIP(r *http.Request) string {
	if ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Ironwatch-Client-IP"))); err == nil {
		return ip.Unmap().String()
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Service) requireKey(ctx context.Context) bool {
	var on bool
	if err := s.st.GetSetting(ctx, RequireKeySetting, &on); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Warn("reading agent key setting failed", "err", err)
		return true // fail closed
	}
	return on
}

// AuthorizeCollector authenticates a request of the runner on site collector id. It returns
// ErrUnauthorized for bad tokens (and the central collector, which has no runner) and *Denied if the
// token may not act for this collector.
func (s *Service) AuthorizeCollector(r *http.Request, id string) (tenant string, err error) {
	c, err := s.identify(r)
	if err != nil {
		return "", err
	}
	if c.central {
		return "", ErrUnauthorized
	}
	if _, err := s.authorize(r.Context(), r, c, id, KindCollector, false); err != nil {
		s.denied(r, c, id, err)
		return "", err
	}
	return c.tenant, nil
}

// AuthorizeServer checks a request of a server agent's helper (e.g. the image scan helper): the token must be a
// server token of a tenant and the agent ID already bound to the presenting installation (its agent key). It
// returns the tenant.
func (s *Service) AuthorizeServer(r *http.Request, id string) (tenant string, err error) {
	if !agentID.MatchString(id) {
		return "", &Denied{"bad_id", "id must be a host name"}
	}
	c, err := s.identify(r)
	if err != nil {
		return "", err
	}
	if c.central {
		return "", ErrUnauthorized
	}
	if _, err := s.authorize(r.Context(), r, c, id, KindServer, false); err != nil {
		s.denied(r, c, id, err)
		return "", err
	}
	return c.tenant, nil
}

// ImageScanHours returns the rescan interval of the image scan module assigned to a server agent (ok = false if
// none is assigned).
func (s *Service) ImageScanHours(ctx context.Context, tenant, id string) (hours int, ok bool, err error) {
	a, err := s.st.AgentByName(ctx, tenant, id)
	if errors.Is(err, store.ErrNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if a.Kind != KindServer || a.OS != "linux" {
		return 0, false, nil
	}
	mods, err := s.modulesFor(ctx, a)
	if err != nil {
		return 0, false, err
	}
	for _, m := range mods {
		if m.Type == ModImageScan {
			hours = max(hours, m.ScanHoursOrDefault())
			ok = true
		}
	}
	return hours, ok, nil
}

func (s *Service) denied(r *http.Request, c caller, id string, err error) {
	var d *Denied
	if errors.As(err, &d) {
		s.log.Warn("agent request refused", "tenant", c.tenant, "agent", id, "reason", d.Code, "path", r.URL.Path, "remote", r.RemoteAddr)
		s.auditRefusal(r, c, id, d)
	}
}

// refuse answers the module request if err is set; it reports whether it did.
func (s *Service) refuse(w http.ResponseWriter, r *http.Request, c caller, id string, err error) bool {
	if err == nil {
		return false
	}
	var d *Denied
	if errors.As(err, &d) {
		s.denied(r, c, id, err)
		http.Error(w, d.Msg, http.StatusForbidden)
		return true
	}
	s.log.Error("agent authorization failed", "agent", id, "err", err)
	http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
	return true
}
