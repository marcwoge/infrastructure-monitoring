// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"ironwatch/internal/publicurl"
	"ironwatch/internal/store"
	"ironwatch/internal/vault"
)

// Single sign-on with OpenID Connect (authorization code flow with PKCE).
//
//	GET /api/v1/auth/oidc/start     → redirect to the identity provider
//	GET /api/v1/auth/oidc/callback  → check state, exchange the code, verify the
//	                                  ID token, map groups to role and tenants,
//	                                  create or update the user, start a session
//
// Users are linked by issuer + subject, never by name: an existing local
// account with the same user name is not taken over. Local sign-in stays
// available as a fallback.

const (
	oidcKey         = "oidc"
	oidcCookie      = "ironwatch_oidc"
	oidcCookiePath  = "/api/v1/auth/oidc"
	oidcCallback    = "/api/v1/auth/oidc/callback"
	oidcFlowTTL     = 10 * time.Minute
	oidcProviderTTL = time.Hour
	oidcHTTPTimeout = 10 * time.Second
	// oidcAnyGroup in a mapping matches every user the identity provider lets in.
	oidcAnyGroup = "*"
)

type groupMapping struct {
	Group   string     `json:"group"`
	Role    store.Role `json:"role"`
	Tenants []string   `json:"tenants"` // nil = all tenants
}

type oidcSettings struct {
	Enabled       bool           `json:"enabled"`
	DisplayName   string         `json:"displayName"`
	Issuer        string         `json:"issuer"`
	ClientID      string         `json:"clientId"`
	SecretSealed  []byte         `json:"secretSealed,omitempty"`
	RedirectURL   string         `json:"redirectUrl"`
	Scopes        string         `json:"scopes"` // additional scopes, separated by spaces
	UsernameClaim string         `json:"usernameClaim"`
	GroupsClaim   string         `json:"groupsClaim"`
	Mappings      []groupMapping `json:"mappings"`
}

// oidcView is what admins see: the secret only as "set".
type oidcView struct {
	oidcSettings
	SecretSealed []byte `json:"secretSealed,omitempty"` // shadows the embedded field: never sent
	SecretSet    bool   `json:"secretSet"`
}

func (o oidcSettings) view() oidcView {
	return oidcView{oidcSettings: o, SecretSet: len(o.SecretSealed) > 0}
}

func (s *Server) loadOIDC(ctx context.Context) (oidcSettings, error) {
	o := oidcSettings{UsernameClaim: "preferred_username", GroupsClaim: "groups", Mappings: []groupMapping{}}
	if err := s.opt.Store.GetSetting(ctx, oidcKey, &o); err != nil && !errors.Is(err, store.ErrNotFound) {
		return o, err
	}
	if o.Mappings == nil {
		o.Mappings = []groupMapping{}
	}
	return o, nil
}

// ---------- settings ----------

func (s *Server) getOIDCSettings(w http.ResponseWriter, r *http.Request) {
	o, err := s.loadOIDC(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, o.view())
}

var claimPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,100}$`)

func (s *Server) putOIDCSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		oidcSettings
		SecretSealed []byte  `json:"secretSealed"` // ignored
		ClientSecret *string `json:"clientSecret"` // nil = keep, "" = remove
	}
	if !decodeJSON(w, r, &req) || !s.requireVault(w) {
		return
	}
	old, err := s.loadOIDC(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	o := req.oidcSettings
	o.SecretSealed = old.SecretSealed
	o.DisplayName = strings.TrimSpace(o.DisplayName)
	o.Issuer = strings.TrimRight(strings.TrimSpace(o.Issuer), "/")
	o.ClientID = strings.TrimSpace(o.ClientID)
	o.RedirectURL = strings.TrimSpace(o.RedirectURL)
	o.Scopes = strings.Join(strings.Fields(o.Scopes), " ")
	o.UsernameClaim = strings.TrimSpace(o.UsernameClaim)
	o.GroupsClaim = strings.TrimSpace(o.GroupsClaim)
	if o.UsernameClaim == "" {
		o.UsernameClaim = "preferred_username"
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}

	switch {
	case len([]rune(o.DisplayName)) > 40:
		fieldError(w, "displayName", "max 40 characters")
		return
	case o.Issuer != "" && !absHTTPURL(o.Issuer):
		fieldError(w, "issuer", "must be an absolute http(s) URL")
		return
	case o.RedirectURL != "" && (!absHTTPURL(o.RedirectURL) || !strings.HasSuffix(o.RedirectURL, oidcCallback)):
		fieldError(w, "redirectUrl", "must be an absolute URL ending in "+oidcCallback)
		return
	case len(o.ClientID) > 200:
		fieldError(w, "clientId", "max 200 characters")
		return
	case !claimPattern.MatchString(o.UsernameClaim):
		fieldError(w, "usernameClaim", "invalid claim name")
		return
	case !claimPattern.MatchString(o.GroupsClaim):
		fieldError(w, "groupsClaim", "invalid claim name")
		return
	case len(o.Scopes) > 300:
		fieldError(w, "scopes", "max 300 characters")
		return
	case len(o.Mappings) > 100:
		fieldError(w, "mappings", "max 100 mappings")
		return
	}
	if o.Enabled {
		for f, v := range map[string]string{"issuer": o.Issuer, "clientId": o.ClientID, "redirectUrl": o.RedirectURL} {
			if v == "" {
				fieldError(w, f, "required for single sign-on")
				return
			}
		}
		if len(o.Mappings) == 0 {
			fieldError(w, "mappings", "at least one mapping is required, otherwise nobody can sign in")
			return
		}
	}
	if !s.validMappings(w, r, o.Mappings) {
		return
	}
	aad := vault.SettingAAD(oidcKey)
	switch {
	case req.ClientSecret != nil:
		o.SecretSealed = nil
		if sec := strings.TrimSpace(*req.ClientSecret); sec != "" {
			if o.SecretSealed, err = s.opt.Vault.Seal(aad, sec); err != nil {
				s.internalError(w, err)
				return
			}
		}
	case len(o.SecretSealed) > 0:
		// the client secret goes to the token endpoint of the issuer: a new issuer needs it entered again
		if !strings.EqualFold(o.Issuer, old.Issuer) {
			secretRequired(w, "clientSecret")
			return
		}
		if vault.Legacy(o.SecretSealed) { // re-seal values of older versions bound to this setting (AAD)
			var sec string
			if err := s.opt.Vault.Open(aad, o.SecretSealed, &sec); err != nil {
				s.internalError(w, err)
				return
			}
			if o.SecretSealed, err = s.opt.Vault.Seal(aad, sec); err != nil {
				s.internalError(w, err)
				return
			}
		}
	}
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), oidcKey, o, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	s.oidcMu.Lock()
	s.oidcProv = nil
	s.oidcMu.Unlock()
	s.audit(r, "settings.oidc_updated", o.Issuer, map[string]any{"enabled": o.Enabled, "mappings": len(o.Mappings), "secretChanged": req.ClientSecret != nil})
	writeJSON(w, http.StatusOK, o.view())
}

// validMappings normalizes and checks group → role mappings (also used for LDAP).
func (s *Server) validMappings(w http.ResponseWriter, r *http.Request, ms []groupMapping) bool {
	if len(ms) > 100 {
		fieldError(w, "mappings", "max 100 mappings")
		return false
	}
	tenants, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		s.internalError(w, err)
		return false
	}
	known := map[string]bool{}
	for _, t := range tenants {
		known[t.Slug] = true
	}
	for i := range ms {
		m := &ms[i]
		m.Group = strings.TrimSpace(m.Group)
		if m.Group == "" || len(m.Group) > 500 {
			fieldError(w, "mappings", "every mapping needs a group (or * for everybody)")
			return false
		}
		if !m.Role.Valid() {
			fieldError(w, "mappings", "invalid role: "+string(m.Role))
			return false
		}
		if m.Role == store.RoleAdmin {
			m.Tenants = nil
		}
		if m.Role == store.RoleCustomer && len(m.Tenants) == 0 {
			fieldError(w, "mappings", "customer mappings need at least one tenant")
			return false
		}
		for _, t := range m.Tenants {
			if !known[t] {
				fieldError(w, "mappings", "unknown tenant: "+t)
				return false
			}
		}
	}
	return true
}

func absHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// testOIDC fetches the discovery document of an issuer.
func (s *Server) testOIDC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Issuer string `json:"issuer"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	issuer := strings.TrimRight(strings.TrimSpace(req.Issuer), "/")
	if !absHTTPURL(issuer) {
		fieldError(w, "issuer", "must be an absolute http(s) URL")
		return
	}
	ctx, cancel := context.WithTimeout(oidcHTTPContext(r.Context()), oidcHTTPTimeout)
	defer cancel()
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		apiError(w, http.StatusBadGateway, "oidc_discovery", err.Error())
		return
	}
	var meta struct {
		Scopes []string `json:"scopes_supported"`
	}
	_ = p.Claims(&meta)
	writeJSON(w, http.StatusOK, map[string]any{
		"authorizationEndpoint": p.Endpoint().AuthURL,
		"tokenEndpoint":         p.Endpoint().TokenURL,
		"userinfoEndpoint":      p.UserInfoEndpoint(),
		"scopesSupported":       meta.Scopes,
	})
}

func oidcHTTPContext(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, &http.Client{Timeout: oidcHTTPTimeout})
}

// provider returns the (cached) provider for the issuer.
func (s *Server) provider(issuer string) (*oidc.Provider, error) {
	s.oidcMu.Lock()
	defer s.oidcMu.Unlock()
	if s.oidcProv != nil && s.oidcIssuer == issuer && time.Now().Before(s.oidcUntil) {
		return s.oidcProv, nil
	}
	// the context also serves the key set's later fetches, so it must not be request-scoped;
	// the HTTP client's timeout bounds every fetch
	p, err := oidc.NewProvider(oidcHTTPContext(context.Background()), issuer)
	if err != nil {
		return nil, err
	}
	s.oidcProv, s.oidcIssuer, s.oidcUntil = p, issuer, time.Now().Add(oidcProviderTTL)
	return p, nil
}

// ---------- sign-in ----------

// oidcPublic tells the login page whether to show the single sign-on button.
func (s *Server) oidcPublic(w http.ResponseWriter, r *http.Request) {
	o, err := s.loadOIDC(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": o.Enabled, "displayName": o.DisplayName})
}

// oidcFlowAAD binds the flow cookie: no sealed database value can be passed off as one.
const oidcFlowAAD = "ironwatch:cookie:oidc_flow"

// oidcFlow is kept in an encrypted cookie between start and callback.
type oidcFlow struct {
	State    string    `json:"state"`
	Nonce    string    `json:"nonce"`
	Verifier string    `json:"verifier"`
	Expires  time.Time `json:"expires"`
}

func (s *Server) oauthConfig(o oidcSettings, p *oidc.Provider) (*oauth2.Config, error) {
	secret := ""
	if len(o.SecretSealed) > 0 {
		if err := s.opt.Vault.Open(vault.SettingAAD(oidcKey), o.SecretSealed, &secret); err != nil {
			return nil, err
		}
	}
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	for _, sc := range strings.Fields(o.Scopes) {
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	return &oauth2.Config{ClientID: o.ClientID, ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: o.RedirectURL, Scopes: scopes}, nil
}

func randomString() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if s.opt.Vault == nil {
		s.oidcFail(w, r, "unavailable", errors.New("vault not configured"))
		return
	}
	o, err := s.loadOIDC(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	if !o.Enabled {
		s.oidcFail(w, r, "disabled", nil)
		return
	}
	p, err := s.provider(o.Issuer)
	if err != nil {
		s.oidcFail(w, r, "provider", err)
		return
	}
	oc, err := s.oauthConfig(o, p)
	if err != nil {
		s.oidcFail(w, r, "provider", err)
		return
	}
	f := oidcFlow{State: randomString(), Nonce: randomString(), Verifier: oauth2.GenerateVerifier(), Expires: time.Now().Add(oidcFlowTTL)}
	sealed, err := s.opt.Vault.Seal(oidcFlowAAD, f)
	if err != nil {
		s.internalError(w, err)
		return
	}
	// Lax, not Strict: the callback is a top-level navigation coming from the identity provider
	http.SetCookie(w, &http.Cookie{
		Name: oidcCookie, Value: base64.RawURLEncoding.EncodeToString(sealed), Path: publicurl.Path(r, oidcCookiePath),
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteLaxMode, MaxAge: int(oidcFlowTTL.Seconds()),
	})
	http.Redirect(w, r, oc.AuthCodeURL(f.State, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)), http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: "", Path: publicurl.Path(r, oidcCookiePath), HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteLaxMode, MaxAge: -1})
	if e := q.Get("error"); e != "" {
		s.oidcFail(w, r, "provider_denied", fmt.Errorf("%s: %s", e, q.Get("error_description")))
		return
	}
	if s.opt.Vault == nil {
		s.oidcFail(w, r, "unavailable", errors.New("vault not configured"))
		return
	}
	var f oidcFlow
	c, err := r.Cookie(oidcCookie)
	if err == nil {
		var raw []byte
		if raw, err = base64.RawURLEncoding.DecodeString(c.Value); err == nil {
			err = s.opt.Vault.Open(oidcFlowAAD, raw, &f)
		}
	}
	if err != nil || time.Now().After(f.Expires) || subtle.ConstantTimeCompare([]byte(f.State), []byte(q.Get("state"))) != 1 {
		s.oidcFail(w, r, "expired", err)
		return
	}
	o, err := s.loadOIDC(r.Context())
	if err != nil || !o.Enabled {
		s.oidcFail(w, r, "disabled", err)
		return
	}
	p, err := s.provider(o.Issuer)
	if err != nil {
		s.oidcFail(w, r, "provider", err)
		return
	}
	oc, err := s.oauthConfig(o, p)
	if err != nil {
		s.oidcFail(w, r, "provider", err)
		return
	}
	ctx, cancel := context.WithTimeout(oidcHTTPContext(r.Context()), 2*oidcHTTPTimeout)
	defer cancel()
	tok, err := oc.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		s.oidcFail(w, r, "token", err)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: o.ClientID}).Verify(ctx, rawID)
	if err != nil {
		s.oidcFail(w, r, "token", err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(f.Nonce)) != 1 {
		s.oidcFail(w, r, "token", errors.New("nonce mismatch"))
		return
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		s.oidcFail(w, r, "token", err)
		return
	}
	// claims missing from the ID token (often groups or names) come from the userinfo endpoint
	if p.UserInfoEndpoint() != "" && (claims[o.GroupsClaim] == nil || claims[o.UsernameClaim] == nil) {
		if ui, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == idt.Subject {
			extra := map[string]any{}
			if ui.Claims(&extra) == nil {
				for k, v := range extra {
					if _, ok := claims[k]; !ok {
						claims[k] = v
					}
				}
			}
		}
	}

	externalID := idt.Issuer + "|" + idt.Subject
	existing, lookupErr := s.opt.Store.UserByExternalID(r.Context(), externalID)
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrNotFound) {
		s.oidcFail(w, r, "internal", lookupErr)
		return
	}
	username := oidcUsername(claims, o.UsernameClaim)
	if lookupErr == nil {
		username = existing.Username // the name is fixed when the account is created
	}
	if username == "" {
		s.oidcFail(w, r, "username", fmt.Errorf("no usable user name in claim %q", o.UsernameClaim))
		return
	}
	groups := claimStrings(claims[o.GroupsClaim])
	role, tenants, ok := mapGroups(o.Mappings, groups)
	if !ok {
		s.oidcFail(w, r, "no_access", fmt.Errorf("user %s: no mapping matches groups %v", username, groups))
		return
	}
	name, _ := claims["name"].(string)
	if len([]rune(name)) > 100 {
		name = string([]rune(name)[:100])
	}
	if name == "" && lookupErr == nil {
		name = existing.DisplayName
	}
	ext := store.ExternalUser{Source: store.SourceOIDC, ExternalID: externalID, Username: username, DisplayName: name, Role: role, Tenants: tenants}
	user, err := s.opt.Store.UpsertExternalUser(r.Context(), ext)
	if errors.Is(err, store.ErrConflict) {
		s.oidcFail(w, r, "account_exists", fmt.Errorf("user name %s belongs to another account", username))
		return
	}
	if err != nil {
		s.oidcFail(w, r, "internal", err)
		return
	}
	if user.Disabled {
		s.oidcFail(w, r, "disabled_user", fmt.Errorf("user %s is disabled", username))
		return
	}
	actx := r.WithContext(context.WithValue(r.Context(), userKey, user))
	if errors.Is(lookupErr, store.ErrNotFound) {
		s.audit(actx, "user.created", user.Username, map[string]any{"source": "oidc", "role": user.Role, "tenants": user.Tenants})
	}
	if err := s.newSession(w, r, user); err != nil {
		s.oidcFail(w, r, "internal", err)
		return
	}
	s.audit(actx, "auth.login", user.Username, map[string]any{"method": "oidc", "role": user.Role, "groups": len(groups)})
	redirectPage(w, publicurl.Path(r, "/"))
}

// oidcFail logs the reason and sends the browser back to the login page.
func (s *Server) oidcFail(w http.ResponseWriter, r *http.Request, reason string, err error) {
	detail := ""
	if err != nil {
		detail = err.Error()
		s.log.Warn("single sign-on failed", "reason", reason, "err", err)
	}
	s.audit(r, "auth.oidc_failed", "", map[string]any{"reason": reason, "detail": detail})
	redirectPage(w, publicurl.Path(r, "/")+"?sso_error="+url.QueryEscape(reason))
}

// redirectPage navigates with a page instead of a 302: the session cookie is
// SameSite=Strict, and a redirect would still belong to the cross-site navigation.
func redirectPage(w http.ResponseWriter, target string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	t := html.EscapeString(target)
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>…</title><a href="%s">Continue</a>`, t, t)
}

var oidcUsernameClean = regexp.MustCompile(`[^a-z0-9._@-]+`)

// oidcUsername takes the configured claim (falling back to preferred_username and email).
func oidcUsername(claims map[string]any, claim string) string {
	for _, c := range []string{claim, "preferred_username", "email"} {
		v, _ := claims[c].(string)
		v = strings.Trim(oidcUsernameClean.ReplaceAllString(strings.ToLower(strings.TrimSpace(v)), "-"), "-._@")
		if usernamePattern.MatchString(v) {
			return v
		}
	}
	return ""
}

// claimStrings accepts a list of strings, a single string or a JSON-encoded list.
func claimStrings(v any) []string {
	switch x := v.(type) {
	case string:
		var list []string
		if json.Unmarshal([]byte(x), &list) == nil {
			return list
		}
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

var roleRank = map[store.Role]int{store.RoleCustomer: 1, store.RoleViewer: 2, store.RoleOperator: 3, store.RoleAdmin: 4}

// mapGroups picks the highest role of all matching mappings. Tenants come only from the mappings with that role: all
// tenants if one of them grants all, otherwise their union. Tenants of mappings with a lower role are not carried over
// to the higher one (a viewer mapping for tenant A and an operator mapping for B make an operator of B, not of A; a
// customer mapping never widens a staff role).
func mapGroups(mappings []groupMapping, groups []string) (store.Role, []string, bool) {
	var role store.Role
	var hits []groupMapping
	for _, m := range mappings {
		if m.Group != oidcAnyGroup && !slices.ContainsFunc(groups, func(g string) bool { return groupMatches(m.Group, g) }) {
			continue
		}
		hits = append(hits, m)
		if roleRank[m.Role] > roleRank[role] {
			role = m.Role
		}
	}
	if len(hits) == 0 {
		return "", nil, false
	}
	if role == store.RoleAdmin {
		return role, nil, true
	}
	tenants := []string{}
	for _, m := range hits {
		if m.Role != role {
			continue
		}
		if m.Tenants == nil && role != store.RoleCustomer {
			return role, nil, true
		}
		for _, t := range m.Tenants {
			if !slices.Contains(tenants, t) {
				tenants = append(tenants, t)
			}
		}
	}
	return role, tenants, true
}

// groupMatches compares case-insensitively; for directory groups the mapping
// may name the full DN or just the CN ("CN=IW-Admins,OU=Groups,…" matches "IW-Admins").
func groupMatches(mapping, group string) bool {
	if strings.EqualFold(mapping, group) {
		return true
	}
	if rdn, _, ok := strings.Cut(group, ","); ok {
		if k, v, ok := strings.Cut(rdn, "="); ok && strings.EqualFold(strings.TrimSpace(k), "cn") {
			return strings.EqualFold(strings.TrimSpace(v), mapping)
		}
	}
	return false
}
