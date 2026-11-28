// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"ironwatch/internal/auth"
	"ironwatch/internal/store"
	"ironwatch/internal/vault"
)

// Sign-in with LDAP / Active Directory through the normal login form:
//
//  1. bind with the service account, search the user with the user filter
//  2. bind as the found DN with the entered password (never with an empty one)
//  3. read name and groups (memberOf, or a group search), map them to role and
//     tenants, create or update the user (source "ldap")
//
// A local account with the same user name always takes precedence, so the
// directory cannot take over local accounts.

const (
	ldapKey     = "ldap"
	ldapTimeout = 10 * time.Second
	// placeholders in the filters
	phUsername = "{username}"
	phDN       = "{dn}"
)

type ldapSettings struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"` // ldap:// or ldaps://
	// StartTLS upgrades an ldap:// connection.
	StartTLS bool `json:"startTls"`
	// CACert (PEM) is trusted in addition to the system roots, e.g. an internal CA.
	CACert         string         `json:"caCert"`
	BindDN         string         `json:"bindDn"`
	PasswordSealed []byte         `json:"passwordSealed,omitempty"`
	BaseDN         string         `json:"baseDn"`
	UserFilter     string         `json:"userFilter"`
	UsernameAttr   string         `json:"usernameAttr"`
	NameAttr       string         `json:"nameAttr"`
	GroupAttr      string         `json:"groupAttr"`   // read from the user entry (memberOf)
	GroupBaseDN    string         `json:"groupBaseDn"` // with GroupFilter: search groups instead
	GroupFilter    string         `json:"groupFilter"`
	Mappings       []groupMapping `json:"mappings"`
}

type ldapView struct {
	ldapSettings
	PasswordSealed []byte `json:"passwordSealed,omitempty"` // shadows the embedded field: never sent
	PasswordSet    bool   `json:"passwordSet"`
}

func (l ldapSettings) view() ldapView {
	return ldapView{ldapSettings: l, PasswordSet: len(l.PasswordSealed) > 0}
}

func defaultLDAP() ldapSettings {
	// Active Directory defaults; the UI offers an OpenLDAP preset
	return ldapSettings{
		UserFilter:   "(&(objectClass=user)(|(sAMAccountName={username})(userPrincipalName={username})))",
		UsernameAttr: "sAMAccountName", NameAttr: "displayName", GroupAttr: "memberOf",
		Mappings: []groupMapping{},
	}
}

func (s *Server) loadLDAP(ctx context.Context) (ldapSettings, error) {
	l := defaultLDAP()
	if err := s.opt.Store.GetSetting(ctx, ldapKey, &l); err != nil && !errors.Is(err, store.ErrNotFound) {
		return l, err
	}
	if l.Mappings == nil {
		l.Mappings = []groupMapping{}
	}
	return l, nil
}

// ---------- directory access ----------

type ldapUser struct {
	DN         string   `json:"dn"`
	ExternalID string   `json:"-"`
	Username   string   `json:"username"`
	Name       string   `json:"displayName"`
	Groups     []string `json:"groups"`
}

var errLDAPDenied = errors.New("ldap: invalid credentials")

func (l ldapSettings) dial() (*ldap.Conn, error) {
	u, err := url.Parse(l.URL)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(l.CACert) != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(l.CACert)) {
			return nil, errors.New("CA certificate: no PEM certificate found")
		}
		tc.RootCAs = pool
	}
	c, err := ldap.DialURL(l.URL, ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}), ldap.DialWithTLSConfig(tc))
	if err != nil {
		return nil, err
	}
	c.SetTimeout(ldapTimeout)
	if l.StartTLS && u.Scheme == "ldap" {
		if err := c.StartTLS(tc); err != nil {
			c.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	return c, nil
}

// connect dials and binds with the service account (anonymous if no bind DN).
func (s *Server) ldapConnect(l ldapSettings) (*ldap.Conn, error) {
	c, err := l.dial()
	if err != nil {
		return nil, err
	}
	if l.BindDN == "" {
		err = c.UnauthenticatedBind("")
	} else {
		pw := ""
		if len(l.PasswordSealed) > 0 {
			if err := s.opt.Vault.Open(vault.SettingAAD(ldapKey), l.PasswordSealed, &pw); err != nil {
				c.Close()
				return nil, err
			}
		}
		err = c.Bind(l.BindDN, pw)
	}
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("service account bind: %w", err)
	}
	return c, nil
}

// findUser searches the user with the service connection.
func (l ldapSettings) findUser(c *ldap.Conn, username string) (ldapUser, error) {
	attrs := []string{l.UsernameAttr, l.NameAttr, "objectGUID", "entryUUID"}
	if l.GroupFilter == "" && l.GroupAttr != "" {
		attrs = append(attrs, l.GroupAttr)
	}
	res, err := c.Search(ldap.NewSearchRequest(l.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(ldapTimeout.Seconds()), false,
		strings.ReplaceAll(l.UserFilter, phUsername, ldap.EscapeFilter(username)), attrs, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return ldapUser{}, fmt.Errorf("user search: %w", err)
	}
	if res == nil || len(res.Entries) != 1 {
		// none, or ambiguous: never pick one of several entries
		return ldapUser{}, errLDAPDenied
	}
	e := res.Entries[0]
	u := ldapUser{DN: e.DN, Username: strings.ToLower(e.GetAttributeValue(l.UsernameAttr)), Name: e.GetAttributeValue(l.NameAttr)}
	switch {
	case len(e.GetRawAttributeValue("objectGUID")) > 0:
		u.ExternalID = "ldap|guid:" + hex.EncodeToString(e.GetRawAttributeValue("objectGUID"))
	case e.GetAttributeValue("entryUUID") != "":
		u.ExternalID = "ldap|uuid:" + strings.ToLower(e.GetAttributeValue("entryUUID"))
	default:
		u.ExternalID = "ldap|dn:" + strings.ToLower(e.DN)
	}
	if l.GroupFilter == "" && l.GroupAttr != "" {
		u.Groups = e.GetAttributeValues(l.GroupAttr)
	}
	return u, nil
}

func (l ldapSettings) userGroups(c *ldap.Conn, u *ldapUser) error {
	if l.GroupFilter == "" {
		return nil
	}
	base := l.GroupBaseDN
	if base == "" {
		base = l.BaseDN
	}
	f := strings.ReplaceAll(strings.ReplaceAll(l.GroupFilter, phDN, ldap.EscapeFilter(u.DN)), phUsername, ldap.EscapeFilter(u.Username))
	res, err := c.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1000, int(ldapTimeout.Seconds()), false, f, []string{"cn"}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return fmt.Errorf("group search: %w", err)
	}
	if res != nil {
		for _, e := range res.Entries {
			u.Groups = append(u.Groups, e.DN)
		}
	}
	return nil
}

// ldapAuthenticate checks user name and password against the directory.
// errLDAPDenied for unknown users and wrong passwords.
func (s *Server) ldapAuthenticate(l ldapSettings, username, password string) (ldapUser, error) {
	if password == "" {
		// an empty password would be an "unauthenticated bind" and succeed
		return ldapUser{}, errLDAPDenied
	}
	c, err := s.ldapConnect(l)
	if err != nil {
		return ldapUser{}, err
	}
	defer c.Close()
	u, err := l.findUser(c, username)
	if err != nil {
		return u, err
	}
	if err := c.Bind(u.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return u, errLDAPDenied
		}
		return u, fmt.Errorf("user bind: %w", err)
	}
	// read groups with the service account again (the user may not be allowed to)
	if l.GroupFilter != "" {
		if err := s.rebind(c, l); err != nil {
			return u, err
		}
		if err := l.userGroups(c, &u); err != nil {
			return u, err
		}
	}
	return u, nil
}

func (s *Server) rebind(c *ldap.Conn, l ldapSettings) error {
	if l.BindDN == "" {
		return c.UnauthenticatedBind("")
	}
	pw := ""
	if len(l.PasswordSealed) > 0 {
		if err := s.opt.Vault.Open(vault.SettingAAD(ldapKey), l.PasswordSealed, &pw); err != nil {
			return err
		}
	}
	return c.Bind(l.BindDN, pw)
}

// ldapLogin signs a user in through the directory and creates/updates the account.
// ok=false means invalid credentials or no access (the caller answers 401).
func (s *Server) ldapLogin(r *http.Request, username, password string) (user store.User, ok bool, err error) {
	if s.opt.Vault == nil {
		return user, false, nil
	}
	l, err := s.loadLDAP(r.Context())
	if err != nil || !l.Enabled {
		return user, false, err
	}
	lu, err := s.ldapAuthenticate(l, username, password)
	if errors.Is(err, errLDAPDenied) {
		return user, false, nil
	}
	if err != nil {
		s.log.Warn("ldap sign-in failed", "user", username, "err", err)
		s.audit(r, "auth.ldap_failed", username, map[string]any{"reason": "directory", "detail": err.Error()})
		return user, false, nil
	}
	if lu.Username == "" || !usernamePattern.MatchString(lu.Username) {
		lu.Username = username
	}
	role, tenants, mapped := mapGroups(l.Mappings, lu.Groups)
	if !mapped {
		s.audit(r, "auth.ldap_failed", lu.Username, map[string]any{"reason": "no_access", "groups": len(lu.Groups)})
		return user, false, nil
	}
	if utf8.RuneCountInString(lu.Name) > 100 {
		lu.Name = string([]rune(lu.Name)[:100])
	}
	_, lookupErr := s.opt.Store.UserByExternalID(r.Context(), lu.ExternalID)
	user, err = s.opt.Store.UpsertExternalUser(r.Context(), store.ExternalUser{
		Source: store.SourceLDAP, ExternalID: lu.ExternalID, Username: lu.Username, DisplayName: lu.Name, Role: role, Tenants: tenants,
	})
	if errors.Is(err, store.ErrConflict) {
		s.audit(r, "auth.ldap_failed", lu.Username, map[string]any{"reason": "account_exists"})
		return user, false, nil
	}
	if err != nil {
		return user, false, err
	}
	if errors.Is(lookupErr, store.ErrNotFound) {
		ar := r.WithContext(context.WithValue(r.Context(), userKey, user))
		s.audit(ar, "user.created", user.Username, map[string]any{"source": "ldap", "role": user.Role, "tenants": user.Tenants})
	}
	return user, true, nil
}

// checkUserPassword verifies the password of the signed-in user (local or directory).
func (s *Server) checkUserPassword(r *http.Request, u store.User, password string) bool {
	switch u.Source {
	case store.SourceLDAP:
		l, err := s.loadLDAP(r.Context())
		if err != nil || !l.Enabled || s.opt.Vault == nil {
			return false
		}
		lu, err := s.ldapAuthenticate(l, u.Username, password)
		ext, _ := s.opt.Store.UserByExternalID(r.Context(), lu.ExternalID)
		return err == nil && ext.ID == u.ID
	case store.SourceOIDC:
		return false
	}
	return auth.CheckPassword(u.PasswordHash, password)
}

// ---------- settings ----------

func (s *Server) getLDAPSettings(w http.ResponseWriter, r *http.Request) {
	l, err := s.loadLDAP(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l.view())
}

type ldapInput struct {
	ldapSettings
	PasswordSealed []byte  `json:"passwordSealed"` // ignored
	BindPassword   *string `json:"bindPassword"`   // nil = keep, "" = remove
}

// ldapFromInput validates the input and merges the stored password.
func (s *Server) ldapFromInput(w http.ResponseWriter, r *http.Request, in ldapInput) (ldapSettings, bool) {
	old, err := s.loadLDAP(r.Context())
	if err != nil {
		s.internalError(w, err)
		return old, false
	}
	l := in.ldapSettings
	l.PasswordSealed = old.PasswordSealed
	for _, p := range []*string{&l.URL, &l.BindDN, &l.BaseDN, &l.UserFilter, &l.UsernameAttr, &l.NameAttr, &l.GroupAttr, &l.GroupBaseDN, &l.GroupFilter} {
		*p = strings.TrimSpace(*p)
	}
	l.URL = strings.TrimRight(l.URL, "/")
	if l.UsernameAttr == "" {
		l.UsernameAttr = "sAMAccountName"
	}
	if l.NameAttr == "" {
		l.NameAttr = "displayName"
	}
	u, uerr := url.Parse(l.URL)
	switch {
	case l.URL != "" && (uerr != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" || (u.Path != "" && u.Path != "/")):
		fieldError(w, "url", "ldap://host[:port] or ldaps://host[:port]")
		return l, false
	case l.StartTLS && u != nil && u.Scheme == "ldaps":
		fieldError(w, "startTls", "StartTLS is only for ldap:// (ldaps:// is already encrypted)")
		return l, false
	case l.CACert != "" && !strings.Contains(l.CACert, "-----BEGIN CERTIFICATE-----"):
		fieldError(w, "caCert", "PEM certificate expected")
		return l, false
	case len(l.CACert) > 64<<10:
		fieldError(w, "caCert", "too large")
		return l, false
	case l.UserFilter != "" && (!strings.Contains(l.UserFilter, phUsername) || !validFilter(l.UserFilter, phUsername)):
		fieldError(w, "userFilter", "valid LDAP filter containing "+phUsername)
		return l, false
	case l.GroupFilter != "" && !validFilter(l.GroupFilter, phDN, phUsername):
		fieldError(w, "groupFilter", "valid LDAP filter, may contain "+phDN+" and "+phUsername)
		return l, false
	}
	for f, v := range map[string]string{"bindDn": l.BindDN, "baseDn": l.BaseDN, "groupBaseDn": l.GroupBaseDN} {
		if v != "" {
			if _, err := ldap.ParseDN(v); err != nil {
				fieldError(w, f, "invalid DN")
				return l, false
			}
		}
	}
	if l.Enabled {
		for f, v := range map[string]string{"url": l.URL, "baseDn": l.BaseDN, "userFilter": l.UserFilter} {
			if v == "" {
				fieldError(w, f, "required for directory sign-in")
				return l, false
			}
		}
		if len(l.Mappings) == 0 {
			fieldError(w, "mappings", "at least one mapping is required, otherwise nobody can sign in")
			return l, false
		}
	}
	if !s.validMappings(w, r, l.Mappings) {
		return l, false
	}
	aad := vault.SettingAAD(ldapKey)
	switch {
	case in.BindPassword != nil:
		l.PasswordSealed = nil
		if *in.BindPassword != "" {
			if l.PasswordSealed, err = s.opt.Vault.Seal(aad, *in.BindPassword); err != nil {
				s.internalError(w, err)
				return l, false
			}
		}
	case len(l.PasswordSealed) > 0:
		// the stored password would go to another server (or unencrypted, or to a server
		// trusted through another CA): it has to be entered again
		if !strings.EqualFold(l.URL, old.URL) || (old.StartTLS && !l.StartTLS) || strings.TrimSpace(l.CACert) != strings.TrimSpace(old.CACert) {
			secretRequired(w, "bindPassword")
			return l, false
		}
		// re-seal values of older versions bound to this setting (AAD)
		if vault.Legacy(l.PasswordSealed) {
			var pw string
			if err := s.opt.Vault.Open(aad, l.PasswordSealed, &pw); err != nil {
				s.internalError(w, err)
				return l, false
			}
			if l.PasswordSealed, err = s.opt.Vault.Seal(aad, pw); err != nil {
				s.internalError(w, err)
				return l, false
			}
		}
	}
	return l, true
}

func validFilter(f string, placeholders ...string) bool {
	for _, p := range placeholders {
		f = strings.ReplaceAll(f, p, "x")
	}
	_, err := ldap.CompileFilter(f)
	return err == nil
}

func (s *Server) putLDAPSettings(w http.ResponseWriter, r *http.Request) {
	var in ldapInput
	if !decodeJSON(w, r, &in) || !s.requireVault(w) {
		return
	}
	l, ok := s.ldapFromInput(w, r, in)
	if !ok {
		return
	}
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), ldapKey, l, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "settings.ldap_updated", l.URL, map[string]any{"enabled": l.Enabled, "mappings": len(l.Mappings), "passwordChanged": in.BindPassword != nil})
	writeJSON(w, http.StatusOK, l.view())
}

// testLDAP checks connection and service account with the (unsaved) settings;
// with a test user it also shows what a sign-in would result in.
func (s *Server) testLDAP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ldapInput
		TestUsername string `json:"testUsername"`
		TestPassword string `json:"testPassword"`
	}
	if !decodeJSON(w, r, &req) || !s.requireVault(w) {
		return
	}
	l, ok := s.ldapFromInput(w, r, req.ldapInput)
	if !ok {
		return
	}
	if l.URL == "" {
		fieldError(w, "url", "required")
		return
	}
	res := map[string]any{"connected": false}
	c, err := s.ldapConnect(l)
	if err != nil {
		apiError(w, http.StatusBadGateway, "ldap_connect", err.Error())
		return
	}
	defer c.Close()
	res["connected"] = true
	user := strings.ToLower(strings.TrimSpace(req.TestUsername))
	if user == "" {
		writeJSON(w, http.StatusOK, res)
		return
	}
	var lu ldapUser
	if req.TestPassword != "" {
		lu, err = s.ldapAuthenticate(l, user, req.TestPassword)
		res["passwordChecked"] = err == nil
	} else {
		if lu, err = l.findUser(c, user); err == nil {
			err = l.userGroups(c, &lu)
		}
	}
	if errors.Is(err, errLDAPDenied) {
		apiError(w, http.StatusBadGateway, "ldap_user", "user not found, not unique, or wrong password")
		return
	}
	if err != nil {
		apiError(w, http.StatusBadGateway, "ldap_user", err.Error())
		return
	}
	role, tenants, mapped := mapGroups(l.Mappings, lu.Groups)
	if lu.Groups == nil {
		lu.Groups = []string{}
	}
	res["user"] = lu
	res["access"] = mapped
	if mapped {
		res["role"], res["tenants"] = role, tenants
	}
	s.audit(r, "settings.ldap_tested", user, map[string]any{"access": mapped})
	writeJSON(w, http.StatusOK, res)
}
