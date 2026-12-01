// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/installer"
	"ironwatch/internal/publicurl"
	"ironwatch/internal/store"
)

var (
	objectName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	moduleLabel = regexp.MustCompile(`^[A-Za-z0-9._-]{0,40}$`)
	snmpModules = regexp.MustCompile(`^[a-z0-9_]+(,[a-z0-9_]+)*$`)
	hostAddress = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,253}$`)
	moduleKey   = regexp.MustCompile(`^[0-9a-f]{12}$`)
	absPath     = regexp.MustCompile(`^(/|[A-Za-z]:[\\/])`)
)

// AgentOnline is how recent the last config poll must be (agents poll every minute).
const AgentOnline = 3 * time.Minute

// ---------- agents ----------

type agentView struct {
	store.Agent
	Online bool `json:"online"`
	// Suggestions: detected services that are not monitored yet (one click in the UI)
	Suggestions []agentcfg.Suggestion `json:"suggestions"`
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := s.opt.Store.ListAgents(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	sugg, err := s.suggestionsFor(r, agents)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := make([]agentView, 0, len(agents))
	for _, a := range agents {
		out = append(out, agentView{Agent: a, Online: time.Since(a.LastContact) <= AgentOnline, Suggestions: orEmpty(sugg[a.ID])})
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": out})
}

func (s *Server) deleteAgent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.DeleteAgent(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "agent.deleted", r.PathValue("id"), nil)
	w.WriteHeader(http.StatusNoContent)
}

// resetAgentBinding releases an agent ID (e.g. after reinstalling the system without its agent key):
// the next installation that reports this ID binds it anew and gets a new key.
func (s *Server) resetAgentBinding(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	a, err := s.opt.Store.AgentByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.ResetAgentBinding(r.Context(), id); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "agent.binding_reset", r.PathValue("id"), map[string]any{"tenant": a.Tenant, "agentId": a.AgentID})
	w.WriteHeader(http.StatusNoContent)
}

type agentKeySettings struct {
	// RequireKey refuses agents without per-agent key (installed before 0.1.17).
	RequireKey bool `json:"requireKey"`
}

func (s *Server) getAgentKeySettings(w http.ResponseWriter, r *http.Request) {
	var on bool
	if err := s.opt.Store.GetSetting(r.Context(), agentcfg.RequireKeySetting, &on); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, agentKeySettings{RequireKey: on})
}

func (s *Server) putAgentKeySettings(w http.ResponseWriter, r *http.Request) {
	var req agentKeySettings
	if !decodeJSON(w, r, &req) {
		return
	}
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), agentcfg.RequireKeySetting, req.RequireKey, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "settings.agent_keys", "", map[string]any{"requireKey": req.RequireKey})
	writeJSON(w, http.StatusOK, req)
}

// ---------- profiles ----------

type moduleInput struct {
	Key    string            `json:"key"`
	Type   string            `json:"type"`
	Label  string            `json:"label"`
	Paths  []string          `json:"paths"`
	Secret map[string]string `json:"secret"`
	// ScanHours: rescan interval of unchanged images (module imagescan; 0 = default)
	ScanHours int `json:"scanHours"`
}

type profileInput struct {
	Name     string        `json:"name"`
	TenantID *int64        `json:"tenantId"`
	OS       string        `json:"os"`
	Site     string        `json:"site"`
	Hosts    []string      `json:"hosts"`
	Enabled  bool          `json:"enabled"`
	Modules  []moduleInput `json:"modules"`
}

type moduleView struct {
	agentcfg.Module
	HasSecret bool `json:"hasSecret"`
}

type profileView struct {
	store.Profile
	Modules []moduleView `json:"modules"`
}

func newKey() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) profileSecrets(p store.Profile) (agentcfg.ProfileSecrets, error) {
	secrets := agentcfg.ProfileSecrets{}
	if len(p.Secret) > 0 {
		if err := s.opt.Vault.OpenRow(store.TableProfiles, p.ID, p.Secret, &secrets); err != nil {
			return nil, err
		}
	}
	return secrets, nil
}

func (s *Server) viewProfile(p store.Profile) (profileView, error) {
	var mods []agentcfg.Module
	if err := json.Unmarshal(p.Modules, &mods); err != nil {
		return profileView{}, err
	}
	secrets, err := s.profileSecrets(p)
	if err != nil {
		return profileView{}, err
	}
	v := profileView{Profile: p, Modules: []moduleView{}}
	for _, m := range mods {
		v.Modules = append(v.Modules, moduleView{Module: m, HasSecret: secrets[m.Key]["dsn"] != ""})
	}
	return v, nil
}

func (s *Server) listProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := s.opt.Store.ListProfiles(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := []profileView{}
	for _, p := range profiles {
		v, err := s.viewProfile(p)
		if err != nil {
			s.internalError(w, err)
			return
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": out, "moduleTypes": agentcfg.ModuleTypes})
}

func (s *Server) saveProfile(w http.ResponseWriter, r *http.Request) {
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r); !ok {
			return
		}
	}
	var req profileInput
	if !decodeJSON(w, r, &req) {
		return
	}
	stored := agentcfg.ProfileSecrets{}
	// moving a profile to another tenant hands its connection strings to other agents:
	// they have to be entered again (a stolen admin session must not redirect them)
	tenantChanged := false
	if id != 0 {
		existing, err := s.opt.Store.ProfileByID(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "not_found", "")
			return
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
		if stored, err = s.profileSecrets(existing); err != nil {
			s.internalError(w, err)
			return
		}
		tenantChanged = (existing.TenantID == nil) != (req.TenantID == nil) ||
			(existing.TenantID != nil && req.TenantID != nil && *existing.TenantID != *req.TenantID)
	}
	keptDSN := func(m moduleInput) bool {
		return strings.TrimSpace(m.Secret["dsn"]) == "" && stored[m.Key]["dsn"] != ""
	}

	req.Name = strings.TrimSpace(req.Name)
	switch {
	case req.Name == "" || utf8.RuneCountInString(req.Name) > 100:
		fieldError(w, "name", "1-100 characters")
		return
	case req.OS != "" && req.OS != "linux" && req.OS != "windows":
		fieldError(w, "os", "linux, windows or empty")
		return
	case req.Site != "" && !objectName.MatchString(req.Site):
		fieldError(w, "site", "invalid site")
		return
	case len(req.Modules) == 0 || len(req.Modules) > 20:
		fieldError(w, "modules", "1-20 modules")
		return
	}
	hosts := []string{}
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}
		if !objectName.MatchString(h) {
			fieldError(w, "hosts", "invalid host name: "+h)
			return
		}
		hosts = append(hosts, h)
	}
	if len(hosts) > 0 && req.TenantID == nil {
		// Host names are reported by the agents themselves and are only unique within a tenant:
		// without a tenant, an agent of any customer calling itself "sql01" would receive the
		// connection strings meant for another customer's sql01.
		fieldError(w, "tenantId", "required when the profile is limited to host names")
		return
	}

	mods := []agentcfg.Module{}
	secrets := agentcfg.ProfileSecrets{}
	for i, m := range req.Modules {
		field := "modules." + strconv.Itoa(i)
		if !slices.Contains(agentcfg.ModuleTypes, m.Type) {
			fieldError(w, field+".type", "unknown module")
			return
		}
		if !moduleLabel.MatchString(m.Label) {
			fieldError(w, field+".label", "up to 40 characters: A-Z a-z 0-9 . _ -")
			return
		}
		if !moduleKey.MatchString(m.Key) {
			m.Key = newKey() // new module (keys of existing modules keep their stored secrets)
		}
		if tenantChanged && keptDSN(m) && (agentcfg.NeedsSecret(m.Type) || agentcfg.OptionalSecret(m.Type)) {
			secretRequired(w, field+".dsn")
			return
		}
		var paths []string
		if m.Type == agentcfg.ModLogFiles || agentcfg.IsWebServer(m.Type) {
			for _, p := range m.Paths {
				if p = strings.TrimSpace(p); p == "" {
					continue
				}
				if !absPath.MatchString(p) || len(p) > 300 || strings.ContainsAny(p, "\n\r\"") {
					fieldError(w, field+".paths", "absolute path or glob, e.g. /var/log/app/*.log or C:\\Logs\\*.log")
					return
				}
				paths = append(paths, p)
			}
			if (len(paths) == 0 && m.Type == agentcfg.ModLogFiles) || len(paths) > 20 {
				fieldError(w, field+".paths", "1-20 paths")
				return
			}
		}
		if agentcfg.OptionalSecret(m.Type) {
			// web servers: status page (Apache) or exporter metrics (nginx); may contain credentials
			u := strings.TrimSpace(m.Secret["dsn"])
			if u == "" {
				u = stored[m.Key]["dsn"]
			}
			if u != "" {
				if _, err := agentcfg.PrometheusTarget("check", "check", u); err != nil || len(u) > 500 {
					fieldError(w, field+".dsn", "http(s) URL, e.g. http://127.0.0.1/server-status")
					return
				}
				secrets[m.Key] = map[string]string{"dsn": u}
			}
		}
		if agentcfg.NeedsSecret(m.Type) {
			dsn := strings.TrimSpace(m.Secret["dsn"])
			if dsn == "" {
				dsn = stored[m.Key]["dsn"]
			}
			if dsn == "" || len(dsn) > 500 {
				fieldError(w, field+".dsn", "connection string required")
				return
			}
			if err := agentcfg.ValidateDSN(m.Type, dsn); err != nil {
				fieldError(w, field+".dsn", err.Error())
				return
			}
			if m.Type == agentcfg.ModPrometheus {
				if _, err := agentcfg.PrometheusTarget("check", "check", dsn); err != nil {
					fieldError(w, field+".dsn", "http(s) URL of the metrics, e.g. http://localhost:9090/metrics")
					return
				}
				if m.Label == "" {
					fieldError(w, field+".label", "required: names the tool in Ironwatch, e.g. nifi")
					return
				}
			}
			secrets[m.Key] = map[string]string{"dsn": dsn}
		}
		scanHours := 0
		if m.Type == agentcfg.ModImageScan && m.ScanHours != 0 {
			if m.ScanHours < agentcfg.MinScanHours || m.ScanHours > agentcfg.MaxScanHours {
				fieldError(w, field+".scanHours", "1-168 hours")
				return
			}
			scanHours = m.ScanHours
		}
		mods = append(mods, agentcfg.Module{Key: m.Key, Type: m.Type, Label: m.Label, Paths: paths, ScanHours: scanHours})
	}

	modsJSON, _ := json.Marshal(mods)
	secretsJSON, _ := json.Marshal(secrets)
	p := store.Profile{ID: id, Name: req.Name, TenantID: req.TenantID, OS: req.OS, Site: req.Site, Hosts: hosts,
		Modules: modsJSON, SealSecret: s.sealFor(store.TableProfiles, secretsJSON), Enabled: req.Enabled}
	id, err := s.opt.Store.SaveProfile(r.Context(), p)
	if errors.Is(err, store.ErrInUse) {
		fieldError(w, "tenantId", "unknown tenant")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "profile.saved", req.Name, map[string]any{"modules": len(mods)})
	saved, err := s.opt.Store.ProfileByID(r.Context(), id)
	if err == nil {
		var v profileView
		if v, err = s.viewProfile(saved); err == nil {
			writeJSON(w, http.StatusOK, v)
			return
		}
	}
	s.internalError(w, err)
}

func (s *Server) deleteProfile(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.DeleteProfile(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "profile.deleted", r.PathValue("id"), nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---------- devices ----------

type deviceInput struct {
	TenantID    int64             `json:"tenantId"`
	Name        string            `json:"name"`
	Address     string            `json:"address"`
	Collector   string            `json:"collector"`
	Site        string            `json:"site"`
	Modules     string            `json:"modules"`
	SNMPVersion string            `json:"snmpVersion"`
	Enabled     bool              `json:"enabled"`
	Secret      map[string]string `json:"secret"`
}

var (
	authProtocols = []string{"MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"}
	privProtocols = []string{"DES", "AES", "AES192", "AES256", "AES192C", "AES256C"}
)

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.opt.Store.ListDevices(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

// collectorValid checks that a site collector exists for the tenant (” = central).
func (s *Server) collectorValid(w http.ResponseWriter, r *http.Request, tenantID int64, collector string) bool {
	if collector == "" {
		return true
	}
	agents, err := s.opt.Store.ListAgents(r.Context())
	if err != nil {
		s.internalError(w, err)
		return false
	}
	tenants, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		s.internalError(w, err)
		return false
	}
	slug := ""
	for _, t := range tenants {
		if t.ID == tenantID {
			slug = t.Slug
		}
	}
	for _, a := range agents {
		if a.Kind == agentcfg.KindCollector && a.AgentID == collector && a.Tenant == slug {
			return true
		}
	}
	fieldError(w, "collector", "no such collector for this tenant")
	return false
}

func (s *Server) saveDevice(w http.ResponseWriter, r *http.Request) {
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r); !ok {
			return
		}
	}
	var req deviceInput
	if !decodeJSON(w, r, &req) {
		return
	}
	var stored json.RawMessage
	var existing store.Device
	if id != 0 {
		var err error
		existing, err = s.opt.Store.DeviceByID(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "not_found", "")
			return
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
		if stored, err = s.openSecret(store.TableDevices, id, existing.Secret); err != nil {
			s.internalError(w, err)
			return
		}
	}
	req.Name, req.Address, req.Modules = strings.TrimSpace(req.Name), strings.TrimSpace(req.Address), strings.ReplaceAll(req.Modules, " ", "")
	switch {
	case !objectName.MatchString(req.Name):
		fieldError(w, "name", "1-63 characters: A-Z a-z 0-9 . _ -")
		return
	case !hostAddress.MatchString(req.Address):
		fieldError(w, "address", "IP address or host name")
		return
	case req.Site != "" && !objectName.MatchString(req.Site):
		fieldError(w, "site", "invalid site")
		return
	case !snmpModules.MatchString(req.Modules):
		fieldError(w, "modules", "comma-separated SNMP modules, e.g. system,if_mib")
		return
	case req.SNMPVersion != "2c" && req.SNMPVersion != "3":
		fieldError(w, "snmpVersion", "2c or 3")
		return
	}
	if !s.collectorValid(w, r, req.TenantID, req.Collector) {
		return
	}

	if id != 0 && (!strings.EqualFold(existing.Address, req.Address) || existing.Collector != req.Collector || existing.TenantID != req.TenantID) {
		// the credentials would go to another device or through another collector: enter them again
		var old agentcfg.SNMPAuth
		_ = json.Unmarshal(stored, &old)
		for _, f := range []struct{ key, stored string }{{"community", old.Community}, {"authPassword", old.AuthPassword}, {"privPassword", old.PrivPassword}} {
			if f.stored != "" && strings.TrimSpace(req.Secret[f.key]) == "" {
				secretRequired(w, "secret."+f.key)
				return
			}
		}
	}
	merged, err := mergeSecret(stored, mustJSON(req.Secret))
	if err != nil {
		s.internalError(w, err)
		return
	}
	var snmp agentcfg.SNMPAuth
	if merged != nil {
		_ = json.Unmarshal(merged, &snmp)
	}
	if req.SNMPVersion == "2c" && snmp.Community == "" {
		fieldError(w, "secret.community", "required")
		return
	}
	if req.SNMPVersion == "3" {
		switch {
		case snmp.Username == "":
			fieldError(w, "secret.username", "required")
			return
		case snmp.AuthPassword != "" && !slices.Contains(authProtocols, strings.ToUpper(orDefault(snmp.AuthProtocol, "SHA"))):
			fieldError(w, "secret.authProtocol", strings.Join(authProtocols, ", "))
			return
		case snmp.PrivPassword != "" && !slices.Contains(privProtocols, strings.ToUpper(orDefault(snmp.PrivProtocol, "AES"))):
			fieldError(w, "secret.privProtocol", strings.Join(privProtocols, ", "))
			return
		case snmp.PrivPassword != "" && snmp.AuthPassword == "":
			fieldError(w, "secret.authPassword", "required for encryption")
			return
		}
	}
	d := store.Device{ID: id, TenantID: req.TenantID, Name: req.Name, Address: req.Address, Collector: req.Collector,
		Site: req.Site, Modules: req.Modules, SNMPVersion: req.SNMPVersion, SealSecret: s.sealFor(store.TableDevices, merged), Enabled: req.Enabled}
	id, err = s.opt.Store.SaveDevice(r.Context(), d)
	switch {
	case errors.Is(err, store.ErrConflict):
		fieldError(w, "name", "already exists")
		return
	case errors.Is(err, store.ErrInUse):
		fieldError(w, "tenantId", "unknown tenant")
		return
	case err != nil:
		s.internalError(w, err)
		return
	}
	s.audit(r, "device.saved", req.Name, map[string]any{"address": req.Address})
	saved, err := s.opt.Store.DeviceByID(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if existing.ID != 0 && (existing.Name != saved.Name || existing.TenantSlug != saved.TenantSlug) {
		s.retireHost(r.Context(), existing.TenantSlug, existing.Name)
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	dev, err := s.opt.Store.DeviceByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.DeleteDevice(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.retireHost(r.Context(), dev.TenantSlug, dev.Name)
	s.audit(r, "device.deleted", r.PathValue("id"), nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---------- checks ----------

type checkInput struct {
	TenantID  int64  `json:"tenantId"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Target    string `json:"target"`
	Collector string `json:"collector"`
	Enabled   bool   `json:"enabled"`
}

func validCheckTarget(typ, target string) bool {
	switch typ {
	case "http":
		u, err := url.Parse(target)
		return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && len(target) <= 500
	case "tcp":
		host, port, err := net.SplitHostPort(target)
		p, perr := strconv.Atoi(port)
		return err == nil && hostAddress.MatchString(host) && perr == nil && p > 0 && p < 65536
	case "icmp":
		return hostAddress.MatchString(target)
	}
	return false
}

func (s *Server) listChecks(w http.ResponseWriter, r *http.Request) {
	checks, err := s.opt.Store.ListChecks(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"checks": checks})
}

func (s *Server) saveCheck(w http.ResponseWriter, r *http.Request) {
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r); !ok {
			return
		}
	}
	var req checkInput
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name, req.Target = strings.TrimSpace(req.Name), strings.TrimSpace(req.Target)
	switch {
	case !objectName.MatchString(req.Name):
		fieldError(w, "name", "1-63 characters: A-Z a-z 0-9 . _ -")
		return
	case req.Type != "http" && req.Type != "tcp" && req.Type != "icmp":
		fieldError(w, "type", "http, tcp or icmp")
		return
	case !validCheckTarget(req.Type, req.Target):
		fieldError(w, "target", map[string]string{"http": "https://…", "tcp": "host:port", "icmp": "host or IP"}[req.Type])
		return
	}
	if !s.collectorValid(w, r, req.TenantID, req.Collector) {
		return
	}
	id, err := s.opt.Store.SaveCheck(r.Context(), store.Check{ID: id, TenantID: req.TenantID, Name: req.Name, Type: req.Type,
		Target: req.Target, Collector: req.Collector, Enabled: req.Enabled})
	switch {
	case errors.Is(err, store.ErrConflict):
		fieldError(w, "name", "already exists")
		return
	case errors.Is(err, store.ErrInUse):
		fieldError(w, "tenantId", "unknown tenant")
		return
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	case err != nil:
		s.internalError(w, err)
		return
	}
	s.audit(r, "check.saved", req.Name, map[string]any{"type": req.Type, "target": req.Target})
	writeJSON(w, http.StatusOK, map[string]int64{"id": id})
}

func (s *Server) deleteCheck(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.DeleteCheck(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "check.deleted", r.PathValue("id"), nil)
	w.WriteHeader(http.StatusNoContent)
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// install serves an installer with this server's address filled in.
func (s *Server) install(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	integrations, err := s.loadIntegrations(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	base := publicurl.Base(r)
	if _, known := installer.Files[name]; known && !installer.ValidBaseURL(base) {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid host name in request")
		return
	}
	opt := installer.Options{Wazuh: integrations.Wazuh.Enabled && s.opt.WazuhAdminPassword != ""}
	switch name {
	case "collector.sh":
		opt.BinarySHA256 = s.binarySums("runner")
	case "watchdog.sh":
		opt.BinarySHA256 = s.binarySums("watchdog")
	}
	body, ok := installer.Render(name, base, opt)
	if !ok {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	w.Header().Set("Content-Type", installer.Files[name])
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}
