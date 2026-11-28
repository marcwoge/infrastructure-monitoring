// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package security

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// GroupPrefix starts the Wazuh agent group of each tenant: ironwatch-<tenant slug>. The installers enroll a
// Wazuh agent into the group of the tenant its Ironwatch agent token belongs to.
const GroupPrefix = "ironwatch-"

var slugRe = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)

// TenantGroup returns the Wazuh agent group of a tenant ("" for an invalid slug).
func TenantGroup(slug string) string {
	if !slugRe.MatchString(slug) {
		return ""
	}
	return GroupPrefix + slug
}

// groupTenant returns the tenant of a Wazuh group ("" for groups that are no tenant group).
func groupTenant(group string) string {
	slug, ok := strings.CutPrefix(group, GroupPrefix)
	if !ok || !slugRe.MatchString(slug) {
		return ""
	}
	return slug
}

// Binding ties Wazuh agents (by ID) to Ironwatch tenants.
//
//   - An agent in exactly one tenant group belongs to that tenant.
//   - An agent in no tenant group (enrolled before Ironwatch 0.1.17, or by hand) belongs to the tenant of the only
//     system with its name – if systems with this name exist in several tenants, to none.
//   - Everything else (several tenant groups, unknown agent IDs) belongs to no tenant: only administrators see it.
type Binding struct {
	agents      []Agent
	tenant      map[string]string   // agent ID → tenant slug ("" = none)
	hostTenants map[string][]string // lower-case host name → tenants
}

// Bind builds the binding from the Wazuh agent list and the Ironwatch systems (lower-case host name → tenants
// that have a system of that name).
func Bind(agents []Agent, hostTenants map[string][]string) Binding {
	b := Binding{agents: agents, tenant: make(map[string]string, len(agents)), hostTenants: hostTenants}
	for _, a := range agents {
		var tenants []string
		for _, g := range a.Groups {
			if t := groupTenant(g); t != "" {
				tenants = append(tenants, t)
			}
		}
		switch {
		case len(tenants) == 1:
			b.tenant[a.ID] = tenants[0]
		case len(tenants) > 1:
			b.tenant[a.ID] = ""
		default:
			b.tenant[a.ID] = uniqueTenant(hostTenants[strings.ToLower(a.Name)])
		}
	}
	return b
}

func uniqueTenant(tenants []string) string {
	if len(tenants) == 0 {
		return ""
	}
	for _, t := range tenants[1:] {
		if t != tenants[0] {
			return ""
		}
	}
	return tenants[0]
}

// Agents returns the Wazuh agents the binding was built from.
func (b Binding) Agents() []Agent { return b.agents }

// Tenant returns the tenant of an agent ("" = none or unknown agent).
func (b Binding) Tenant(agentID string) string { return b.tenant[agentID] }

// TenantOf returns the tenant of findings of an agent. Agents that Wazuh no longer lists (removed, but their
// findings are still in the indexer) are mapped like agents without tenant group: by a host name that exists in
// one tenant only.
func (b Binding) TenantOf(agentID, name string) string {
	if t, ok := b.tenant[agentID]; ok {
		return t
	}
	return uniqueTenant(b.hostTenants[strings.ToLower(name)])
}

// IDs returns the IDs of the agents whose tenant passes allow, and – if name is not empty – whose name equals
// name (case-insensitive). The result is never nil.
func (b Binding) IDs(allow func(tenant string) bool, name string) []string {
	out := []string{}
	for _, a := range b.agents {
		t := b.tenant[a.ID]
		if t == "" || !allow(t) {
			continue
		}
		if name != "" && !strings.EqualFold(a.Name, name) {
			continue
		}
		out = append(out, a.ID)
	}
	return out
}

// EnsureGroups creates the Wazuh agent groups that do not exist yet (Wazuh rejects enrollment into an unknown
// group).
func (c *Client) EnsureGroups(ctx context.Context, groups []string) error {
	if len(groups) == 0 {
		return nil
	}
	if c.cfg.APIURL == "" {
		return ErrUnavailable
	}
	token, err := c.apiToken(ctx)
	if err != nil {
		return err
	}
	var list struct {
		Data struct {
			Items []struct {
				Name string `json:"name"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := c.apiCall(ctx, token, http.MethodGet, "/groups?limit=100000&select=name", nil, &list); err != nil {
		return err
	}
	have := map[string]bool{}
	for _, g := range list.Data.Items {
		have[g.Name] = true
	}
	for _, g := range groups {
		if have[g] {
			continue
		}
		if err := c.apiCall(ctx, token, http.MethodPost, "/groups", map[string]string{"group_id": g}, nil); err != nil {
			return fmt.Errorf("create Wazuh group %s: %w", g, err)
		}
		have[g] = true
	}
	return nil
}

func (c *Client) apiCall(ctx context.Context, token, method, path string, body, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.APIURL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.api.Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("wazuh API %s %s: HTTP %d", method, strings.SplitN(path, "?", 2)[0], resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
