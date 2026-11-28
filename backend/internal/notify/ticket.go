// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Ticket systems: a ticket channel opens one ticket per incident in a helpdesk, adds alerts joining the incident
// as notes (articles, follow-ups) and closes the ticket (or adds a note) on the all-clear. Which incident has which
// ticket is kept by the alerting package (store.IncidentTicket); this file only talks to the helpdesk.

// Ticket systems
const (
	TicketZammad = "zammad"
	TicketGLPI   = "glpi"
)

// What a ticket channel does on the all-clear of an incident.
const (
	OnResolveClose = "close"
	OnResolveNote  = "note"
	OnResolveNone  = "none"
)

type TicketConfig struct {
	System string `json:"system"` // zammad | glpi
	// URL is the base URL of the helpdesk, e.g. https://helpdesk.example.org (GLPI: the folder with apirest.php).
	URL string `json:"url"`
	// OnResolve: close | note | none
	OnResolve string `json:"onResolve"`
	// Zammad: the group (by name) and the customer (e-mail address) of new tickets.
	Group    string `json:"group,omitempty"`
	Customer string `json:"customer,omitempty"`
	// GLPI: entity and category of new tickets (0 = the default of the API user).
	EntityID   int `json:"entityId,omitempty"`
	CategoryID int `json:"categoryId,omitempty"`
}

type TicketSecret struct {
	// Token: the Zammad access token.
	Token string `json:"token,omitempty"`
	// GLPI: the user token of the API user and the optional application token (App-Token) of the API client.
	UserToken string `json:"userToken,omitempty"`
	AppToken  string `json:"appToken,omitempty"`
}

func (c TicketConfig) validate() error {
	if c.System != TicketZammad && c.System != TicketGLPI {
		return fieldErr("config.system", "zammad or glpi")
	}
	if err := validHTTPURL("config.url", c.URL, true); err != nil {
		return err
	}
	if c.OnResolve != OnResolveClose && c.OnResolve != OnResolveNote && c.OnResolve != OnResolveNone {
		return fieldErr("config.onResolve", "close, note or none")
	}
	if c.System == TicketZammad {
		if strings.TrimSpace(c.Group) == "" {
			return fieldErr("config.group", "required")
		}
		if !strings.Contains(c.Customer, "@") {
			return fieldErr("config.customer", "e-mail address of the customer")
		}
	}
	if c.EntityID < 0 {
		return fieldErr("config.entityId", "0 or more")
	}
	if c.CategoryID < 0 {
		return fieldErr("config.categoryId", "0 or more")
	}
	return nil
}

func (c TicketConfig) validateSecret(s TicketSecret, requireSecret bool) error {
	if !requireSecret {
		return nil
	}
	if c.System == TicketZammad && s.Token == "" {
		return fieldErr("secret.token", "required")
	}
	if c.System == TicketGLPI && s.UserToken == "" {
		return fieldErr("secret.userToken", "required")
	}
	return nil
}

// TicketRef identifies a ticket: ID is used by the API, Number is shown to people (Zammad: "86001"; GLPI: the ID).
type TicketRef struct {
	ID     string `json:"id"`
	Number string `json:"number"`
}

// TicketTarget identifies the helpdesk a channel points to (system and base URL). A ticket ID is only valid on the
// helpdesk it was opened on: tickets of a channel whose target changed are not touched again.
func TicketTarget(config json.RawMessage) string {
	var c TicketConfig
	_ = json.Unmarshal(config, &c)
	sum := sha256.Sum256([]byte(c.System + "|" + strings.ToLower(strings.TrimRight(strings.TrimSpace(c.URL), "/"))))
	return hex.EncodeToString(sum[:16])
}

// NewTicketReference returns a random reference that goes into a new ticket (Zammad: tag, GLPI: external ID), so a
// ticket whose answer got lost can be found again instead of being opened twice.
func NewTicketReference() string {
	b := make([]byte, 9)
	_, _ = rand.Read(b)
	return "ironwatch-" + hex.EncodeToString(b)
}

// Ticketer talks to a ticket system.
type Ticketer interface {
	// Open creates a ticket from the message (title, body, priority from the severity) with the reference ref.
	Open(ctx context.Context, m Message, ref string) (TicketRef, error)
	// Find looks for the ticket opened with the reference ref (found false: there is none).
	Find(ctx context.Context, ref string) (TicketRef, bool, error)
	// Note adds the message to the ticket; reopen sets a closed ticket to open again first.
	Note(ctx context.Context, id string, m Message, reopen bool) error
	// Close adds the message as the solution and closes the ticket.
	Close(ctx context.Context, id string, m Message) error
}

// BuildTicketer creates the client of a ticket channel from stored config and (decrypted) secret.
func BuildTicketer(config, secret json.RawMessage, o Options) (Ticketer, TicketConfig, error) {
	var c TicketConfig
	var s TicketSecret
	if err := decode(config, &c, secret, &s); err != nil {
		return nil, c, err
	}
	client := o.client()
	// no redirects: the tokens travel in headers that net/http would pass on to another host
	cl := *client
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	h := ticketHTTP{client: &cl, base: strings.TrimRight(c.URL, "/"), secrets: []string{s.Token, s.UserToken, s.AppToken}}
	switch c.System {
	case TicketZammad:
		return &zammad{ticketHTTP: h, cfg: c, token: s.Token}, c, nil
	case TicketGLPI:
		return &glpi{ticketHTTP: h, cfg: c, userToken: s.UserToken, appToken: s.AppToken}, c, nil
	}
	return nil, c, fmt.Errorf("unknown ticket system %q", c.System)
}

// ticketSender is the Sender of a ticket channel: only used by the test button (the alerting package drives tickets
// through Ticketer). A test opens a ticket and closes it again at once.
type ticketSender struct {
	t   Ticketer
	cfg TicketConfig
}

func (s *ticketSender) Send(ctx context.Context, m Message) error {
	if m.Status != StatusTest {
		return fmt.Errorf("ticket: only incidents open tickets")
	}
	ref, err := s.t.Open(ctx, m, NewTicketReference())
	if err != nil {
		return err
	}
	return s.t.Close(ctx, ref.ID, m)
}

// ---------- HTTP ----------

type ticketHTTP struct {
	client  *http.Client
	base    string
	secrets []string // never shown in errors
}

// apiError is a failed request: the HTTP status and, if the helpdesk said why, its short reason.
func (h ticketHTTP) apiError(system string, status int, reason string) error {
	reason = strings.TrimSpace(reason)
	for _, s := range h.secrets {
		if s != "" {
			reason = strings.ReplaceAll(reason, s, "***")
		}
	}
	if utf8.RuneCountInString(reason) > 200 {
		reason = string([]rune(reason)[:200]) + "…"
	}
	if reason == "" {
		return fmt.Errorf("%s: HTTP %d", system, status)
	}
	return fmt.Errorf("%s: HTTP %d: %s", system, status, reason)
}

// do sends a JSON request and decodes a JSON answer into out (if not nil). reason extracts the helpdesk's error
// message from an error answer.
func (h ticketHTTP) do(ctx context.Context, system, method, path string, headers map[string]string, in, out any, reason func([]byte) string) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.base+path, body)
	if err != nil {
		return fmt.Errorf("%s: invalid URL", system)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ironwatch-notify")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return cleanErr(system, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		r := ""
		if reason != nil {
			r = reason(data)
		}
		return h.apiError(system, resp.StatusCode, r)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s: unexpected answer (HTTP %d)", system, resp.StatusCode)
		}
	}
	return nil
}

// idString reads a JSON number or string ID.
func idString(raw json.RawMessage) string {
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// validID guards IDs read from the store before they go into a URL path.
func validID(id string) bool {
	if id == "" {
		return false
	}
	_, err := strconv.ParseUint(id, 10, 64)
	return err == nil
}

func ticketText(m Message) string {
	body := m.Body
	if m.Link != "" {
		body += "\n\n" + m.Link
	}
	return body
}

// ---------- Zammad ----------

type zammad struct {
	ticketHTTP
	cfg   TicketConfig
	token string
}

// zammadPriority maps the severity on Zammad's default priorities (1 low, 2 normal, 3 high).
func zammadPriority(s Severity) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityWarning:
		return 2
	}
	return 1
}

func zammadReason(b []byte) string {
	var r struct {
		Error      string `json:"error"`
		ErrorHuman string `json:"error_human"`
	}
	_ = json.Unmarshal(b, &r)
	if r.ErrorHuman != "" {
		return r.ErrorHuman
	}
	return r.Error
}

func (z *zammad) headers() map[string]string {
	return map[string]string{"Authorization": "Token token=" + z.token}
}

func (z *zammad) article(m Message) map[string]any {
	return map[string]any{"subject": m.Title, "body": ticketText(m), "type": "note", "internal": false, "content_type": "text/plain"}
}

func (z *zammad) Open(ctx context.Context, m Message, ref string) (TicketRef, error) {
	in := map[string]any{
		"title": m.Title, "group": z.cfg.Group, "customer_id": "guess:" + strings.TrimSpace(z.cfg.Customer),
		"priority_id": zammadPriority(m.Severity), "article": z.article(m), "tags": ref,
	}
	var out struct {
		ID     json.RawMessage `json:"id"`
		Number json.RawMessage `json:"number"`
	}
	if err := z.do(ctx, "zammad", http.MethodPost, "/api/v1/tickets", z.headers(), in, &out, zammadReason); err != nil {
		return TicketRef{}, err
	}
	tr := TicketRef{ID: idString(out.ID), Number: idString(out.Number)}
	if !validID(tr.ID) {
		return TicketRef{}, errors.New("zammad: answer without ticket ID")
	}
	if tr.Number == "" {
		tr.Number = tr.ID
	}
	return tr, nil
}

// Find searches the ticket with the reference as tag. Zammad's search covers tags only with Elasticsearch: without
// it nothing is found, and a ticket whose answer got lost is opened a second time. A hit counts only if the ticket
// carries exactly this tag.
func (z *zammad) Find(ctx context.Context, ref string) (TicketRef, bool, error) {
	q := url.Values{"query": {`tags:"` + ref + `"`}, "limit": {"5"}, "expand": {"true"}}
	var raw json.RawMessage
	if err := z.do(ctx, "zammad", http.MethodGet, "/api/v1/tickets/search?"+q.Encode(), z.headers(), nil, &raw, zammadReason); err != nil {
		return TicketRef{}, false, err
	}
	type ticket struct {
		ID     json.RawMessage `json:"id"`
		Number json.RawMessage `json:"number"`
	}
	var list []ticket
	if json.Unmarshal(raw, &list) != nil {
		// without expand: {"tickets": [ids]}
		var ids struct {
			Tickets []json.RawMessage `json:"tickets"`
		}
		_ = json.Unmarshal(raw, &ids)
		for _, id := range ids.Tickets {
			list = append(list, ticket{ID: id})
		}
	}
	for _, t := range list {
		r := TicketRef{ID: idString(t.ID), Number: idString(t.Number)}
		if !validID(r.ID) {
			continue
		}
		var tags struct {
			Tags []string `json:"tags"`
		}
		q := url.Values{"object": {"Ticket"}, "o_id": {r.ID}}
		if err := z.do(ctx, "zammad", http.MethodGet, "/api/v1/tags?"+q.Encode(), z.headers(), nil, &tags, zammadReason); err != nil {
			return TicketRef{}, false, err
		}
		if !slices.Contains(tags.Tags, ref) {
			continue
		}
		if r.Number == "" {
			r.Number = r.ID
		}
		return r, true, nil
	}
	return TicketRef{}, false, nil
}

// state reads the state name of a ticket.
func (z *zammad) state(ctx context.Context, id string) (string, error) {
	var t struct {
		State string `json:"state"`
	}
	err := z.do(ctx, "zammad", http.MethodGet, "/api/v1/tickets/"+id+"?expand=true", z.headers(), nil, &t, zammadReason)
	return t.State, err
}

func (z *zammad) Note(ctx context.Context, id string, m Message, reopen bool) error {
	if !validID(id) {
		return errors.New("zammad: invalid ticket ID")
	}
	if reopen {
		in := map[string]any{"state": "open", "article": z.article(m)}
		return z.do(ctx, "zammad", http.MethodPut, "/api/v1/tickets/"+id, z.headers(), in, nil, zammadReason)
	}
	in := z.article(m)
	in["ticket_id"], _ = strconv.ParseInt(id, 10, 64)
	return z.do(ctx, "zammad", http.MethodPost, "/api/v1/ticket_articles", z.headers(), in, nil, zammadReason)
}

func (z *zammad) Close(ctx context.Context, id string, m Message) error {
	if !validID(id) {
		return errors.New("zammad: invalid ticket ID")
	}
	// closed already (an earlier attempt whose outcome was not stored): done, no second article
	if st, err := z.state(ctx, id); err != nil {
		return err
	} else if st == "closed" {
		return nil
	}
	in := map[string]any{"state": "closed", "article": z.article(m)}
	return z.do(ctx, "zammad", http.MethodPut, "/api/v1/tickets/"+id, z.headers(), in, nil, zammadReason)
}

// ---------- GLPI (legacy REST API, apirest.php) ----------

type glpi struct {
	ticketHTTP
	cfg       TicketConfig
	userToken string
	appToken  string
}

// GLPI ticket states
const (
	glpiAssigned = 2
	glpiSolved   = 5
	glpiClosed   = 6
)

// glpiUrgency maps the severity on GLPI's urgency and priority (2 low, 3 medium, 4 high).
func glpiUrgency(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityWarning:
		return 3
	}
	return 2
}

// glpiReason reads GLPI's error answer ["ERROR_…", "message"].
func glpiReason(b []byte) string {
	var r []string
	if json.Unmarshal(b, &r) == nil && len(r) > 0 {
		return strings.Join(r, ": ")
	}
	return ""
}

// glpiContent turns plain text into the HTML GLPI keeps.
func glpiContent(m Message) string {
	return strings.ReplaceAll(html.EscapeString(ticketText(m)), "\n", "<br>")
}

// session opens an API session and returns the headers for further requests and a function that ends it.
func (g *glpi) session(ctx context.Context) (map[string]string, func(), error) {
	h := map[string]string{"Authorization": "user_token " + g.userToken, "App-Token": g.appToken}
	var out struct {
		SessionToken string `json:"session_token"`
	}
	if err := g.do(ctx, "glpi", http.MethodGet, "/apirest.php/initSession", h, nil, &out, glpiReason); err != nil {
		return nil, nil, err
	}
	if out.SessionToken == "" {
		return nil, nil, errors.New("glpi: no session token")
	}
	g.secrets = append(g.secrets, out.SessionToken)
	sh := map[string]string{"Session-Token": out.SessionToken, "App-Token": g.appToken}
	end := func() {
		kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = g.do(kctx, "glpi", http.MethodGet, "/apirest.php/killSession", sh, nil, nil, nil)
	}
	return sh, end, nil
}

func (g *glpi) Open(ctx context.Context, m Message, ref string) (TicketRef, error) {
	h, end, err := g.session(ctx)
	if err != nil {
		return TicketRef{}, err
	}
	defer end()
	u := glpiUrgency(m.Severity)
	input := map[string]any{"name": m.Title, "content": glpiContent(m), "type": 1, "urgency": u, "impact": 3, "priority": u, "externalid": ref}
	if g.cfg.EntityID > 0 {
		input["entities_id"] = g.cfg.EntityID
	}
	if g.cfg.CategoryID > 0 {
		input["itilcategories_id"] = g.cfg.CategoryID
	}
	var out struct {
		ID json.RawMessage `json:"id"`
	}
	if err := g.do(ctx, "glpi", http.MethodPost, "/apirest.php/Ticket", h, map[string]any{"input": input}, &out, glpiReason); err != nil {
		return TicketRef{}, err
	}
	id := idString(out.ID)
	if !validID(id) || id == "0" {
		return TicketRef{}, errors.New("glpi: answer without ticket ID")
	}
	return TicketRef{ID: id, Number: id}, nil
}

// Find searches the ticket with the reference as external ID.
func (g *glpi) Find(ctx context.Context, ref string) (TicketRef, bool, error) {
	h, end, err := g.session(ctx)
	if err != nil {
		return TicketRef{}, false, err
	}
	defer end()
	q := url.Values{"searchText[externalid]": {ref}, "range": {"0-49"}, "is_deleted": {"0"}}
	var list []struct {
		ID         json.RawMessage `json:"id"`
		ExternalID string          `json:"externalid"`
	}
	if err := g.do(ctx, "glpi", http.MethodGet, "/apirest.php/Ticket?"+q.Encode(), h, nil, &list, glpiReason); err != nil {
		return TicketRef{}, false, err
	}
	for _, t := range list {
		// searchText matches parts: only the exact reference counts
		if id := idString(t.ID); t.ExternalID == ref && validID(id) {
			return TicketRef{ID: id, Number: id}, true, nil
		}
	}
	return TicketRef{}, false, nil
}

func (g *glpi) followup(ctx context.Context, h map[string]string, id string, m Message, kind string) error {
	n, _ := strconv.ParseInt(id, 10, 64)
	in := map[string]any{"input": map[string]any{"itemtype": "Ticket", "items_id": n, "content": glpiContent(m)}}
	return g.do(ctx, "glpi", http.MethodPost, "/apirest.php/Ticket/"+url.PathEscape(id)+"/"+kind, h, in, nil, glpiReason)
}

func (g *glpi) status(ctx context.Context, h map[string]string, id string, status int) error {
	in := map[string]any{"input": map[string]any{"status": status}}
	return g.do(ctx, "glpi", http.MethodPut, "/apirest.php/Ticket/"+url.PathEscape(id), h, in, nil, glpiReason)
}

func (g *glpi) Note(ctx context.Context, id string, m Message, reopen bool) error {
	if !validID(id) {
		return errors.New("glpi: invalid ticket ID")
	}
	h, end, err := g.session(ctx)
	if err != nil {
		return err
	}
	defer end()
	if reopen {
		// a closed ticket takes no follow-ups: reopen first
		if err := g.status(ctx, h, id, glpiAssigned); err != nil {
			return err
		}
	}
	return g.followup(ctx, h, id, m, "ITILFollowup")
}

func (g *glpi) Close(ctx context.Context, id string, m Message) error {
	if !validID(id) {
		return errors.New("glpi: invalid ticket ID")
	}
	h, end, err := g.session(ctx)
	if err != nil {
		return err
	}
	defer end()
	// an earlier attempt may have got that far: closed is done, solved needs no second solution
	var t struct {
		Status int `json:"status"`
	}
	if err := g.do(ctx, "glpi", http.MethodGet, "/apirest.php/Ticket/"+url.PathEscape(id), h, nil, &t, glpiReason); err != nil {
		return err
	}
	if t.Status == glpiClosed {
		return nil
	}
	if t.Status != glpiSolved {
		// the solution sets the ticket to "solved", the status change closes it
		if err := g.followup(ctx, h, id, m, "ITILSolution"); err != nil {
			return err
		}
	}
	return g.status(ctx, h, id, glpiClosed)
}
