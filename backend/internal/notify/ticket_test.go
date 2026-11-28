// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeZammad imitates the parts of the Zammad REST API used by the ticket channel.
type fakeZammad struct {
	mu       sync.Mutex
	tickets  map[string]map[string]any // by id: the create request plus "state"
	articles map[string][]map[string]any
	fail     int // answer the next requests with 422
}

func newFakeZammad(t *testing.T) (*fakeZammad, *httptest.Server) {
	z := &fakeZammad{tickets: map[string]map[string]any{}, articles: map[string][]map[string]any{}}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		z.mu.Lock()
		defer z.mu.Unlock()
		if r.Header.Get("Authorization") != "Token token=zammad-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"authentication failed"}`))
			return
		}
		if z.fail > 0 {
			z.fail--
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":"No such group 'zammad-secret'"}`))
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tickets":
			id := json.Number("1" + string(rune('0'+len(z.tickets))))
			in["state"] = "new"
			z.tickets[string(id)] = in
			z.articles[string(id)] = append(z.articles[string(id)], in["article"].(map[string]any))
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "number": "860" + string(id)})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/ticket_articles":
			id := jsonString(in["ticket_id"])
			if z.tickets[id] == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			z.articles[id] = append(z.articles[id], in)
			_, _ = w.Write([]byte(`{"id":1}`))
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v1/tickets/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/tickets/")
			if z.tickets[id] == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			z.tickets[id]["state"] = in["state"]
			if a, ok := in["article"].(map[string]any); ok {
				z.articles[id] = append(z.articles[id], a)
			}
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tickets/search":
			// like a full-text search: also tickets whose tag only resembles the query
			q := strings.TrimSuffix(strings.TrimPrefix(r.URL.Query().Get("query"), `tags:"`), `"`)
			var out []map[string]any
			for id, tk := range z.tickets {
				if strings.HasPrefix(jsonString(tk["tags"]), q) {
					out = append(out, map[string]any{"id": json.Number(id), "number": "860" + id})
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tags":
			tk := z.tickets[r.URL.Query().Get("o_id")]
			if tk == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tags": []string{jsonString(tk["tags"])}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/tickets/"):
			tk := z.tickets[strings.TrimPrefix(r.URL.Path, "/api/v1/tickets/")]
			if tk == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"state": tk["state"]})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	return z, ts
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return strings.Trim(string(b), `"`)
}

func zammadChannel(t *testing.T, url string) Ticketer {
	t.Helper()
	cfg := TicketConfig{System: TicketZammad, URL: url + "/", OnResolve: OnResolveClose, Group: "Monitoring", Customer: "ops@example.org"}
	c, _ := json.Marshal(cfg)
	s, _ := json.Marshal(TicketSecret{Token: "zammad-secret"})
	if err := Validate(TypeTicket, c, s, true); err != nil {
		t.Fatal(err)
	}
	tk, _, err := BuildTicketer(c, s, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return tk
}

func TestZammadTicket(t *testing.T) {
	z, ts := newFakeZammad(t)
	tk := zammadChannel(t, ts.URL)
	ctx := context.Background()

	ref, err := tk.Open(ctx, Message{Status: StatusFiring, Severity: SeverityCritical, Title: "[CRITICAL] srv-a down", Body: "srv-a is down", Link: "https://iw.example.org/alerts"}, "ironwatch-ref1")
	if err != nil {
		t.Fatal(err)
	}
	if ref.ID != "10" || ref.Number != "86010" {
		t.Fatalf("ref: %+v", ref)
	}
	tick := z.tickets["10"]
	if tick["title"] != "[CRITICAL] srv-a down" || tick["group"] != "Monitoring" || tick["customer_id"] != "guess:ops@example.org" || tick["priority_id"] != 3.0 {
		t.Fatalf("ticket: %+v", tick)
	}
	if body := z.articles["10"][0]["body"]; body != "srv-a is down\n\nhttps://iw.example.org/alerts" {
		t.Fatalf("article: %q", body)
	}
	// the reference finds the ticket again (an answer that got lost)
	if found, ok, err := tk.Find(ctx, "ironwatch-ref1"); err != nil || !ok || found != ref {
		t.Fatalf("find: %+v %v %v", found, ok, err)
	}
	if _, ok, err := tk.Find(ctx, "ironwatch-other"); err != nil || ok {
		t.Fatalf("found a ticket of another reference: %v %v", ok, err)
	}
	// a search hit counts only with exactly this tag
	if _, ok, err := tk.Find(ctx, "ironwatch-ref"); err != nil || ok {
		t.Fatalf("took a search hit without the tag: %v %v", ok, err)
	}

	if err := tk.Note(ctx, ref.ID, Message{Title: "update", Body: "one more"}, false); err != nil {
		t.Fatal(err)
	}
	if err := tk.Close(ctx, ref.ID, Message{Title: "resolved", Body: "all clear"}); err != nil {
		t.Fatal(err)
	}
	if z.tickets["10"]["state"] != "closed" || len(z.articles["10"]) != 3 || z.articles["10"][2]["body"] != "all clear" {
		t.Fatalf("closed: %+v %+v", z.tickets["10"], z.articles["10"])
	}
	// closing again (an attempt whose outcome was not stored) adds nothing
	if err := tk.Close(ctx, ref.ID, Message{Title: "resolved", Body: "all clear"}); err != nil || len(z.articles["10"]) != 3 {
		t.Fatalf("closed twice: %v %+v", err, z.articles["10"])
	}
	if err := tk.Note(ctx, ref.ID, Message{Title: "again", Body: "back"}, true); err != nil {
		t.Fatal(err)
	}
	if z.tickets["10"]["state"] != "open" {
		t.Fatalf("not reopened: %+v", z.tickets["10"])
	}

	// the reason of the helpdesk is shown, a secret in it is not
	z.fail = 1
	_, err = tk.Open(ctx, Message{Severity: SeverityInfo, Title: "x"}, "ironwatch-ref2")
	if err == nil || !strings.Contains(err.Error(), "HTTP 422") || !strings.Contains(err.Error(), "No such group") || strings.Contains(err.Error(), "zammad-secret") {
		t.Fatalf("error: %v", err)
	}
	// an ID from elsewhere never reaches the URL
	if err := tk.Note(ctx, "../users", Message{}, false); err == nil {
		t.Fatal("accepted an invalid ticket ID")
	}
}

func TestTicketNoRedirects(t *testing.T) {
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization") != "" || r.Header.Get("App-Token") != ""
	}))
	defer target.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer ts.Close()
	_, err := zammadChannel(t, ts.URL).Open(context.Background(), Message{Title: "x"}, "ironwatch-ref")
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") || leaked {
		t.Fatalf("followed a redirect: %v leaked=%v", err, leaked)
	}
}

// fakeGLPI imitates the legacy REST API of GLPI (apirest.php).
type fakeGLPI struct {
	mu        sync.Mutex
	sessions  int // open sessions
	tickets   map[string]map[string]any
	followups map[string][]string
	solutions map[string][]string
}

func newFakeGLPI(t *testing.T) (*fakeGLPI, *httptest.Server) {
	g := &fakeGLPI{tickets: map[string]map[string]any{}, followups: map[string][]string{}, solutions: map[string][]string{}}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if r.Header.Get("App-Token") != "app-secret" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`["ERROR_WRONG_APP_TOKEN_PARAMETER","missing parameter app_token"]`))
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/glpi/apirest.php")
		if p == "/initSession" {
			if r.Header.Get("Authorization") != "user_token user-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`["ERROR_GLPI_LOGIN_USER_TOKEN","parameter user_token seems invalid"]`))
				return
			}
			g.sessions++
			_, _ = w.Write([]byte(`{"session_token":"sess-1"}`))
			return
		}
		if r.Header.Get("Session-Token") != "sess-1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`["ERROR_SESSION_TOKEN_INVALID","session_token seems invalid"]`))
			return
		}
		var in struct {
			Input map[string]any `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		parts := strings.Split(strings.Trim(p, "/"), "/")
		switch {
		case p == "/killSession":
			g.sessions--
		case r.Method == http.MethodGet && p == "/Ticket":
			// searchText matches parts of the value
			want := r.URL.Query().Get("searchText[externalid]")
			out := []map[string]any{}
			for id, tk := range g.tickets {
				if ext, _ := tk["externalid"].(string); want != "" && strings.Contains(ext, want) {
					out = append(out, map[string]any{"id": json.Number(id), "externalid": ext})
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodPost && p == "/Ticket":
			id := string(rune('1' + len(g.tickets)))
			in.Input["status"] = 1.0
			g.tickets[id] = in.Input
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":` + id + `,"message":""}`))
		case r.Method == http.MethodPost && len(parts) == 3 && parts[0] == "Ticket":
			if g.tickets[parts[1]] == nil || g.tickets[parts[1]]["status"] == 6.0 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`["ERROR_GLPI_ADD","You don't have permission to perform this action."]`))
				return
			}
			content, _ := in.Input["content"].(string)
			if parts[2] == "ITILSolution" {
				g.solutions[parts[1]] = append(g.solutions[parts[1]], content)
				g.tickets[parts[1]]["status"] = 5.0
			} else {
				g.followups[parts[1]] = append(g.followups[parts[1]], content)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1}`))
		case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "Ticket":
			if g.tickets[parts[1]] == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": json.Number(parts[1]), "status": g.tickets[parts[1]]["status"]})
		case r.Method == http.MethodPut && len(parts) == 2 && parts[0] == "Ticket":
			g.tickets[parts[1]]["status"] = in.Input["status"]
			_, _ = w.Write([]byte(`[{"` + parts[1] + `":true,"message":""}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	return g, ts
}

func glpiChannel(t *testing.T, url string, sec TicketSecret) Ticketer {
	t.Helper()
	c, _ := json.Marshal(TicketConfig{System: TicketGLPI, URL: url + "/glpi", OnResolve: OnResolveClose, EntityID: 3})
	s, _ := json.Marshal(sec)
	tk, _, err := BuildTicketer(c, s, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return tk
}

func TestGLPITicket(t *testing.T) {
	g, ts := newFakeGLPI(t)
	tk := glpiChannel(t, ts.URL, TicketSecret{UserToken: "user-secret", AppToken: "app-secret"})
	ctx := context.Background()

	ref, err := tk.Open(ctx, Message{Severity: SeverityWarning, Title: "[WARNING] disk", Body: "Disk /var <full>\nsecond line"}, "ironwatch-ref1")
	if err != nil {
		t.Fatal(err)
	}
	if ref.ID != "1" || ref.Number != "1" {
		t.Fatalf("ref: %+v", ref)
	}
	tick := g.tickets["1"]
	if tick["name"] != "[WARNING] disk" || tick["content"] != "Disk /var &lt;full&gt;<br>second line" || tick["urgency"] != 3.0 || tick["entities_id"] != 3.0 || tick["type"] != 1.0 {
		t.Fatalf("ticket: %+v", tick)
	}
	if tick["externalid"] != "ironwatch-ref1" {
		t.Fatalf("reference missing: %+v", tick)
	}
	if found, ok, err := tk.Find(ctx, "ironwatch-ref1"); err != nil || !ok || found.ID != "1" {
		t.Fatalf("find: %+v %v %v", found, ok, err)
	}
	// only the exact reference counts, not one that contains it
	if _, ok, err := tk.Find(ctx, "ironwatch-ref"); err != nil || ok {
		t.Fatalf("found a ticket of another reference: %v %v", ok, err)
	}
	if err := tk.Note(ctx, ref.ID, Message{Body: "more"}, false); err != nil {
		t.Fatal(err)
	}
	if err := tk.Close(ctx, ref.ID, Message{Body: "resolved"}); err != nil {
		t.Fatal(err)
	}
	if g.tickets["1"]["status"] != 6.0 || len(g.followups["1"]) != 1 || len(g.solutions["1"]) != 1 {
		t.Fatalf("closed: %+v %v %v", g.tickets["1"], g.followups, g.solutions)
	}
	// closing again is done without a second solution (GLPI would refuse it)
	if err := tk.Close(ctx, ref.ID, Message{Body: "resolved"}); err != nil || len(g.solutions["1"]) != 1 {
		t.Fatalf("closed twice: %v %v", err, g.solutions)
	}
	// solved but not closed (the status change failed before): only the status is set
	g.tickets["1"]["status"] = 5.0
	if err := tk.Close(ctx, ref.ID, Message{Body: "resolved"}); err != nil || len(g.solutions["1"]) != 1 || g.tickets["1"]["status"] != 6.0 {
		t.Fatalf("solved ticket: %v %v %+v", err, g.solutions, g.tickets["1"])
	}
	// a closed ticket takes a follow-up only after it is reopened
	if err := tk.Note(ctx, ref.ID, Message{Body: "again"}, true); err != nil {
		t.Fatal(err)
	}
	if g.tickets["1"]["status"] != 2.0 || len(g.followups["1"]) != 2 {
		t.Fatalf("reopened: %+v", g.tickets["1"])
	}
	if g.sessions != 0 {
		t.Fatalf("%d sessions left open", g.sessions)
	}

	// a wrong user token: GLPI's reason, not the token
	_, err = glpiChannel(t, ts.URL, TicketSecret{UserToken: "wrong-token", AppToken: "app-secret"}).Open(ctx, Message{Title: "x"}, "ironwatch-x")
	if err == nil || !strings.Contains(err.Error(), "ERROR_GLPI_LOGIN_USER_TOKEN") || strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("error: %v", err)
	}
}

func TestTicketTestMessage(t *testing.T) {
	z, ts := newFakeZammad(t)
	c, _ := json.Marshal(TicketConfig{System: TicketZammad, URL: ts.URL, OnResolve: OnResolveNote, Group: "Monitoring", Customer: "ops@example.org"})
	s, _ := json.Marshal(TicketSecret{Token: "zammad-secret"})
	sender, err := Build(TypeTicket, c, s, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(context.Background(), Message{Status: StatusTest, Severity: SeverityInfo, Title: "Test", Body: "test"}); err != nil {
		t.Fatal(err)
	}
	if len(z.tickets) != 1 || z.tickets["10"]["state"] != "closed" {
		t.Fatalf("test ticket not opened and closed: %+v", z.tickets)
	}
	if err := sender.Send(context.Background(), Message{Status: StatusFiring}); err == nil {
		t.Fatal("a ticket channel sent a single alert")
	}
}

func TestTicketValidate(t *testing.T) {
	ok := TicketConfig{System: TicketZammad, URL: "https://helpdesk.example.org", OnResolve: OnResolveClose, Group: "Users", Customer: "ops@example.org"}
	for _, c := range []struct {
		name   string
		mod    func(*TicketConfig)
		secret TicketSecret
		field  string
	}{
		{"valid", func(*TicketConfig) {}, TicketSecret{Token: "x"}, ""},
		{"system", func(c *TicketConfig) { c.System = "jira" }, TicketSecret{Token: "x"}, "config.system"},
		{"url", func(c *TicketConfig) { c.URL = "ftp://x" }, TicketSecret{Token: "x"}, "config.url"},
		{"on resolve", func(c *TicketConfig) { c.OnResolve = "" }, TicketSecret{Token: "x"}, "config.onResolve"},
		{"group", func(c *TicketConfig) { c.Group = " " }, TicketSecret{Token: "x"}, "config.group"},
		{"customer", func(c *TicketConfig) { c.Customer = "ops" }, TicketSecret{Token: "x"}, "config.customer"},
		{"token", func(*TicketConfig) {}, TicketSecret{}, "secret.token"},
		{"glpi user token", func(c *TicketConfig) { c.System, c.Group, c.Customer = TicketGLPI, "", "" }, TicketSecret{AppToken: "x"}, "secret.userToken"},
		{"glpi entity", func(c *TicketConfig) { c.System, c.EntityID = TicketGLPI, -1 }, TicketSecret{UserToken: "x"}, "config.entityId"},
	} {
		cfg := ok
		c.mod(&cfg)
		cj, _ := json.Marshal(cfg)
		sj, _ := json.Marshal(c.secret)
		err := Validate(TypeTicket, cj, sj, true)
		var fe *FieldError
		if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &fe) || fe.Field != c.field) {
			t.Errorf("%s: %v, want %q", c.name, err, c.field)
		}
	}

	// a new helpdesk URL with the stored token: the token has to be entered again
	old, _ := json.Marshal(ok)
	moved := ok
	moved.URL = "https://evil.example.net"
	nw, _ := json.Marshal(moved)
	if f := SecretRetargeted(TypeTicket, old, nw, json.RawMessage(`{"token":"x"}`), json.RawMessage(`{}`)); f != "secret.token" {
		t.Fatalf("retarget: %q", f)
	}
	if f := SecretRetargeted(TypeTicket, old, old, json.RawMessage(`{"token":"x"}`), json.RawMessage(`{}`)); f != "" {
		t.Fatalf("unchanged: %q", f)
	}

	// Zammad -> GLPI: the Zammad token is dropped, GLPI needs its own tokens
	g := TicketConfig{System: TicketGLPI, URL: "https://helpdesk.example.net/glpi", OnResolve: OnResolveClose}
	gj, _ := json.Marshal(g)
	stored := TicketSecretForSystem(old, gj, json.RawMessage(`{"token":"x"}`))
	if stored != nil {
		t.Fatalf("old tokens kept: %s", stored)
	}
	if f := SecretRetargeted(TypeTicket, old, gj, stored, json.RawMessage(`{"userToken":"u"}`)); f != "" {
		t.Fatalf("system switch with new tokens refused: %q", f)
	}
	var fe *FieldError
	if err := Validate(TypeTicket, gj, stored, true); !errors.As(err, &fe) || fe.Field != "secret.userToken" {
		t.Fatalf("GLPI without user token: %v", err)
	}
	if TicketSecretForSystem(old, nw, json.RawMessage(`{"token":"x"}`)) == nil {
		t.Fatal("dropped the tokens without a system switch")
	}
	// the target of a ticket follows system and URL, not the spelling of the URL
	if TicketTarget(old) != TicketTarget(json.RawMessage(`{"system":"zammad","url":"https://HELPDESK.example.org/"}`)) || TicketTarget(old) == TicketTarget(nw) || TicketTarget(old) == TicketTarget(gj) {
		t.Fatal("ticket target")
	}
}
