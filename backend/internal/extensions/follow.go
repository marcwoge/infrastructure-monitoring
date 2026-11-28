// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Following links (request field "follow"): APIs such as Redfish spread one device over many
// documents that link to each other – /redfish/v1/Systems lists {"@odata.id": "/redfish/v1/Systems/1"},
// whose "Storage" links to a collection of controllers, whose "Drives" link to the drives. The path
// of a resource differs between vendors (Systems/1, Systems/System.Embedded.1, …), so a package
// cannot name it in the URL; it follows the links instead.
//
// A link is only followed to the instance the request went to: it must be an absolute path
// ("/redfish/v1/…"), which is resolved against the request URL, so the scheme, host and port stay
// those of the instance. A device can therefore not send the poll (and its credentials) elsewhere.

const (
	// maxFollowSteps limits the steps of one request.
	maxFollowSteps = 6
	// maxFollowDocs limits the documents one request fetches (cached documents included).
	maxFollowDocs = 200
)

// docCache keeps the JSON documents a poll fetched for follow requests, so requests that walk
// the same links (Systems → system → Storage …) fetch each document once per poll.
type docCache map[string]any

// get returns the JSON document at target; GET answers are cached for the poll.
func (c docCache) get(ctx context.Context, client *http.Client, d *Device, r *Request, v Values, token, target, method, body string) (any, int, error) {
	key := ""
	if method == http.MethodGet && c != nil {
		var auth Auth
		if r.Auth != nil {
			auth = *r.Auth
		}
		// the same document with other credentials or headers is another document
		key = fmt.Sprintf("%+v %v %s %s", auth, r.Headers, r.Insecure, target)
		if doc, ok := c[key]; ok {
			return doc, http.StatusOK, nil
		}
	}
	data, status, err := sendHTTP(ctx, client, d, r, v, token, target, method, body)
	if err == nil {
		err = statusError(status)
	}
	if err != nil {
		return nil, status, err
	}
	var doc any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, status, fmt.Errorf("response is not JSON: %w", err)
	}
	if key != "" {
		c[key] = doc
	}
	return doc, status, nil
}

// runFollow sends the request, follows r.Follow step by step and extracts the metrics from the
// documents of the last step. Each followed document carries the document that linked to it as
// "$parent", and each element of "each" the document it belongs to (labels such as "$parent.Id"
// or "$parent.$parent.Name").
func runFollow(ctx context.Context, client *http.Client, d *Device, r *Request, v Values, token string, docs docCache) ([]Sample, RequestResult) {
	rr := RequestResult{ID: r.ID}
	target := Expand(r.URL, v)
	root, status, err := docs.get(ctx, client, d, r, v, token, target, r.Method, Expand(r.Body, v))
	rr.Status = status
	if err != nil {
		rr.Error = err.Error()
		return nil, rr
	}
	base, _ := url.Parse(target) // valid: the request was sent
	var problems []string
	current := []any{root}
	fetched, truncated := 0, false
	for _, step := range r.Follow {
		var next []any
		seen := map[string]bool{}
		for _, doc := range current {
			for _, link := range odataLinks(doc, step) {
				u, err := instanceLink(base, link)
				if err != nil {
					problems = append(problems, err.Error())
					continue
				}
				if seen[u.String()] {
					continue
				}
				seen[u.String()] = true
				if fetched >= maxFollowDocs {
					truncated = true
					continue
				}
				fetched++
				child, _, err := docs.get(ctx, client, d, r, v, token, u.String(), http.MethodGet, "")
				if err != nil {
					problems = append(problems, u.EscapedPath()+": "+hideURL(err).Error())
					continue
				}
				next = append(next, withParent(child, doc))
			}
		}
		current = next
	}
	if truncated {
		problems = append(problems, fmt.Sprintf("more than %d linked documents – only the first %d were read", maxFollowDocs, maxFollowDocs))
	}
	var samples []Sample
	for _, doc := range current {
		// elements of "each" see the document as "$parent" as well
		s, err := extractTreeWith(r.Metrics, jsonNode{doc}, func(n node) node {
			if j, ok := n.(jsonNode); ok {
				return jsonNode{withParent(j.v, doc)}
			}
			return n
		})
		samples = append(samples, s...)
		if err != nil {
			problems = append(problems, err.Error())
		}
	}
	switch {
	case len(current) == 0 && len(problems) == 0:
		rr.Error = fmt.Sprintf("no linked documents found (follow %s)", strings.Join(r.Follow, " → "))
	case len(samples) == 0 && len(problems) > 0:
		rr.Error = joinProblems(problems)
	case len(problems) > 0:
		rr.Warning = joinProblems(problems)
	}
	return samples, rr
}

// odataLinks returns the links at path: a link is a string or an object with "@odata.id"; the
// path may name one link or a list of links. A missing path gives none (e.g. a chassis without
// power supplies).
func odataLinks(doc any, path string) []string {
	n, ok := (jsonNode{doc}).lookup(path)
	if !ok {
		return nil
	}
	var out []string
	add := func(x any) {
		switch l := x.(type) {
		case string:
			out = append(out, l)
		case map[string]any:
			if s, ok := l["@odata.id"].(string); ok {
				out = append(out, s)
			}
		}
	}
	if list, ok := n.(jsonNode).v.([]any); ok {
		for _, x := range list {
			add(x)
		}
	} else {
		add(n.(jsonNode).v)
	}
	return out
}

// instanceLink resolves a link against the request URL; only absolute paths on the same
// instance are accepted (no scheme, host, user or "//host" – the device chooses the link).
func instanceLink(base *url.URL, link string) (*url.URL, error) {
	bad := fmt.Errorf("link %q is not a path on the instance – not followed", truncate(link, 80))
	if !strings.HasPrefix(link, "/") || strings.HasPrefix(link, "//") || strings.Contains(link, `\`) {
		return nil, bad
	}
	ref, err := url.Parse(link)
	if err != nil || ref.Scheme != "" || ref.Host != "" || ref.User != nil || ref.Opaque != "" {
		return nil, bad
	}
	// "#/PowerSupplies/0" names a part of a document, the document is what is fetched
	ref.Fragment, ref.RawFragment = "", ""
	u := base.ResolveReference(ref)
	if u.Scheme != base.Scheme || u.Host != base.Host {
		return nil, bad
	}
	return u, nil
}

// withParent returns a copy of an object with "$parent" set (other values unchanged).
func withParent(child, parent any) any {
	m, ok := child.(map[string]any)
	if !ok {
		return child
	}
	out := make(map[string]any, len(m)+1)
	for k, val := range m {
		out[k] = val
	}
	out["$parent"] = parent
	return out
}

// joinProblems lists distinct problems, at most five.
func joinProblems(problems []string) string {
	seen := map[string]bool{}
	var out []string
	for _, p := range problems {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > 5 {
		return strings.Join(out[:5], "; ") + fmt.Sprintf("; … (%d more)", len(out)-5)
	}
	return strings.Join(out, "; ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
