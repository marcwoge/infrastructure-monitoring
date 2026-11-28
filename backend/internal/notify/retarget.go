// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package notify

import (
	"encoding/json"
	"strconv"
	"strings"
)

// SecretRetargeted reports whether an update would send a kept (stored, not re-entered)
// secret to a new destination: with a stolen admin session the channel could otherwise be
// pointed at a server of the attacker, which then receives the stored password or token.
// It returns the field whose secret has to be entered again, or "".
//
// stored is the decrypted stored secret, incoming the secret of the request (empty
// fields = keep the stored value).
func SecretRetargeted(typ string, oldConfig, newConfig, stored, incoming json.RawMessage) string {
	kept := func(key string) bool { return jsonField(stored, key) != "" && jsonField(incoming, key) == "" }
	changed := func(keys ...string) bool {
		for _, k := range keys {
			if !strings.EqualFold(jsonField(oldConfig, k), jsonField(newConfig, k)) {
				return true
			}
		}
		return false
	}
	switch typ {
	case TypeEmail:
		// security: switching to "none" would send the password unencrypted
		if kept("password") && changed("host", "port", "security") {
			return "secret.password"
		}
	case TypeNtfy:
		// the bundled server ("") uses its own token, never the stored one
		if kept("token") && jsonField(newConfig, "serverUrl") != "" && changed("serverUrl") {
			return "secret.token"
		}
	case TypeTicket:
		// a new helpdesk URL or system would receive the stored tokens
		for _, k := range []string{"token", "userToken", "appToken"} {
			if kept(k) && changed("url", "system") {
				return "secret." + k
			}
		}
	case TypeWebhook:
		oldURL := jsonField(stored, "url")
		if oldURL == "" {
			oldURL = jsonField(oldConfig, "url")
		}
		if newURL := jsonField(incoming, "url"); kept("authorization") && newURL != "" && newURL != oldURL {
			return "secret.authorization"
		}
	}
	return ""
}

// jsonField returns a top-level string or number of a JSON object ("" if missing).
func jsonField(raw json.RawMessage, key string) string {
	var m map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}
