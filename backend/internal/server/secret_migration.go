// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"strings"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/vault"
)

// MigrateWebhookURLs moves the URLs of webhook channels stored by versions up to 0.1.20
// from the plain config into the sealed secret (Slack, Teams and Discord put the token
// into the path); the config keeps only the masked URL. It runs at every start and does
// nothing once all channels are converted. The whole conversion is one transaction.
func MigrateWebhookURLs(ctx context.Context, st *store.Store, v *vault.Vault) (int, error) {
	return st.MigrateWebhookURLs(ctx, func(id int64, config json.RawMessage, sealed []byte) (json.RawMessage, []byte, error) {
		secret := map[string]any{}
		if len(sealed) > 0 {
			if err := v.OpenRow(store.TableChannels, id, sealed, &secret); err != nil {
				return nil, nil, err
			}
		}
		var cfg notify.WebhookConfig
		if err := json.Unmarshal(config, &cfg); err != nil {
			return nil, nil, err
		}
		if u, _ := secret["url"].(string); strings.TrimSpace(u) == "" {
			secret["url"] = cfg.URL
		}
		u, _ := secret["url"].(string)
		newConfig, err := json.Marshal(notify.WebhookConfig{URLHint: notify.MaskURL(u)})
		if err != nil {
			return nil, nil, err
		}
		newSecret, err := v.SealRow(store.TableChannels, id, secret)
		return newConfig, newSecret, err
	})
}
