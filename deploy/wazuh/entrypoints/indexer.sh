#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copies the generated certificates and users into the indexer's config directory
# (OpenSearch only reads them from there), then starts the original entrypoint.
set -euo pipefail
S=/run/ironwatch/wazuh-indexer
C=/usr/share/wazuh-indexer/config

mkdir -p "$C/certs"
install -m 0400 "$S/root-ca.pem" "$C/certs/root-ca.pem"
install -m 0400 "$S/indexer.pem" "$C/certs/wazuh.indexer.pem"
install -m 0400 "$S/indexer.key" "$C/certs/wazuh.indexer.key"
install -m 0400 "$S/admin.pem"   "$C/certs/admin.pem"
install -m 0400 "$S/admin.key"   "$C/certs/admin-key.pem"
install -m 0600 "$S/internal_users.yml" "$C/opensearch-security/internal_users.yml"

# Provision the read-only account the core queries with (least privilege, M4): a role that may only read
# the indices the core reads, and a user mapped to it. The bootstrap from internal_users.yml/roles only runs
# once (plugins.security.allow_default_init_securityindex), so this runs on every start via the OpenSearch
# security API – it reaches fresh and already-initialized clusters alike and is idempotent. The admin client
# certificate authenticates (plugins.security.authcz.admin_dn); no password is needed here.
provision_readonly() {
  local base="https://localhost:9200/_plugins/_security/api"
  local curl_opts=(--silent --show-error --cacert "$C/certs/root-ca.pem"
    --cert "$C/certs/admin.pem" --key "$C/certs/admin-key.pem")
  if ! command -v curl >/dev/null 2>&1; then
    echo "indexer.sh: curl not found, cannot provision the read-only user" >&2
    return
  fi
  if [ ! -s "$S/readonly_password_hash" ]; then
    echo "indexer.sh: readonly_password_hash missing, run the init service first" >&2
    return
  fi
  local hash
  hash="$(cat "$S/readonly_password_hash")"

  # Wait until the security API answers. Polling the security config (not just cluster health) also means the
  # security index exists, so on a fresh install we provision only after the one-time bootstrap has run.
  local code
  for _ in $(seq 1 150); do
    code="$(curl "${curl_opts[@]}" -o /dev/null -w '%{http_code}' "$base/internalusers" || true)"
    [ "$code" = "200" ] && break
    sleep 2
  done
  if [ "${code:-}" != "200" ]; then
    echo "indexer.sh: security API did not become ready, skipping read-only user provisioning" >&2
    return
  fi

  # Role: read-only on exactly the indices the core reads (security events, vulnerabilities, OS/package inventory).
  if ! curl "${curl_opts[@]}" -o /dev/null -w '' -X PUT "$base/roles/ironwatch_ro" \
    -H 'Content-Type: application/json' -d '{
      "cluster_permissions": ["cluster_composite_ops_ro"],
      "index_permissions": [{
        "index_patterns": ["wazuh-alerts-*", "wazuh-states-vulnerabilities-*",
          "wazuh-states-inventory-system-*", "wazuh-states-inventory-packages-*"],
        "allowed_actions": ["read"]
      }]
    }'; then
    echo "indexer.sh: could not create role ironwatch_ro" >&2
    return
  fi
  # User (password hash from init) and its mapping to the role.
  curl "${curl_opts[@]}" -o /dev/null -w '' -X PUT "$base/internalusers/ironwatch" \
    -H 'Content-Type: application/json' -d "{\"hash\": \"${hash}\", \"description\": \"Ironwatch core (read-only)\"}" \
    || echo "indexer.sh: could not create user ironwatch" >&2
  curl "${curl_opts[@]}" -o /dev/null -w '' -X PUT "$base/rolesmapping/ironwatch_ro" \
    -H 'Content-Type: application/json' -d '{"users": ["ironwatch"]}' \
    || echo "indexer.sh: could not map user ironwatch to role ironwatch_ro" >&2
  echo "indexer.sh: read-only user ironwatch provisioned"
}

provision_readonly &

exec /entrypoint.sh opensearchwrapper
