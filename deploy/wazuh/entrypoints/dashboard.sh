#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Hands the generated credentials to the Wazuh dashboard, then starts the original entrypoint.
set -euo pipefail
S=/run/ironwatch/wazuh-dashboard

export INDEXER_PASSWORD="$(cat "$S/indexer_password")"
export DASHBOARD_PASSWORD="$(cat "$S/dashboard_password")"
export API_PASSWORD="$(cat "$S/api_password")"

# Configuration: the shipped file, plus a path prefix when the dashboard runs behind a reverse proxy
# under a path such as https://example.com/wazuh/ (WAZUH_DASHBOARD_BASE_PATH in deploy/.env).
CONF=/usr/share/wazuh-dashboard/config/opensearch_dashboards.yml
cp /ironwatch/opensearch_dashboards.yml "$CONF"
if [ -n "${IRONWATCH_BASE_PATH:-}" ]; then
  if ! [[ "$IRONWATCH_BASE_PATH" =~ ^(/[A-Za-z0-9._~-]+)+$ ]]; then
    echo "WAZUH_DASHBOARD_BASE_PATH must look like /wazuh (no trailing slash)" >&2
    exit 1
  fi
  printf '\nserver.basePath: "%s"\nserver.rewriteBasePath: true\n' "$IRONWATCH_BASE_PATH" >> "$CONF"
fi

exec /entrypoint.sh
