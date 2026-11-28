#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Hands the generated credentials to the Wazuh manager, then starts the original entrypoint.
set -euo pipefail
S=/run/ironwatch/wazuh-manager

export INDEXER_PASSWORD="$(cat "$S/indexer_password")"
export API_PASSWORD="$(cat "$S/api_password")"
export SSL_CERTIFICATE_AUTHORITIES="$S/root-ca.pem"
export SSL_CERTIFICATE="$S/filebeat.pem"
export SSL_KEY="$S/filebeat.key"

# Agent enrollment password (<use_password>yes</use_password> in ossec.conf). The image's init script copies
# /wazuh-config-mount into /var/ossec on every start, so the file ends up as /var/ossec/etc/authd.pass.
install -D -m 0640 -o root -g wazuh "$S/authd_pass" /wazuh-config-mount/etc/authd.pass

# Server certificate of the manager API (port 55000), signed by the stack CA (CN/SAN wazuh.manager). Without
# it the API would present its own self-signed certificate, which the core cannot verify – that is why the
# core used to be run with IRONWATCH_WAZUH_INSECURE_TLS. Placed via /wazuh-config-mount like authd.pass above,
# so it lands in /var/ossec/api/configuration/ssl/server.{crt,key} before the API starts.
install -D -m 0640 -o root -g wazuh "$S/api.pem" /wazuh-config-mount/api/configuration/ssl/server.crt
install -D -m 0640 -o root -g wazuh "$S/api.key" /wazuh-config-mount/api/configuration/ssl/server.key

# Workaround for the image's init script (/etc/cont-init.d/0-wazuh-init): it fills empty volumes from
# /var/ossec/data_tmp, which it deletes after the first start. When the same container is restarted
# (host reboot, docker restart), a volume that is legitimately empty – var/multigroups normally is –
# makes the copy fail and the script exits before it applies our ossec.conf and the permissions.
# Empty source folders let it copy nothing and carry on.
W=/var/ossec
if [ ! -d "$W/data_tmp" ]; then
  for d in "$W/var/multigroups" "$W/integrations" "$W/active-response/bin" "$W/agentless" "$W/wodles" \
    "$W/queue" "$W/logs" "$W/etc" "$W/api/configuration"; do
    if [ -d "$d" ] && ! find "$d" -mindepth 1 -print -quit | grep -q .; then
      mkdir -p "$W/data_tmp/permanent$d"
    fi
  done
fi

exec /init
