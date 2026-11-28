#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Ironwatch site collector (Docker), served by @URL@
#
#   curl -fsSL @URL@/install/collector.sh | sudo IRONWATCH_TOKEN=iw_... IRONWATCH_SITE=hq bash
#
# Needs a site collector token (Settings → Tenants). Runs on any Linux host with Docker at a site.
# It polls network devices (SNMP), receives syslog (port 514 UDP/TCP), runs website/port checks and polls devices of
# extension packages (e.g. a FRITZ!Box) in this network; what it does is configured in
# the web UI (Settings → Devices & checks, Settings → Extensions). Connections are outbound only.
# Optional: IRONWATCH_COLLECTOR_NAME (default: collector-<hostname>), IRONWATCH_SYSLOG_PORT (514).
set -euo pipefail

URL="@URL@"
ALLOY_VERSION="@ALLOY_VERSION@"
ALPINE_VERSION="3.22"
# SHA-256 of the runner binaries this Ironwatch serves (filled in when the script is downloaded)
RUNNER_SHA256_amd64="@SHA256_AMD64@"
RUNNER_SHA256_arm64="@SHA256_ARM64@"

TOKEN="${IRONWATCH_TOKEN:-}"
SITE="${IRONWATCH_SITE:-}"
NAME="${IRONWATCH_COLLECTOR_NAME:-collector-$(hostname -s)}"
SYSLOG_PORT="${IRONWATCH_SYSLOG_PORT:-514}"

fail() { echo "ERROR: $*" >&2; exit 1; }
if [[ "@PLAIN_HTTP@" == 1 ]]; then
  echo "WARNING: ${URL} uses plain HTTP on a public address - this script, the token and the runner travel" >&2
  echo "         unencrypted and can be read or altered on the way. Put a TLS proxy in front of Ironwatch (https://)." >&2
fi
# sha256_ok FILE SUM: the file has the expected SHA-256 (no sum: not ok)
sha256_ok() {
  local got
  [[ "$2" =~ ^[0-9a-f]{64}$ ]] || return 1
  if command -v sha256sum >/dev/null; then got=$(sha256sum "$1" | cut -d' ' -f1)
  else got=$(openssl dgst -sha256 -r "$1" | cut -d' ' -f1); fi
  [[ "$got" == "$2" ]]
}
[[ $EUID -eq 0 ]] || fail "please run as root (sudo)"
[[ "$TOKEN" =~ ^iw_[0-9a-f]{48}$ ]] || fail "IRONWATCH_TOKEN missing or invalid (create one in the web UI)"
[[ -z "$SITE" || "$SITE" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || fail "IRONWATCH_SITE may contain A-Z a-z 0-9 . _ -"
[[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || fail "invalid collector name: $NAME"
command -v docker >/dev/null || fail "Docker is required (https://docs.docker.com/engine/install/)"

DIR=/opt/ironwatch-collector
install -d -m 0700 "$DIR" "$DIR/module" "$DIR/key"
umask 077
printf '%s' "$TOKEN" > "$DIR/token"
printf '%s' "${URL}/agent/module?role=collector&site=${SITE}&id=${NAME}" > "$DIR/module-url"
# The configuration (an Alloy module) is fetched every minute and kept on disk: the collector starts and
# keeps running with the last module while Ironwatch is unreachable. Runs with curl (host) and busybox wget.
cat > "$DIR/update-module" <<'EOF'
#!/bin/sh
# Ironwatch site collector: fetch the configuration. On any error the last module stays in place.
set -u
dir="${1:-/etc/ironwatch}"
out="$dir/module/module.alloy"
tmp="$out.new"
url="$(cat "$dir/module-url")"
auth="Authorization: Bearer $(cat "$dir/token")"
# Agent key (since Ironwatch 0.1.17): issued on the first fetch, it binds the collector name to this
# installation - other systems with the same token cannot fetch this configuration. The runner sends it too.
keyf="$dir/key/agent-key"
key="$(cat "$keyf" 2>/dev/null)"
[ -n "$key" ] || key=new
hdr="$out.headers"
if command -v curl >/dev/null; then
  curl -fsS --max-time 30 -H "$auth" -H "X-Ironwatch-Agent-Key: $key" -D "$hdr" -o "$tmp" "$url"
else
  wget -q -S -T 30 --header "$auth" --header "X-Ironwatch-Agent-Key: $key" -O "$tmp" "$url" 2>"$hdr"
fi
ok=$?
k=$(tr -d '\r' < "$hdr" 2>/dev/null | sed -n 's/^ *[Xx]-[Ii]ronwatch-[Aa]gent-[Kk]ey: *//p' | tail -n 1)
if grep -qE '^ *HTTP/[0-9.]+ 403' "$hdr" 2>/dev/null; then
  echo "Ironwatch refused this collector (HTTP 403) - wrong token type, or the name belongs to another installation (Settings -> Agents)" >&2
fi
rm -f "$hdr"
if printf '%s' "$k" | grep -qE '^ik_[0-9a-f]{48}$'; then
  printf '%s' "$k" > "$keyf.new" && chmod 0600 "$keyf.new" && mv -f "$keyf.new" "$keyf"
fi
if [ $ok -eq 0 ] && grep -q '^declare "agent"' "$tmp"; then
  chmod 0644 "$tmp"
  if cmp -s "$tmp" "$out"; then rm -f "$tmp"; else mv -f "$tmp" "$out"; fi
else
  rm -f "$tmp"
  echo "Ironwatch not reachable – the collector keeps running with its last configuration" >&2
fi
[ -s "$out" ]
EOF
chmod 0755 "$DIR/update-module"
cat > "$DIR/config.alloy" <<'EOF'
// Ironwatch site collector – the configuration is managed centrally in the Ironwatch web UI and fetched by
// the container ironwatch-collector-config; Alloy loads the last fetched version, also while Ironwatch is unreachable.
import.file "ironwatch" {
  filename       = "/etc/ironwatch/module/module.alloy"
  detector       = "poll"
  poll_frequency = "15s"
}

ironwatch.agent "main" { }
EOF
chmod 0644 "$DIR/config.alloy"
"$DIR/update-module" "$DIR" || fail "could not fetch the collector configuration from ${URL}"

docker rm -f ironwatch-collector-config >/dev/null 2>&1 || true
docker run -d --name ironwatch-collector-config --restart unless-stopped --network host \
  -v "$DIR:/etc/ironwatch" \
  "alpine:${ALPINE_VERSION}" sh -c 'while :; do sleep 60; /etc/ironwatch/update-module; done' >/dev/null

docker rm -f ironwatch-collector >/dev/null 2>&1 || true
docker run -d --name ironwatch-collector --restart unless-stopped \
  -p "${SYSLOG_PORT}:1514/udp" -p "${SYSLOG_PORT}:1514/tcp" \
  -v "$DIR/config.alloy:/etc/alloy/config.alloy:ro" \
  -v "$DIR/module:/etc/ironwatch/module:ro" \
  -v ironwatch-collector-data:/var/lib/alloy/data \
  "grafana/alloy:v${ALLOY_VERSION}" \
  run --server.http.listen-addr=0.0.0.0:12345 --storage.path=/var/lib/alloy/data /etc/alloy/config.alloy >/dev/null

# Runner for extension packages: polls devices in this network with the same engine as
# the Ironwatch server. Host network, so local names (e.g. fritz.box) and LAN addresses work.
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) ARCH="" ;;
esac
case "$ARCH" in
  amd64) RUNNER_SHA256="$RUNNER_SHA256_amd64" ;;
  arm64) RUNNER_SHA256="$RUNNER_SHA256_arm64" ;;
  *) RUNNER_SHA256="" ;;
esac
if [[ -n "$RUNNER_SHA256" ]] && curl -fsSL "${URL}/install/runner/${ARCH}" -o "$DIR/ironwatch-runner.new"; then
  if ! sha256_ok "$DIR/ironwatch-runner.new" "$RUNNER_SHA256"; then
    rm -f "$DIR/ironwatch-runner.new"
    fail "checksum of the downloaded runner does not match (expected ${RUNNER_SHA256}) - not installed"
  fi
  chmod 0755 "$DIR/ironwatch-runner.new"
  mv "$DIR/ironwatch-runner.new" "$DIR/ironwatch-runner"
  docker rm -f ironwatch-runner >/dev/null 2>&1 || true
  docker run -d --name ironwatch-runner --restart unless-stopped --network host \
    -e IRONWATCH_URL="$URL" -e IRONWATCH_COLLECTOR_NAME="$NAME" \
    -v "$DIR/ironwatch-runner:/ironwatch-runner:ro" \
    -v "$DIR/token:/etc/ironwatch/token:ro" \
    -v "$DIR/key:/etc/ironwatch/key:ro" \
    "alpine:${ALPINE_VERSION}" /ironwatch-runner >/dev/null
else
  echo "WARNING: extension runner not installed (unsupported architecture or not available)" >&2
fi

echo "==> Collector '${NAME}' started; it appears in Ironwatch within about a minute."
echo "    Point device syslog to this host, port ${SYSLOG_PORT} (UDP or TCP)."
