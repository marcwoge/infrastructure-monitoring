#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Ironwatch watchdog, served by @URL@
#
#   curl -fsSL @URL@/install/watchdog.sh | sudo IRONWATCH_WATCHDOG_TOKEN=iww_... bash
#
# Install it on a SECOND host – not on the Ironwatch server. It checks Ironwatch at a
# fixed interval and reports an outage itself through the notification channels chosen
# in the web UI (Settings → Watchdog). Runs as Docker container when Docker is present,
# otherwise as systemd service. Connections are outbound only.
set -euo pipefail

URL="@URL@"
ALPINE_VERSION="3.22"
# SHA-256 of the watchdog binaries this Ironwatch serves (filled in when the script is downloaded)
WATCHDOG_SHA256_amd64="@SHA256_AMD64@"
WATCHDOG_SHA256_arm64="@SHA256_ARM64@"
TOKEN="${IRONWATCH_WATCHDOG_TOKEN:-}"

fail() { echo "ERROR: $*" >&2; exit 1; }
if [[ "@PLAIN_HTTP@" == 1 ]]; then
  echo "WARNING: ${URL} uses plain HTTP on a public address - this script, the token, the watchdog and its" >&2
  echo "         configuration (with the credentials of the notification channels) travel unencrypted." >&2
  echo "         Put a TLS proxy in front of Ironwatch (https://)." >&2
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
[[ "$TOKEN" =~ ^iww_[A-Za-z0-9_-]{43}$ ]] || fail "IRONWATCH_WATCHDOG_TOKEN missing or invalid (create one in the web UI)"
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac

DIR=/opt/ironwatch-watchdog
install -d -m 0700 "$DIR" "$DIR/state"
umask 077
printf '%s' "$TOKEN" > "$DIR/token"
if [[ "$ARCH" == amd64 ]]; then WATCHDOG_SHA256="$WATCHDOG_SHA256_amd64"; else WATCHDOG_SHA256="$WATCHDOG_SHA256_arm64"; fi
[[ -n "$WATCHDOG_SHA256" ]] || fail "this Ironwatch does not provide the watchdog for ${ARCH}"
curl -fsSL "${URL}/install/watchdog/${ARCH}" -o "$DIR/ironwatch-watchdog.new" || fail "download of the watchdog failed"
if ! sha256_ok "$DIR/ironwatch-watchdog.new" "$WATCHDOG_SHA256"; then
  rm -f "$DIR/ironwatch-watchdog.new"
  fail "checksum of the downloaded watchdog does not match (expected ${WATCHDOG_SHA256}) - not installed"
fi
chmod 0755 "$DIR/ironwatch-watchdog.new"
mv "$DIR/ironwatch-watchdog.new" "$DIR/ironwatch-watchdog"

if command -v docker >/dev/null 2>&1; then
  docker rm -f ironwatch-watchdog >/dev/null 2>&1 || true
  docker run -d --name ironwatch-watchdog --restart unless-stopped \
    -e IRONWATCH_URL="$URL" -e IRONWATCH_WATCHDOG_HOST="$(hostname -s)" \
    -v "$DIR/ironwatch-watchdog:/ironwatch-watchdog:ro" \
    -v "$DIR/token:/etc/ironwatch/watchdog-token:ro" \
    -v "$DIR/state:/var/lib/ironwatch-watchdog" \
    "alpine:${ALPINE_VERSION}" /ironwatch-watchdog >/dev/null
  echo "==> Watchdog started (Docker container ironwatch-watchdog)."
  echo "    Log: docker logs -f ironwatch-watchdog"
elif command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/ironwatch-watchdog.service <<EOF
[Unit]
Description=Ironwatch watchdog
After=network-online.target
Wants=network-online.target

[Service]
Environment=IRONWATCH_URL=${URL}
Environment=IRONWATCH_WATCHDOG_TOKEN_FILE=%d/token
Environment=IRONWATCH_WATCHDOG_STATE=/var/lib/ironwatch-watchdog/config.json
ExecStart=${DIR}/ironwatch-watchdog
Restart=always
RestartSec=10
# unprivileged: the token is handed over as credential, the cache lives in the state directory
DynamicUser=yes
LoadCredential=token:${DIR}/token
StateDirectory=ironwatch-watchdog
StateDirectoryMode=0700

[Install]
WantedBy=multi-user.target
EOF
  chmod 0755 "$DIR"
  systemctl daemon-reload
  systemctl enable --now ironwatch-watchdog >/dev/null
  systemctl restart ironwatch-watchdog
  echo "==> Watchdog started (systemd service ironwatch-watchdog)."
  echo "    Log: journalctl -u ironwatch-watchdog -f"
else
  fail "neither Docker nor systemd found – start ${DIR}/ironwatch-watchdog yourself (see the documentation)"
fi
echo "    It sends a start message through the chosen channels within a minute."
