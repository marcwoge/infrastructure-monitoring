#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Starts a throw-away OpenLDAP server for TestLDAP (backend/internal/server/ldap_api_test.go):
# own short-lived CA + server certificate for ldap.example.org (StartTLS on 389, ldaps on 636),
# memberof overlay, entries from backend/internal/server/testdata/ldap-seed.ldif.
#
#   scripts/ci/ldap-test-server.sh <work-dir> [docker network]
#
# Writes <work-dir>/ca.crt and <work-dir>/admin-password and prints the variables for the test.
# Without a network the ports are published on 127.0.0.1 (add "127.0.0.1 ldap.example.org" to /etc/hosts).
set -euo pipefail
work=$(mkdir -p "$1" && cd "$1" && pwd)
network=${2:-}
root=$(cd "$(dirname "$0")/../.." && pwd)
name=ironwatch-test-ldap
# Git Bash on Windows: Docker needs Windows paths, and "/CN=…" must not be rewritten as a path
host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
export MSYS2_ARG_CONV_EXCL='*'
work=$(host_path "$work")
root=$(host_path "$root")

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.crt" -days 2 -subj "/CN=Ironwatch Test CA" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$work/ldap.key" -out "$work/ldap.csr" -subj "/CN=ldap.example.org" 2>/dev/null
printf 'subjectAltName=DNS:ldap.example.org\nextendedKeyUsage=serverAuth\n' >"$work/ext"
openssl x509 -req -in "$work/ldap.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -out "$work/ldap.crt" -days 2 -extfile "$work/ext" 2>/dev/null
mkdir -p "$work/certs"
cp "$work/ca.crt" "$work/ldap.crt" "$work/ldap.key" "$work/certs/"
chmod 644 "$work/certs/"*
openssl rand -hex 16 >"$work/admin-password"

net_args=(-p 127.0.0.1:389:389 -p 127.0.0.1:636:636)
[ -n "$network" ] && net_args=(--network "$network" --network-alias ldap.example.org)
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --hostname ldap.example.org "${net_args[@]}" \
  -v "$work/certs:/container/service/slapd/assets/certs" \
  -e LDAP_TLS_CRT_FILENAME=ldap.crt -e LDAP_TLS_KEY_FILENAME=ldap.key -e LDAP_TLS_CA_CRT_FILENAME=ca.crt \
  -e LDAP_TLS_VERIFY_CLIENT=try -e LDAP_ORGANISATION=Example -e LDAP_DOMAIN=example.org \
  -e LDAP_ADMIN_PASSWORD="$(cat "$work/admin-password")" \
  osixia/openldap:1.5.0 --copy-service >/dev/null

# The image first runs a temporary slapd for its setup (slow: TLS parameters), then restarts it.
# Wait for the final process and for a StartTLS connection verified with our CA.
ready=
for _ in $(seq 1 150); do
  if docker logs "$name" 2>&1 | grep -q "Running /container/run/process/slapd/run" &&
    docker exec -e LDAPTLS_CACERT=/container/service/slapd/assets/certs/ca.crt "$name" \
      ldapsearch -x -ZZ -H ldap://ldap.example.org -b dc=example,dc=org -D cn=admin,dc=example,dc=org \
      -w "$(cat "$work/admin-password")" -s base >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [ -z "$ready" ]; then
  echo "ldap-test-server: server not ready after 5 minutes" >&2
  docker logs --tail 30 "$name" >&2
  exit 1
fi
# the image silently falls back to its own (expired) certificate if ours is not mounted
# (compare only the value: OpenSSL versions differ in the "sha256 Fingerprint=" label)
want=$(openssl x509 -noout -fingerprint -sha256 -in "$work/ldap.crt" | cut -d= -f2)
got=$(docker exec "$name" openssl x509 -noout -fingerprint -sha256 -in /container/service/slapd/assets/certs/ldap.crt 2>/dev/null | cut -d= -f2 || true)
if [ "$want" != "$got" ]; then
  echo "ldap-test-server: the server does not use the generated certificate" >&2
  exit 1
fi
docker cp "$root/backend/internal/server/testdata/ldap-seed.ldif" "$name:/tmp/seed.ldif"
docker exec "$name" ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=org \
  -w "$(cat "$work/admin-password")" -f /tmp/seed.ldif >/dev/null

echo "IRONWATCH_TEST_LDAP_URL=ldap://ldap.example.org:389"
echo "IRONWATCH_TEST_LDAP_CA=$work/ca.crt"
echo "IRONWATCH_TEST_LDAP_PASSWORD=$(cat "$work/admin-password")"
