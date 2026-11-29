#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Ironwatch agent installer for Debian/Ubuntu, served by @URL@
#
#   curl -fsSL @URL@/install/linux.sh | sudo IRONWATCH_TOKEN=iw_... IRONWATCH_SITE=hq IRONWATCH_WAZUH_PASSWORD=... bash
#
# IRONWATCH_WAZUH_PASSWORD is the enrollment password of the security module (Wazuh); the web UI inserts it
# into the install command. The Wazuh agent joins the group of the token's tenant.
# Optional: IRONWATCH_WAZUH=0 skips the security agent (Wazuh).
#           IRONWATCH_DOCKER=1 gives the agent access to Docker (module "Docker containers").
# Installs Grafana Alloy, which fetches its whole configuration from Ironwatch;
# monitoring modules are assigned in the web UI (Settings → Agents & profiles).
set -euo pipefail

URL="@URL@"
WAZUH_MANAGER="@WAZUH_MANAGER@"
ALLOY_VERSION="@ALLOY_VERSION@"
WAZUH_VERSION="@WAZUH_VERSION@"

TOKEN="${IRONWATCH_TOKEN:-}"
SITE="${IRONWATCH_SITE:-}"
WAZUH="${IRONWATCH_WAZUH:-@WAZUH_DEFAULT@}"
WAZUH_PASSWORD="${IRONWATCH_WAZUH_PASSWORD:-}"
DOCKER="${IRONWATCH_DOCKER:-0}"
# containers (LXC …) see the host's CPU times; Ironwatch then measures the container's own CPU usage
VIRT="$(systemd-detect-virt -c 2>/dev/null || true)"
[[ "$VIRT" =~ ^[a-z0-9-]{1,32}$ && "$VIRT" != none ]] || VIRT=""

fail() { echo "ERROR: $*" >&2; exit 1; }
# Signing keys of the package repositories, pinned by the fingerprint of their primary key as the vendors
# publish it: a key served by a compromised or spoofed download location is refused, not trusted.
#   Grafana: grafana.com/blog/2023/08/24/grafana-security-update-gpg-signing-key-rotation
#   Wazuh:   GPG-KEY-WAZUH as pinned by Wazuh's own installation assistant
GRAFANA_KEY_FPR="B53AE77BADB630A683046005963FA27710458545"
WAZUH_KEY_FPR="0DCFCA5547B19D2A6099506096B3EE5F29111145"
# install_key URL FINGERPRINT KEYRING: download a repository key, check that it holds exactly one primary key
# with this fingerprint and write it as the keyring for signed-by
install_key() {
  local home tmp fprs
  home=$(mktemp -d)
  tmp=$(mktemp)
  if ! curl -fsSL "$1" -o "$tmp"; then rm -rf "$home" "$tmp"; fail "could not download the signing key $1"; fi
  fprs=$(GNUPGHOME="$home" gpg --batch --show-keys --with-colons "$tmp" 2>/dev/null |
    awk -F: '$1 == "pub" { p = 1; next } $1 == "fpr" && p { print $10; p = 0 }' | tr '\n' ' ') || true
  if [[ "$fprs" != "$2 " ]]; then
    rm -rf "$home" "$tmp"
    fail "the signing key from $1 has the fingerprint(s) '${fprs% }', expected $2 - not trusting it"
  fi
  GNUPGHOME="$home" gpg --batch --dearmor --yes -o "$3" < "$tmp"
  rm -rf "$home" "$tmp"
  chmod 0644 "$3"   # apt checks signatures as user _apt
}
if [[ "@PLAIN_HTTP@" == 1 ]]; then
  echo "WARNING: ${URL} uses plain HTTP on a public address - this script and the agent token travel" >&2
  echo "         unencrypted and can be read or altered on the way. Put a TLS proxy in front of Ironwatch (https://)." >&2
fi
[[ $EUID -eq 0 ]] || fail "please run as root (sudo)"
[[ "$TOKEN" =~ ^iw_[0-9a-f]{48}$ ]] || fail "IRONWATCH_TOKEN missing or invalid (create one in the web UI)"
[[ -z "$SITE" || "$SITE" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || fail "IRONWATCH_SITE may contain A-Z a-z 0-9 . _ -"
command -v apt-get >/dev/null || fail "only Debian/Ubuntu (apt) are supported by this installer"
[[ "$DOCKER" != "1" ]] || getent group docker >/dev/null || fail "IRONWATCH_DOCKER=1, but Docker is not installed (no docker group)"
if [[ "$WAZUH" == "1" && -n "$WAZUH_MANAGER" ]]; then
  [[ "$WAZUH_PASSWORD" =~ ^[A-Za-z0-9._-]{8,128}$ ]] || fail "IRONWATCH_WAZUH_PASSWORD missing or invalid: copy the install command with the enrollment password from the web UI, or skip the security agent with IRONWATCH_WAZUH=0"
  # Wazuh agent group of the token's tenant (the token goes in a header, not on the command line)
  WAZUH_GROUP=$(curl -fsS -H @<(printf 'Authorization: Bearer %s\n' "$TOKEN") "$URL/agent/wazuh" | sed -n 's/.*"group": *"\([^"]*\)".*/\1/p') || true
  [[ "$WAZUH_GROUP" =~ ^ironwatch-[a-z0-9-]{1,63}$ ]] || fail "Ironwatch did not name a Wazuh agent group (token revoked, or security module switched off?)"
fi

echo "==> Installing Grafana Alloy ${ALLOY_VERSION}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q gpg curl ca-certificates
install -d -m 0755 /etc/apt/keyrings
install_key https://apt.grafana.com/gpg.key "$GRAFANA_KEY_FPR" /etc/apt/keyrings/grafana.gpg
echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" > /etc/apt/sources.list.d/grafana.list
apt-get update -q
apt-mark unhold alloy >/dev/null 2>&1 || true
# the repository versions packages as "X.Y.Z-1": pick the revision of the pinned version. awk reads the whole
# list: leaving early would kill apt-cache with SIGPIPE, and pipefail would end the installer.
ALLOY_PKG=$(apt-cache madison alloy | awk -v v="$ALLOY_VERSION" '!p && ($3 == v || index($3, v "-") == 1) { p = $3 } END { print p }')
[[ -n "$ALLOY_PKG" ]] || fail "Alloy ${ALLOY_VERSION} is not available in the Grafana package repository"
apt-get install -y -q --allow-downgrades "alloy=${ALLOY_PKG}"
apt-mark hold alloy >/dev/null

# journal and /var/log access for the alloy service user
usermod -aG systemd-journal,adm alloy
# Docker socket for the module "Docker containers" – only on request: membership in the docker group
# is equivalent to root access on this host.
if [[ "$DOCKER" == "1" ]]; then
  usermod -aG docker alloy
  # With Docker's containerd image store (default for new installations since Docker 29) the agent also
  # reads containerd; its socket gets the docker group, now and after every containerd restart.
  if [[ -S /run/containerd/containerd.sock ]]; then
    install -d -m 0755 /etc/systemd/system/containerd.service.d
    cat > /etc/systemd/system/containerd.service.d/ironwatch.conf <<'EOF'
# Ironwatch agent (module "Docker containers"): the docker group may use the containerd socket too.
[Service]
ExecStartPost=/bin/sh -c 'for i in $$(seq 1 30); do [ -S /run/containerd/containerd.sock ] && exec chgrp docker /run/containerd/containerd.sock; sleep 1; done'
EOF
    systemctl daemon-reload
    chgrp docker /run/containerd/containerd.sock
  fi
fi

# The agent's configuration (an Alloy module) is fetched every minute by a systemd timer and kept on disk:
# Alloy starts and keeps running with the last module while Ironwatch is unreachable.
install -d -m 0755 /etc/alloy /usr/local/lib/ironwatch
umask 027
rm -f /etc/alloy/ironwatch-token   # used by agents before 0.1.14
# /etc/alloy/ironwatch-agent-key is kept on reinstall: it identifies this system (see update-module)
printf 'Authorization: Bearer %s\n' "$TOKEN" > /etc/alloy/ironwatch-auth
chmod 0600 /etc/alloy/ironwatch-auth
printf '%s' "${URL}/agent/module?role=server&site=${SITE}&virt=${VIRT}&os=linux" > /etc/alloy/ironwatch-module-url
cat > /usr/local/lib/ironwatch/update-module <<'EOF'
#!/bin/sh
# Ironwatch agent: fetch this agent's configuration. On any error the last module stays in place.
set -u
dir=/etc/alloy
out="$dir/ironwatch-module.alloy"
tmp="$out.new"
umask 027
# services on this system, offered in Ironwatch for monitoring with one click (only names are sent)
found=""
add() { found="$found${found:+,}$1"; }
# one awk reads all of ss's output (grep -q would stop early, and SIGPIPE under pipefail reads as "not listening")
listening() { ss -Hltn 2>/dev/null | awk -v p="$1" '$4 ~ ("[:.]" p "$") { f = 1 } END { exit !f }'; }
if [ -S /var/run/docker.sock ]; then
  add docker
  id -nG alloy 2>/dev/null | grep -qw docker && add docker-access
  # container image scanning (module "Container image scanning") with the trivy installed here
  command -v trivy >/dev/null 2>&1 && add trivy
fi
listening 5432 && add postgres
listening 3306 && add mysql
listening 6379 && add redis
listening 27017 && add mongodb
[ -d /var/log/nginx ] && add nginx
[ -d /var/log/apache2 ] && add apache
[ -d /var/log/httpd ] && add httpd
# reverse proxies (installed from packages, as a binary or running in a container - container processes are visible
# in the host's /proc; their metrics endpoint is set up by hand, see manual)
running() { grep -qsx "$1" /proc/[0-9]*/comm; }
{ [ -f /etc/haproxy/haproxy.cfg ] || command -v haproxy >/dev/null 2>&1 || running haproxy; } && add haproxy
{ [ -d /etc/traefik ] || command -v traefik >/dev/null 2>&1 || running traefik; } && add traefik
# (a caddy process next to ironwatch-core is the gateway of Ironwatch itself, not a proxy to monitor)
{ [ -f /etc/caddy/Caddyfile ] || command -v caddy >/dev/null 2>&1 || { running caddy && ! running ironwatch-core; }; } && add caddy
# disks and RAID (module "Disk and RAID health"): smartctl installed, Linux software RAID arrays or ZFS pools -
# not in a container (LXC …), which sees neither the disks nor arrays of its own
if ! systemd-detect-virt -cq 2>/dev/null; then
  { command -v smartctl >/dev/null 2>&1 || grep -qs '^md[0-9a-z_]* : ' /proc/mdstat ||
    { command -v zpool >/dev/null 2>&1 && zpool list -H -o name 2>/dev/null | grep -q .; }; } && add disks
fi
# Agent key (since Ironwatch 0.1.17): issued on the first fetch, it binds this host name to this system -
# other systems with the same token cannot fetch this configuration. Until then "new" asks for one.
key="$dir/ironwatch-agent-key"
hdr="$out.headers"
[ -s "$key" ] || printf 'X-Ironwatch-Agent-Key: new\n' > "$key"
code=$(curl -sS --max-time 30 -H @"$dir/ironwatch-auth" -H @"$key" -D "$hdr" -o "$tmp" -w '%{http_code}' \
  "$(cat "$dir/ironwatch-module-url")&id=$(uname -n)&found=$found")
k=$(tr -d '\r' < "$hdr" 2>/dev/null | sed -n 's/^[Xx]-[Ii]ronwatch-[Aa]gent-[Kk]ey: *//p' | tail -n 1)
rm -f "$hdr"
if printf '%s' "$k" | grep -qE '^ik_[0-9a-f]{48}$'; then
  printf 'X-Ironwatch-Agent-Key: %s\n' "$k" > "$key.new" && chmod 0600 "$key.new" && mv -f "$key.new" "$key"
fi
if [ "$code" = 403 ]; then
  echo "Ironwatch refused this agent: $(head -c 300 "$tmp" 2>/dev/null)" >&2
fi
if [ "$code" = 200 ] && grep -q '^declare "agent"' "$tmp"; then
  chgrp alloy "$tmp"
  if cmp -s "$tmp" "$out"; then rm -f "$tmp"; else mv -f "$tmp" "$out"; fi
else
  rm -f "$tmp"
  echo "Ironwatch not reachable – the agent keeps running with its last configuration" >&2
  [ -s "$out" ]   # fails only while there is no configuration at all
fi
EOF
chmod 0755 /usr/local/lib/ironwatch/update-module
# Module "Disk and RAID health": SMART needs root (raw access to the disks), the agent runs as user alloy. A small
# root service reads SMART, /proc/mdstat and zpool status every 5 minutes and writes only the values into a file
# the agent reads (node exporter textfile collector) - the agent itself never gets access to the disks.
install -d -m 0755 /var/lib/ironwatch
install -d -m 0750 -o root -g alloy /var/lib/ironwatch/textfile
install -d -m 0700 /var/lib/ironwatch/disk-health-state
cat > /usr/local/lib/ironwatch/disk-health <<'EOF'
#!/bin/sh
# Ironwatch agent, module "Disk and RAID health": reads SMART (smartctl), Linux software RAID (/proc/mdstat) and
# ZFS pools (zpool status) as root and writes the values for the agent into /var/lib/ironwatch/textfile.
# Runs every 5 minutes (ironwatch-disk-health.timer), but only reads the disks while the module is assigned.
# Disks in standby are skipped, not woken up (smartctl -n standby).
#   disk-health                       collect and write the values
#   disk-health smart NAME < output   values of one disk from "smartctl --json=g -a" (smartmontools 7.0 or newer)
#   disk-health disk NAME < output    the same, with the last known values while the disk sleeps
#   disk-health mdstat < /proc/mdstat
#   disk-health zpool < output        values of the pools from "zpool status"
#   disk-health format < values       group the values into the Prometheus text format
set -u
umask 077
out_dir=/var/lib/ironwatch/textfile
out="$out_dir/disk-health.prom"
# last values of each disk (root only), given again while the disk is in standby
state_dir="${DISK_HEALTH_STATE:-/var/lib/ironwatch/disk-health-state}"
module=/etc/alloy/ironwatch-module.alloy

# shared awk functions: unquote a JSON string; make a label value safe (backslashes and quotes are replaced instead of
# escaped: the awk variants disagree on backslashes in gsub replacements)
awk_lib='
function unq(s) { if (s ~ /^".*"$/) { s = substr(s, 2, length(s) - 2); gsub(/\\\\/, "/", s); gsub(/\\"/, "'"'"'", s) } return s }
function esc(s) { gsub(/\\/, "/", s); gsub(/"/, "'"'"'", s); return s }
'

smart() {
  awk -v dev="$1" "$awk_lib"'
  /^json\./ {
    i = index($0, " = ")
    if (!i) next
    k = substr($0, 6, i - 6); v = substr($0, i + 3); sub(/;[ \t\r]*$/, "", v)
    v = unq(v); val[k] = v
    if (k ~ /^ata_smart_attributes\.table\[[0-9]+\]\./) {
      rest = substr(k, 28); j = rest; sub(/\].*/, "", j); f = rest; sub(/^[0-9]+\]\./, "", f)
      attr[j, f] = v
      if (j + 1 > na) na = j + 1
    }
  }
  END {
    if (!("smart_status.passed" in val) && val["model_name"] == "") exit 0  # no answer (standby, not a disk)
    # serial: the identity of the disk, which stays when the kernel names the disks differently after a reboot
    # (alerts on growing sector counts compare per serial); the WWN or the device name when there is no serial
    serial = val["serial_number"]
    if (serial == "" && val["wwn.id"] != "") serial = "wwn-" val["wwn.naa"] "-" val["wwn.oui"] "-" val["wwn.id"]
    if (serial == "") serial = dev
    d = "device=\"" esc(dev) "\",serial=\"" esc(serial) "\""
    type = "unknown"
    if (val["device.type"] ~ /nvme/ || ("nvme_smart_health_information_log.percentage_used" in val)) type = "nvme"
    else if ("rotation_rate" in val) type = (val["rotation_rate"] + 0 == 0) ? "ssd" : "hdd"
    model = val["model_name"]
    if (model == "") model = val["scsi_model_name"]
    printf "ironwatch_disk_info{%s,type=\"%s\",model=\"%s\"} 1\n", d, type, esc(model)
    if ("smart_status.passed" in val) printf "ironwatch_disk_smart_failed{%s} %d\n", d, (val["smart_status.passed"] == "true") ? 0 : 1
    prefail = 0
    for (j = 0; j < na; j++) {
      # a pre-failure attribute at or below its threshold now: the disk is expected to fail soon
      if (attr[j, "flags.prefailure"] == "true" && attr[j, "when_failed"] == "now") prefail = 1
      id = attr[j, "id"]
      if (id == 5) printf "ironwatch_disk_reallocated_sectors{%s} %s\n", d, attr[j, "raw.value"]
      if (id == 197) printf "ironwatch_disk_pending_sectors{%s} %s\n", d, attr[j, "raw.value"]
      if (id == 198) printf "ironwatch_disk_uncorrectable_sectors{%s} %s\n", d, attr[j, "raw.value"]
    }
    n = "nvme_smart_health_information_log."
    if ((n "critical_warning") in val && val[n "critical_warning"] + 0 != 0) prefail = 1
    if ("smart_status.passed" in val || na > 0) printf "ironwatch_disk_prefail{%s} %d\n", d, prefail
    if ("scsi_grown_defect_list" in val) printf "ironwatch_disk_reallocated_sectors{%s} %s\n", d, val["scsi_grown_defect_list"]
    if ((n "media_errors") in val) printf "ironwatch_disk_media_errors{%s} %s\n", d, val[n "media_errors"]
    if ((n "percentage_used") in val) printf "ironwatch_disk_wear_percent{%s} %s\n", d, val[n "percentage_used"]
    if ("temperature.current" in val) printf "ironwatch_disk_temperature_celsius{%s} %s\n", d, val["temperature.current"]
    if ("power_on_time.hours" in val) printf "ironwatch_disk_power_on_hours{%s} %s\n", d, val["power_on_time.hours"]
  }'
}

mdstat() {
  awk "$awk_lib"'
  function flush() {
    if (cur == "") return
    # a metadata container of firmware RAID (Intel RST/IMSM, DDF: "super external:imsm") is always inactive and
    # holds its disks as spares; the arrays inside it are listed on their own ("super external:/md127/0")
    if (container || (level == "" && members > 0 && spares == members)) { cur = ""; return }
    l = "array=\"" esc(cur) "\",kind=\"md\""
    printf "ironwatch_raid_info{%s,level=\"%s\",state=\"%s\"} 1\n", l, level, state
    printf "ironwatch_raid_degraded{%s} %d\n", l, (state != "active" || failed > 0 || act < total) ? 1 : 0
    printf "ironwatch_raid_rebuilding{%s} %d\n", l, rebuild
    if (rebuild && pct != "") printf "ironwatch_raid_rebuild_progress_percent{%s} %s\n", l, pct
    if (total > 0) printf "ironwatch_raid_disks{%s} %d\nironwatch_raid_disks_active{%s} %d\n", l, total, l, act
    cur = ""
  }
  /^md[0-9A-Za-z_]* : / {
    flush(); cur = $1; state = $3; level = ""; failed = 0; total = 0; act = 0; rebuild = 0; pct = ""
    container = 0; members = 0; spares = 0
    for (i = 4; i <= NF; i++) {
      if (level == "" && $i ~ /^(raid[0-9]+|linear|multipath|faulty)$/) level = $i
      if ($i ~ /\[[0-9]+\]/) members++
      if ($i ~ /\(F\)$/) failed++
      if ($i ~ /\(S\)$/) spares++
    }
    next
  }
  cur == "" { next }
  /^[ \t]*$/ { flush(); next }
  {
    if ($0 ~ /super external:[^\/]/) container = 1
    if (match($0, /\[[0-9]+\/[0-9]+\]/)) { split(substr($0, RSTART + 1, RLENGTH - 2), p, "/"); total = p[1] + 0; act = p[2] + 0 }
    # rebuilding: recovery (a disk is rebuilt), resync, reshape - also while waiting for another array (DELAYED);
    # a check is a scrub, and resync=PENDING only waits for the first write to an auto-read-only array
    if ($0 ~ /(recovery|resync|reshape) *= *([0-9.]+%|DELAYED)/) {
      rebuild = 1
      if (match($0, /[0-9.]+%/)) pct = substr($0, RSTART, RLENGTH - 1)
    }
  }
  END { flush() }'
}

zpool_status() {
  awk "$awk_lib"'
  function flush() {
    if (pool == "") return
    l = "array=\"" esc(pool) "\",kind=\"zfs\""
    printf "ironwatch_raid_info{%s,level=\"zfs\",state=\"%s\"} 1\n", l, esc(state)
    printf "ironwatch_raid_degraded{%s} %d\n", l, (state != "ONLINE") ? 1 : 0
    printf "ironwatch_raid_rebuilding{%s} %d\n", l, rebuild
    if (rebuild && pct != "") printf "ironwatch_raid_rebuild_progress_percent{%s} %s\n", l, pct
    pool = ""
  }
  /^ *pool: / { flush(); pool = $2; state = ""; rebuild = 0; pct = ""; scan = 0; next }
  pool == "" { next }
  /^ *state: / { state = $2; next }
  /^ *scan: / { scan = 1; rebuild = ($0 ~ /resilver in progress/) ? 1 : 0; next }
  /^ *(config|status|action|see|errors):/ { scan = 0; next }
  scan && rebuild && match($0, /[0-9.]+% done/) { pct = substr($0, RSTART, RLENGTH - 6) }
  END { flush() }'
}

format() {
  awk '
  BEGIN {
    h["ironwatch_disk_info"] = "Disk read by smartctl (always 1); serial identifies it, type is nvme, ssd, hdd or unknown"
    h["ironwatch_disk_smart_failed"] = "1 if the disk reports its SMART overall health as failed"
    h["ironwatch_disk_prefail"] = "1 if a pre-failure attribute is at or below its threshold (NVMe: critical warning)"
    h["ironwatch_disk_reallocated_sectors"] = "Reallocated sectors (ATA attribute 5; SCSI: grown defect list)"
    h["ironwatch_disk_pending_sectors"] = "Sectors waiting to be reallocated (ATA attribute 197)"
    h["ironwatch_disk_uncorrectable_sectors"] = "Uncorrectable sectors found offline (ATA attribute 198)"
    h["ironwatch_disk_media_errors"] = "Uncorrected media errors (NVMe)"
    h["ironwatch_disk_wear_percent"] = "Used share of the rated endurance in percent (NVMe percentage used)"
    h["ironwatch_disk_temperature_celsius"] = "Current disk temperature"
    h["ironwatch_disk_power_on_hours"] = "Power-on hours"
    h["ironwatch_disk_standby"] = "1 while the disk sleeps: its values are the last ones read"
    h["ironwatch_raid_info"] = "RAID array or pool (always 1) with level and state"
    h["ironwatch_raid_degraded"] = "1 if the array or pool lost redundancy or is not running"
    h["ironwatch_raid_rebuilding"] = "1 while the array is rebuilt (md recovery/resync/reshape, ZFS resilver)"
    h["ironwatch_raid_rebuild_progress_percent"] = "Progress of the rebuild in percent"
    h["ironwatch_raid_disks"] = "Disks the array consists of"
    h["ironwatch_raid_disks_active"] = "Disks of the array that are in use"
    h["ironwatch_disk_health_smartctl"] = "1 if smartctl is installed"
    h["ironwatch_disk_health_last_run_timestamp_seconds"] = "Time of the last collection"
  }
  NF && $0 !~ /^#/ {
    n = $0; sub(/[{ ].*/, "", n)
    s = $0; sub(/ [^ ]*$/, "", s)
    if (s in dup) next  # the same disk found twice
    dup[s] = 1
    if (!(n in seen)) { seen[n] = 1; order[++c] = n }
    buf[n] = buf[n] $0 "\n"
  }
  END {
    for (i = 1; i <= c; i++) {
      n = order[i]
      if (n in h) printf "# HELP %s %s\n", n, h[n]
      printf "# TYPE %s gauge\n%s", n, buf[n]
    }
  }'
}

# disk NAME: the values of one disk from smartctl's output. A disk without values (in standby, or not answering) keeps
# its last values for up to 7 days, marked with ironwatch_disk_standby 1: its series and open alerts stay instead of
# ending while it sleeps and firing again when it wakes up.
disk() {
  key=$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_')
  vals=$(smart "$1")
  standby=0
  if [ -n "$vals" ]; then
    mkdir -p "$state_dir" && printf '%s\n' "$vals" > "$state_dir/$key.new" && mv -f "$state_dir/$key.new" "$state_dir/$key"
  elif [ -n "$(find "$state_dir/$key" -mtime -7 2>/dev/null)" ]; then
    vals=$(cat "$state_dir/$key")
    standby=1
  fi
  [ -n "$vals" ] || return 0
  ids=$(printf '%s\n' "$vals" | sed -n 's/^ironwatch_disk_info{\(device="[^"]*",serial="[^"]*"\).*/\1/p')
  printf '%s\n' "$vals"
  [ -n "$ids" ] && printf 'ironwatch_disk_standby{%s} %d\n' "$ids" "$standby"
  return 0
}

collect() {
  # nothing to do while the module is not assigned (its configuration reads this directory)
  if ! grep -qs "$out_dir" "$module"; then
    rm -f "$out"
    return 0
  fi
  to=""
  command -v timeout >/dev/null 2>&1 && to="timeout 120"
  tmp=$(mktemp "$out_dir/.disk-health.XXXXXX") || return 1
  {
    if command -v smartctl >/dev/null 2>&1; then
      echo "ironwatch_disk_health_smartctl 1"
      smartctl --scan 2>/dev/null | while read -r dev _ type _; do
        printf '%s' "$dev" | grep -qE '^/dev/[A-Za-z0-9/_.-]+$' || continue
        printf '%s' "$type" | grep -qE '^[A-Za-z0-9,_+-]+$' || type=""
        name=$dev
        # smartctl detects the type itself (SATA behind a SCSI layer as "sat"); only controllers and NVMe are named
        case $type in
          *,*) name="$dev:$type"; set -- -d "$type" ;;
          nvme) set -- -d nvme ;;
          *) set -- ;;
        esac
        $to smartctl --json=g -a -n standby "$@" "$dev" 2>/dev/null | disk "$name"
      done
      # disks gone for a month
      [ -d "$state_dir" ] && find "$state_dir" -type f -mtime +30 -exec rm -f {} +
    else
      echo "ironwatch_disk_health_smartctl 0"
    fi
    [ -r /proc/mdstat ] && mdstat < /proc/mdstat
    command -v zpool >/dev/null 2>&1 && $to zpool status 2>/dev/null | zpool_status
    echo "ironwatch_disk_health_last_run_timestamp_seconds $(date +%s)"
  } | format > "$tmp"
  chgrp alloy "$tmp" 2>/dev/null
  chmod 0640 "$tmp"
  mv -f "$tmp" "$out"
}

case "${1:-}" in
  smart) smart "${2:-}" ;;
  disk) disk "${2:-}" ;;
  mdstat) mdstat ;;
  zpool) zpool_status ;;
  format) format ;;
  "") collect ;;
  *) echo "usage: disk-health [smart NAME|disk NAME|mdstat|zpool|format]" >&2; exit 2 ;;
esac
EOF
chmod 0755 /usr/local/lib/ironwatch/disk-health
# Module "Container image scanning": Trivy reads the images through the Docker socket (root). A root service reports
# the local images every hour and scans the ones Ironwatch asks for - new or changed images, and the others once per
# rescan interval - one after another with the trivy installed on this system. trivy is never installed by Ironwatch.
cat > /usr/local/lib/ironwatch/image-scan <<'EOF'
#!/bin/sh
# Ironwatch agent, module "Container image scanning": reports the local Docker images and the containers using them
# to Ironwatch, scans the images Ironwatch asks for with trivy (vulnerabilities, and the SBOM as CycloneDX) and sends
# the reports. Runs every hour (ironwatch-image-scan.timer), but does nothing while the module is not assigned.
# Without trivy only the image list is sent, and Ironwatch shows that trivy is missing.
#   image-scan              report, scan and send
#   image-scan inventory    print the image list as it is sent
set -u
umask 077
dir="${IMAGE_SCAN_DIR:-/etc/alloy}"
module="$dir/ironwatch-module.alloy"
cache=/var/cache/ironwatch/trivy
per_image=900   # seconds per image
to=""
command -v timeout >/dev/null 2>&1 && to="timeout"

docker_ok() { command -v docker >/dev/null 2>&1 && ${to:+$to 30} docker info >/dev/null 2>&1; }

# the image list (format: see Ironwatch, package imagescan)
inventory() {
  if ! docker_ok; then
    echo "status docker_missing"
    return 0
  fi
  if command -v trivy >/dev/null 2>&1; then
    echo "status ok"
    trivy --version 2>/dev/null | sed -n 's/^Version: *\([0-9][0-9A-Za-z.+_-]*\).*/trivy \1/p' | head -n 1
  else
    echo "status trivy_missing"
  fi
  docker image ls -q --no-trunc 2>/dev/null | sort -u | while read -r id; do
    docker image inspect --format '{{.Id}} {{if .RepoTags}}{{join .RepoTags ","}}{{else}}-{{end}} {{if .RepoDigests}}{{join .RepoDigests ","}}{{else}}-{{end}}' "$id" 2>/dev/null |
      sed 's/^/image /'
  done
  docker ps -aq --no-trunc 2>/dev/null | while read -r c; do
    docker inspect --format '{{.Name}} {{.Image}} {{.State.Running}}' "$c" 2>/dev/null | sed 's/^/container /'
  done
}

# post PATH QUERY FILE TYPE: send FILE ("" = no body), gzip-compressed if possible; prints the HTTP status
post() {
  set -- "$1" "$2" "$3" "$4"
  if [ -z "$3" ]; then
    set -- "$1" "$2" "$tmp/empty" "$4"
    : > "$tmp/empty"
  fi
  enc=""
  if command -v gzip >/dev/null 2>&1 && gzip -c "$3" > "$3.gz" 2>/dev/null; then
    set -- "$1" "$2" "$3.gz" "$4"
    enc="Content-Encoding: gzip"
  fi
  curl -sS --max-time 900 -o "$tmp/response" -w '%{http_code}' -H @"$dir/ironwatch-auth" -H @"$dir/ironwatch-agent-key" \
    -H "X-Requested-With: ironwatch" -H "Content-Type: $4" ${enc:+-H "$enc"} --data-binary @"$3" \
    "$base$1?id=$host$2" 2>/dev/null
}

# send PATH QUERY FILE TYPE: post, and say so in the journal if Ironwatch did not take it
send() {
  code=$(post "$@")
  case $code in
    2??) return 0 ;;
  esac
  echo "Ironwatch did not accept $1 for ${2#&image=} (HTTP $code): $(head -c 300 "$tmp/response" 2>/dev/null)" >&2
  return 1
}

run() {
  # nothing to do while the module is not assigned (its configuration carries the marker)
  grep -qs 'ironwatch-imagescan:' "$module" || return 0
  base=$(sed 's#/agent/module.*##' "$dir/ironwatch-module-url")
  host=$(uname -n)
  tmp=$(mktemp -d) || return 1
  trap 'rm -rf "$tmp"' EXIT
  inventory > "$tmp/inventory"
  code=$(post /agent/images "" "$tmp/inventory" text/plain)
  if [ "$code" != 200 ]; then
    # 409: the module was just removed; other errors are reported once per run
    [ "$code" = 409 ] || echo "Ironwatch did not accept the image list (HTTP $code): $(head -c 300 "$tmp/response" 2>/dev/null)" >&2
    return 0
  fi
  sed -n 's/^scan \(sha256:[0-9a-f]\{64\}\)$/\1/p' "$tmp/response" > "$tmp/scan"
  [ -s "$tmp/scan" ] || return 0
  # (URL-encoded: versions like 0.58.1+dev)
  v=$(sed -n 's/^trivy \([0-9A-Za-z.+_-]*\)$/\1/p' "$tmp/inventory" | sed 's/+/%2B/g')
  while read -r id; do
    # by tag where there is one (Ironwatch checks that the report is about this image ID)
    ref=$(awk -v id="$id" '$1 == "image" && $2 == id && $3 != "-" { split($3, t, ","); print t[1]; exit }' "$tmp/inventory")
    [ -n "$ref" ] || ref=$id
    rm -f "$tmp/report.json" "$tmp/sbom.json"
    # local images only (--image-src docker): never pulled from a registry
    ${to:+$to $((per_image + 60))} trivy image --quiet --cache-dir "$cache" --image-src docker --scanners vuln --list-all-pkgs \
      --timeout "${per_image}s" --format json --output "$tmp/report.json" "$ref" < /dev/null > /dev/null 2> "$tmp/trivy.log"
    rc=$?
    err=""
    if [ "$rc" = 124 ] || grep -qs 'deadline exceeded' "$tmp/trivy.log"; then
      err=timeout
    elif [ "$rc" != 0 ] || [ ! -s "$tmp/report.json" ]; then
      err=failed
    fi
    if [ -n "$err" ]; then
      send /agent/images/report "&image=$id&error=$err&trivy=$v" "" application/json
      continue
    fi
    send /agent/images/report "&image=$id&trivy=$v" "$tmp/report.json" application/json || continue
    # the SBOM comes from the same report (all packages), no second scan
    if trivy convert --quiet --format cyclonedx --output "$tmp/sbom.json" "$tmp/report.json" < /dev/null > /dev/null 2>&1 &&
      [ -s "$tmp/sbom.json" ]; then
      send /agent/images/sbom "&image=$id" "$tmp/sbom.json" application/json
    fi
  done < "$tmp/scan"
  # the layers of scanned images are not needed again before the next scan: keep the cache to the database
  # (trivy 0.53 and newer; older versions keep their scan cache)
  trivy clean --cache-dir "$cache" --scan-cache < /dev/null > /dev/null 2>&1 || true
}

case "${1:-}" in
  inventory) inventory ;;
  "") run ;;
  *) echo "usage: image-scan [inventory]" >&2; exit 2 ;;
esac
EOF
chmod 0755 /usr/local/lib/ironwatch/image-scan
cat > /etc/systemd/system/ironwatch-module.service <<'EOF'
[Unit]
Description=Ironwatch agent: fetch configuration
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/lib/ironwatch/update-module
EOF
cat > /etc/systemd/system/ironwatch-module.timer <<'EOF'
[Unit]
Description=Ironwatch agent: fetch configuration every minute

[Timer]
OnBootSec=15s
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/ironwatch-disk-health.service <<'EOF'
[Unit]
Description=Ironwatch agent: disk and RAID health (SMART, mdadm, ZFS)

[Service]
Type=oneshot
ExecStart=/usr/local/lib/ironwatch/disk-health
Nice=10
IOSchedulingClass=idle
# root for smartctl, otherwise as little as possible: no network, system and home directories read-only
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=read-only
NoNewPrivileges=yes
EOF
cat > /etc/systemd/system/ironwatch-disk-health.timer <<'EOF'
[Unit]
Description=Ironwatch agent: disk and RAID health every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/ironwatch-image-scan.service <<'EOF'
[Unit]
Description=Ironwatch agent: container image scanning (Trivy)
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/lib/ironwatch/image-scan
# one scan at a time, in the background: low priority, bounded memory and run time
Nice=15
IOSchedulingClass=idle
CPUWeight=20
MemoryHigh=2G
RuntimeMaxSec=4h
CacheDirectory=ironwatch/trivy
PrivateTmp=yes
ProtectSystem=full
ProtectHome=read-only
NoNewPrivileges=yes
EOF
cat > /etc/systemd/system/ironwatch-image-scan.timer <<'EOF'
[Unit]
Description=Ironwatch agent: container image scanning every hour

[Timer]
OnBootSec=10min
OnUnitActiveSec=1h
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
EOF
cat > /etc/alloy/config.alloy <<'EOF'
// Ironwatch agent – the configuration is managed centrally in the Ironwatch web UI and fetched by
// ironwatch-module.timer; Alloy loads the last fetched version, also while Ironwatch is unreachable.
import.file "ironwatch" {
  filename       = "/etc/alloy/ironwatch-module.alloy"
  detector       = "poll"
  poll_frequency = "15s"
}

ironwatch.agent "main" { }
EOF
chown root:alloy /etc/alloy/config.alloy
chmod 0640 /etc/alloy/config.alloy
/usr/local/lib/ironwatch/update-module || fail "could not fetch the agent configuration from ${URL}"

install -d -m 0755 /etc/systemd/system/alloy.service.d
cat > /etc/systemd/system/alloy.service.d/ironwatch.conf <<'EOF'
# Ironwatch agent: never give up restarting
[Unit]
StartLimitIntervalSec=0

[Service]
Restart=always
RestartSec=15
EOF
systemctl daemon-reload
systemctl enable --now ironwatch-module.timer >/dev/null
systemctl enable --now ironwatch-disk-health.timer >/dev/null
systemctl enable --now ironwatch-image-scan.timer >/dev/null
systemctl enable alloy >/dev/null
systemctl restart alloy
echo "==> Alloy is running; its configuration comes from ${URL} (checked every minute)"

if [[ "$WAZUH" == "1" && -n "$WAZUH_MANAGER" ]]; then
  echo "==> Installing Wazuh agent ${WAZUH_VERSION} (manager: ${WAZUH_MANAGER}, group: ${WAZUH_GROUP})"
  install_key https://packages.wazuh.com/key/GPG-KEY-WAZUH "$WAZUH_KEY_FPR" /etc/apt/keyrings/wazuh.gpg
  echo "deb [signed-by=/etc/apt/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -q
  apt-mark unhold wazuh-agent >/dev/null 2>&1 || true
  # the package enrolls the agent with these settings (password in /var/ossec/etc/authd.pass, root only)
  WAZUH_MANAGER="$WAZUH_MANAGER" WAZUH_REGISTRATION_PASSWORD="$WAZUH_PASSWORD" WAZUH_AGENT_GROUP="$WAZUH_GROUP" \
    apt-get install -y -q --allow-downgrades "wazuh-agent=${WAZUH_VERSION}-1"
  apt-mark hold wazuh-agent >/dev/null
  systemctl daemon-reload
  systemctl enable wazuh-agent >/dev/null
  systemctl restart wazuh-agent
fi

echo "==> Done. The system appears in Ironwatch within about a minute."
