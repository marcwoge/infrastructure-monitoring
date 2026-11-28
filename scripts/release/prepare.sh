#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Prepares a release: turns the "Unreleased" part of CHANGELOG.md into the section of the new version
# (dated today) and makes deploy/docker-compose.yml default to its images. Review, commit, then tag:
#
#   scripts/release/prepare.sh 1.2.3
#   git diff                      # check CHANGELOG.md (release notes + upgrade notes)
#   git commit -am "Release 1.2.3" && git tag -a v1.2.3 -m "Ironwatch 1.2.3" && git push origin main v1.2.3
#
# A pre-release (1.2.3-rc.1) only switches docker-compose.yml to its images; CHANGELOG.md stays as it is
# and the release notes are taken from "Unreleased" (see check.sh).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
version=${1:?usage: prepare.sh X.Y.Z}
version=${version#v}
changelog="$root/CHANGELOG.md"
pin() { sed -i "s/IRONWATCH_VERSION:-[^}]*/IRONWATCH_VERSION:-$version/g" "$root/deploy/docker-compose.yml"; }

if [ "${version%%-*}" != "$version" ]; then
  pin
  "$(dirname "$0")/check.sh" "v$version" >/dev/null
  echo "prepared pre-release $version – commit and tag v$version"
  exit 0
fi
if grep -q "^## \[$version\]" "$changelog"; then
  echo "prepare: CHANGELOG.md already has a section for $version" >&2
  exit 1
fi
if ! grep -q '^## \[Unreleased\]$' "$changelog"; then
  echo "prepare: CHANGELOG.md has no \"## [Unreleased]\" section" >&2
  exit 1
fi
pending=$(awk '/^## \[/ { if (u) exit; u = ($0 == "## [Unreleased]"); next } u' "$changelog" | tr -d '[:space:]')
if [ -z "$pending" ]; then
  echo "prepare: nothing under \"## [Unreleased]\" in CHANGELOG.md – describe the changes first" >&2
  exit 1
fi
today=$(date -u +%Y-%m-%d)
# repository URL from the link definition of [Unreleased] (compare link)
base=$(sed -n 's#^\[Unreleased\]: \(.*\)/compare/.*#\1#p' "$changelog")
tmp=$(mktemp)
awk -v v="$version" -v d="$today" -v base="$base" '
  $0 == "## [Unreleased]" { print; print ""; print "## [" v "] - " d; next }
  base != "" && index($0, "[Unreleased]: ") == 1 {
    print "[Unreleased]: " base "/compare/v" v "...HEAD"
    print "[" v "]: " base "/releases/tag/v" v
    next
  }
  { print }
' "$changelog" >"$tmp"
cat "$tmp" >"$changelog"
rm -f "$tmp"
pin

"$(dirname "$0")/check.sh" "v$version" >/dev/null
echo "prepared $version – review CHANGELOG.md, then commit and tag v$version"
