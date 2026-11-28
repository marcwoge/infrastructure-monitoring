#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks that a release tag is consistent with the repository and prints its release notes.
#
#   scripts/release/check.sh v1.2.3 [notes-file]
#
# - the tag is a semantic version: vMAJOR.MINOR.PATCH, optionally with a pre-release suffix (v1.2.3-rc.1)
# - CHANGELOG.md has a section "## [1.2.3] - YYYY-MM-DD" (its text becomes the release notes);
#   a pre-release (1.2.3-rc.1) uses its own section if there is one, otherwise the dated section of
#   1.2.3, otherwise what is under "## [Unreleased]" (the changes that are being tested)
# - deploy/docker-compose.yml defaults to the images of 1.2.3 (${IRONWATCH_VERSION:-1.2.3}), so the
#   compose file of the release (tag or deploy bundle) runs exactly this release
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tag=${1:?usage: check.sh vX.Y.Z [notes-file]}
notes=${2:-}

if ! [[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]]; then
  echo "release: '$tag' is not a semantic version tag (vX.Y.Z or vX.Y.Z-rc.N)" >&2
  exit 1
fi
version=${tag#v}

# text of the section whose heading starts with "## [<name>]" (to the next section or the link definitions)
changelog_section() {
  awk -v h="## [$1]" '
    /^## \[/ { if (found) exit; if (index($0, h) == 1) { found = 1; next } }
    found && /^\[[^]]+\]: / { exit }
    found { print }
    END { if (!found) exit 1 }
  ' "$root/CHANGELOG.md"
}
dated() { grep -q "^## \[$1\] - [0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\}$" "$root/CHANGELOG.md"; }
empty() { [ -z "$(printf '%s' "$1" | tr -d '[:space:]')" ]; }

final=${version%%-*}
if grep -q "^## \[$version\]" "$root/CHANGELOG.md"; then
  section=$(changelog_section "$version")
  if ! dated "$version"; then
    echo "release: the CHANGELOG heading for $version needs a date (## [$version] - YYYY-MM-DD)" >&2
    exit 1
  fi
elif [ "$final" != "$version" ] && dated "$final"; then
  section=$(changelog_section "$final")
elif [ "$final" != "$version" ] && grep -q '^## \[Unreleased\]$' "$root/CHANGELOG.md"; then
  section=$(changelog_section Unreleased)
else
  echo "release: CHANGELOG.md has no section \"## [$version] - YYYY-MM-DD\"" >&2
  exit 1
fi
if empty "$section"; then
  echo "release: the CHANGELOG text for $version is empty" >&2
  exit 1
fi

pinned=$(grep -o 'IRONWATCH_VERSION:-[^}]*' "$root/deploy/docker-compose.yml" | sort -u | sed 's/.*:-//')
if [ "$pinned" != "$version" ]; then
  echo "release: deploy/docker-compose.yml uses \${IRONWATCH_VERSION:-$(echo $pinned)}, expected $version" >&2
  exit 1
fi

# trim leading/trailing blank lines
trimmed() { printf '%s\n' "$section" | sed -e '/./,$!d' | sed -e ':a' -e '/^\n*$/{$d;N;ba' -e '}'; }
if [ -n "$notes" ]; then trimmed >"$notes"; else trimmed; fi
