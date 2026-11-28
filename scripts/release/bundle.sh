#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Packs everything needed to run a release from the published images (no source code):
# docker-compose.yml, .env.example and the mounted configuration files of deploy/.
#
#   scripts/release/bundle.sh 1.2.3 <out-dir>   ->  <out-dir>/ironwatch-deploy.tar.gz (+ .sha256)
#
# The file name and its top folder (ironwatch/) do not contain the version, so
# .../releases/latest/download/ironwatch-deploy.tar.gz always works and an update can be
# unpacked over an existing installation (its .env is not part of the bundle).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
version=${1:?usage: bundle.sh X.Y.Z out-dir}
version=${version#v}
out=$(mkdir -p "${2:?usage: bundle.sh X.Y.Z out-dir}" && cd "$2" && pwd)
name=ironwatch
file=ironwatch-deploy.tar.gz

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$name"
# only tracked files: never a local .env, generated certificates or the build override
git -C "$root" ls-files -z deploy | while IFS= read -r -d '' f; do
  case "$f" in deploy/docker-compose.build.yml) continue ;; esac
  mkdir -p "$stage/$name/$(dirname "${f#deploy/}")"
  cp -p "$root/$f" "$stage/$name/${f#deploy/}"
done
cp "$root/LICENSE" "$root/CHANGELOG.md" "$stage/$name/"
grep -q "IRONWATCH_VERSION:-$version}" "$stage/$name/docker-compose.yml" ||
  { echo "bundle: docker-compose.yml does not default to $version" >&2; exit 1; }
tar -C "$stage" --owner=0 --group=0 --sort=name -czf "$out/$file" "$name"
(cd "$out" && sha256sum "$file" >"$file.sha256")
echo "$out/$file"
