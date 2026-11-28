#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Scans every fixed third-party image in a compose file with Trivy (fixable HIGH/CRITICAL findings) and
# writes a Markdown report. Used by .github/workflows/image-scan.yml (weekly), also handy before a release:
#
#   scripts/ci/trivy-compose-images.sh [compose file] [report.md]
#
# Images whose reference contains a variable (our own ironwatch-core/-gateway) are skipped – CI scans them on
# every build. Trivy reads the images straight from the registry (nothing is pulled into Docker).
# Prints "findings=<n>" (total HIGH+CRITICAL) and "errors=<n>" (images that could not be scanned) as the last
# two lines; the exit code is 0 even with findings.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
compose=${1:-$root/deploy/docker-compose.yml}
report=${2:-trivy-report.md}
trivy_image=${TRIVY_IMAGE:-aquasec/trivy:0.76.2}
cache=${TRIVY_CACHE_VOLUME:-ironwatch-trivy-cache}
export MSYS2_ARG_CONV_EXCL='*' # Git Bash on Windows: keep /root/.cache as it is

mapfile -t images < <(sed -nE 's/^[[:space:]]*image:[[:space:]]*"?([^"$[:space:]]+)"?[[:space:]]*$/\1/p' "$compose" | sort -u)
[ ${#images[@]} -gt 0 ] || { echo "no images found in $compose" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
i=0
for image in "${images[@]}"; do
  i=$((i + 1))
  echo "scanning $image" >&2
  if ! docker run --rm -v "$cache:/root/.cache" "$trivy_image" image --quiet --image-src remote \
      --ignore-unfixed --severity HIGH,CRITICAL --format json "$image" >"$work/$i.json" 2>"$work/$i.err"; then
    printf '{"ArtifactName": "%s", "ScanError": true}\n' "$image" >"$work/$i.json"
    sed 's/^/  /' "$work/$i.err" >&2
  fi
done

# Git Bash on Windows: hand python a path it can open
if command -v cygpath >/dev/null 2>&1; then work=$(cygpath -m "$work"); fi
python3 - "$work" "$report" "$trivy_image" "${#images[@]}" <<'EOF'
import glob, json, os, sys

work, report, trivy, expected = sys.argv[1:5]
rows, details, total, errors = [], [], 0, 0
for path in sorted(glob.glob(os.path.join(work, "*.json")), key=lambda p: int(os.path.basename(p)[:-5])):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    image = d.get("ArtifactName", "?")
    if d.get("ScanError"):
        rows.append(f"| `{image}` | – | – | scan failed |")
        errors += 1
        continue
    vulns = {}
    for r in d.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            key = (v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion", ""))
            vulns[key] = (v["Severity"], r.get("Target", ""), v.get("FixedVersion", ""))
    high = sum(1 for s, *_ in vulns.values() if s == "HIGH")
    crit = sum(1 for s, *_ in vulns.values() if s == "CRITICAL")
    total += high + crit
    rows.append(f"| `{image}` | {high} | {crit} | {'ok' if high + crit == 0 else 'findings'} |")
    if vulns:
        lines = [f"<details><summary><code>{image}</code>: {high} HIGH, {crit} CRITICAL</summary>", "",
                 "| ID | Severity | Package | Installed | Fixed | Target |", "|---|---|---|---|---|---|"]
        order = sorted(vulns.items(), key=lambda kv: (kv[1][0] != "CRITICAL", kv[0][1], kv[0][0]))
        for (vid, pkg, inst), (sev, target, fixed) in order:
            lines.append(f"| {vid} | {sev} | `{pkg}` | {inst} | {fixed} | `{target}` |")
        lines += ["", "</details>", ""]
        details.append("\n".join(lines))

body = [f"Fixable HIGH/CRITICAL findings in the third-party images of `deploy/docker-compose.yml` "
        f"(Trivy `{trivy}`, `--ignore-unfixed`).", "",
        "| Image | HIGH | CRITICAL | |", "|---|---|---|---|", *rows, "",
        "Fix: raise the image to the latest patch version (release checklist, CONTRIBUTING.md). "
        "Findings without a fixed upstream release stay listed until upstream ships one.", ""]
if len(rows) != int(expected):
    sys.exit(f"expected {expected} scan results, found {len(rows)} in {work}")
text = "\n".join(body) + "\n" + "\n".join(details)
# GitHub limits issue bodies to 65536 characters
if len(text) > 60000:
    text = text[:60000] + "\n\n… (truncated – run scripts/ci/trivy-compose-images.sh for the full list)\n"
with open(report, "w", encoding="utf-8") as f:
    f.write(text)
print(f"findings={total}")
print(f"errors={errors}")
EOF
