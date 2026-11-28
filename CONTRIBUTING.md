# Contributing / Mitwirken

[Deutsch](#deutsch)

Thank you for your interest! Bug reports and feature ideas are welcome as GitHub issues. For larger changes,
please open an issue first so we can agree on the approach.

1. **CLA:** Before your first contribution can be accepted, you need to agree to the [CLA](CLA.md)
   (required for the dual licensing, see [COMMERCIAL.md](COMMERCIAL.md)).
2. **License header:** every new source file starts with
   ```
   // SPDX-License-Identifier: AGPL-3.0-only
   // Copyright (C) 2026 Ironwatch contributors
   ```
   (or `#` as comment character in shell/YAML/Alloy files).
3. **No brand names in code:** product name, logo, colours and texts come from the branding profile or the
   translation files (`web/src/locales/*.json`). Never hard-code visible texts.
4. **Languages:** always add new texts to both `en.json` **and** `de.json`.
5. **Tests:** `go test ./...` in `backend/` and `npm run build` in `web/` must pass
   (see [README](README.md#development) for running them in Docker). The CI (`.github/workflows/ci.yml`)
   runs on every push and pull request and additionally checks `gofmt`, `go vet`, `go mod tidy`, the race
   detector, the LDAP test against OpenLDAP (`scripts/ci/ldap-test-server.sh`), the generated Alloy
   configurations (`alloy validate`), the translations (`npm run check:locales`) and the container builds.
6. **Dependencies:** only with an AGPL-compatible license (MIT, BSD, Apache 2.0, MPL 2.0, LGPL, GPLv3, AGPLv3).
   Not allowed: SSPL, BSL, "Commons Clause", embedding NPSL software.
7. **Security issues:** please report privately, see [SECURITY.md](SECURITY.md).
8. **Changelog:** describe changes users notice in [CHANGELOG.md](CHANGELOG.md) under *Unreleased*, and add
   **Upgrade notes** when something has to be done before or after updating.

**Releases** (maintainers): versions follow semantic versioning (`vX.Y.Z`, pre-releases `vX.Y.Z-rc.N`).

Before every release, raise the third-party images to their latest patch version:

- [ ] For each pinned image in `deploy/docker-compose.yml` (PostgreSQL, VictoriaMetrics, VictoriaLogs, ntfy,
  Alloy, docker-socket-proxy, govc-exporter, Wazuh) look up the newest patch release of the same minor and pin
  it (the Dependabot pull requests and the weekly *Image scan* issue list candidates). New minor versions only
  after reading their release notes; Alloy together with `AlloyVersion` in `backend/internal/installer`,
  Wazuh minor/major versions by hand. Keep `THIRD_PARTY.md`, the PostgreSQL service in `ci.yml` and the test
  database command in the READMEs in step.
- [ ] Compare the findings: `scripts/ci/trivy-compose-images.sh deploy/docker-compose.yml report.md` before and
  after, and start the stack once (`docker compose up -d`, all services healthy).

```bash
scripts/release/prepare.sh X.Y.Z   # Unreleased -> X.Y.Z (dated), docker-compose.yml -> images of X.Y.Z
git diff                           # review release notes and upgrade notes
git commit -am "Release X.Y.Z" && git tag -a vX.Y.Z -m "Ironwatch X.Y.Z" && git push origin main vX.Y.Z
```

A release candidate (`scripts/release/prepare.sh X.Y.Z-rc.N`, tag `vX.Y.Z-rc.N`) only switches
`docker-compose.yml` to its images and uses the *Unreleased* changes as notes; it is published as a
pre-release and does not move `X.Y` or `latest`.

The tag starts `.github/workflows/release.yml`: it checks the version (`scripts/release/check.sh`), runs the
full CI, publishes the core and gateway images for amd64 and arm64 to `ghcr.io` (tags `X.Y.Z`, `X.Y` and
`latest`; pre-releases only `X.Y.Z`) and creates the GitHub release with the changelog section as notes and
the deploy bundle (`scripts/release/bundle.sh`). The images are signed keylessly with cosign and carry a build
provenance attestation (see [Operations → Verifying images](docs/en/operations.md#verifying-images)).

---

## Deutsch

Danke für dein Interesse! Fehlerberichte und Ideen sind als GitHub-Issues willkommen. Größere Änderungen bitte
vorher in einem Issue abstimmen.

1. **CLA:** Vor der Annahme des ersten Beitrags muss das [CLA](CLA.md) akzeptiert werden.
2. **Lizenz-Header:** Jede neue Quelldatei beginnt mit dem oben gezeigten SPDX-Header
   (bzw. `#` als Kommentarzeichen in Shell-/YAML-/Alloy-Dateien).
3. **Keine Markennamen im Code:** Produktname, Logo, Farben und Texte kommen aus dem Branding-Profil
   bzw. den i18n-Dateien (`web/src/locales/*.json`). Sichtbare Texte nie fest kodieren.
4. **Sprachen:** Neue Texte immer in `de.json` **und** `en.json` anlegen.
5. **Tests:** `go test ./...` im Ordner `backend/` und `npm run build` im Ordner `web/` müssen durchlaufen.
   Die CI (`.github/workflows/ci.yml`) läuft bei jedem Push und Pull Request und prüft zusätzlich `gofmt`,
   `go vet`, `go mod tidy`, den Race-Detector, den LDAP-Test gegen OpenLDAP (`scripts/ci/ldap-test-server.sh`),
   die erzeugten Alloy-Konfigurationen (`alloy validate`), die Übersetzungen (`npm run check:locales`) und die
   Container-Builds.
6. **Abhängigkeiten:** Neue Abhängigkeiten nur mit AGPL-kompatibler Lizenz (MIT, BSD, Apache 2.0, MPL 2.0,
   LGPL, GPLv3, AGPLv3). Nicht erlaubt: SSPL, BSL, „Commons Clause", NPSL-Einbettung.
7. **Sicherheitslücken** bitte vertraulich melden, siehe [SECURITY.md](SECURITY.md).
8. **Changelog:** Für Nutzer sichtbare Änderungen in [CHANGELOG.md](CHANGELOG.md) unter *Unreleased*
   beschreiben (auf Englisch), mit **Upgrade notes**, wenn vor oder nach dem Update etwas zu tun ist.

**Releases** (Maintainer): Ablauf wie oben im englischen Teil – `scripts/release/prepare.sh X.Y.Z`, prüfen,
committen, Tag `vX.Y.Z` pushen
(Release Candidates: `prepare.sh X.Y.Z-rc.N`, Tag `vX.Y.Z-rc.N`, Notes aus *Unreleased*). Der Workflow `release.yml` prüft die Version, lässt die CI laufen,
veröffentlicht die Images (amd64/arm64) in `ghcr.io`, signiert sie (cosign, schlüssellos) mit
Herkunftsnachweis und legt das GitHub-Release mit Notes und Deploy-Paket an.

Vor jedem Release die Fremd-Images auf die aktuelle Patch-Version heben (Checkliste im englischen Teil):
neueste Patch-Version derselben Minor-Version pinnen, Befunde mit `scripts/ci/trivy-compose-images.sh`
vorher/nachher vergleichen, Stack einmal starten. Alloy nur zusammen mit `AlloyVersion` der Installer, Wazuh-
Minor-/Major-Versionen von Hand.
