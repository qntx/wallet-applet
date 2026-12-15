<!--
SPDX-FileCopyrightText: 2026 QuantX
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Releases

Tag `v<version>` (the `version` in `gradle.properties`) runs `release.yml`. First the `gate`
job calls `ci.yml` as a workflow — REUSE lint, Spotless, build + all tests, the noble
differential, reproducible CAP and card-sim, PIT, the SBOM, `dist`, both vector generators,
the hand-mutant shards, and the single-fault gate sweep (its own job; `build` runs the woven
fault tests and the sweep's release-predicate self-checks via `faultGates`) must pass on the
tagged commit. Then
the `release` job checks the tag equals the version,
refuses the tag unless a committed real-card record
[`realcard/<cap-sha256>.txt`](../realcard/) passes `./gradlew :tests:checkRealCardRecord`:
the record's `cap` is the released CAP's sha256, its `commit` an ancestor of the tag and
its five `tree-*` lines the tagged `tests`/`applet`/`host`/`sim`/`buildSrc` trees, its
`params` the release parameters, `failed 0`, every `suite.txt` class PASS or SKIP with
SKIP only for `Flow`/`Nvm`/`Tearing`, and `InstallRealCardTest` PASS. It rebuilds `build/dist/` with toolchain auto-download off (the
JDK comes only from setup-java), proves the rebuilt CAP is byte-identical to the released one,
verifies `SHA256SUMS`, attests build provenance and publishes a GitHub release:

- `qntx-card.cap` — the one CAP (package `F0716E747800`)
- `card-sim.jar` — the simulator
- `vectors.zip` — `spec/vectors` plus its MIT/Apache-2.0 licenses
- `qntx-card-<version>.zip` — the `qntx-card` tool distribution
- `qntx-card.cdx.json` — the aggregate CycloneDX SBOM
- `SHA256SUMS` — `<sha256>  <name>` for every other file

Verify a downloaded release:

```bash
cd dist
sha256sum -c SHA256SUMS
gh attestation verify qntx-card.cap --repo qntx/wallet-applet
```

qntx/wallet CI pins a release tag and the `card-sim.jar` SHA-256 from `SHA256SUMS`; the
simulator is not hardware evidence.
