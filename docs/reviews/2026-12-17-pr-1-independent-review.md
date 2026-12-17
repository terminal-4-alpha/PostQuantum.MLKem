# Independent review of PR #1 (2026-12-17)

**Reviewed:** `feature/mlkem-1.0.0` at `22ec49a` against `main` at `bc80a6a`. (`22ec49a` predates the commit-metadata
correction of finding 1; the same content is now commit `15cdf79`.)
**Reviewers:** three independent AI review agents, each without access to the session that wrote the code, working
read-only, one per area:

- the cryptographic core, against FIPS 203 (Algorithms 2–21, §3.3, §7.1–7.3, Appendices A and B)
- the public API, key lifecycle and tests
- build, packaging, CI and supply chain, and documentation

**Axes:** standards, specification, bugs, quality, security. Duplicate findings were merged, and every finding was
checked against the code before it was accepted.

**Outcome:** changes requested. All 11 findings were then fixed on the same branch; CI passed on Linux x64, Linux
ARM64 and Windows (see [VERIFICATION.md](../VERIFICATION.md)).

## What held up

- Arithmetic, NTT (scalar and AVX2), sampling, encoding, K-PKE and implicit rejection match the specification.
- The constant-time division avoids KyberSlash-style timing leaks.
- The lease counting that makes `Dispose` safe against in-flight operations had no defects.
- Smoke-test isolation, package assets, Source Link and the workflow's `permissions` were sound.

## Findings and fixes

Priorities use the P0–P4 scale of Google's issue tracker: P0 needs an immediate response, P1 quick action, P2 a
fix in a reasonable time, P3 a fix when able, and P4 is an eventual improvement.

| # | Priority | Finding | Fix |
|---|---|---|---|
| 1 | P1, blocking | Commit metadata did not match the PR's stated attribution (terminal-4-alpha). | Commit metadata corrected; CI now enforces attribution on every commit. |
| 2 | P2, blocking | `MLKemKeyPair` exposed its decapsulation key as a span. If the pair became unreachable while the span was still in use, the finalizer could zero the key mid-decapsulation, and implicit rejection would return J(0³² ‖ c), which an attacker can compute. | The span property is removed. Secrets are only copied out (`ExportDecapsulationKey`, `ExportPrivateSeed`), with a fenced re-check after the copy and `GC.KeepAlive`. |
| 3 | P2, blocking | `GenerateKeyPairFromSeed(p, d, z)` was public and documented as ML-KEM.KeyGen_internal, contradicting the claim that internal algorithms are not exposed. The seed APIs also had two different shapes. | One 64-byte private-seed format everywhere, documented as the stored-seed expansion that FIPS 203 §3.3 and §7.1 permit. A structural test replaces the name-based one. |
| 4 | P2, blocking | The publish job ran for any `v*` tag on any commit, always published `VersionPrefix` whatever the tag said, turned duplicates into a silent no-op, and exposed a long-lived API key to every step of the job. | Release gate (semver tag on a commit on `main`), version taken from the tag, no `--skip-duplicate`, NuGet Trusted Publishing in a protected `release` environment, build-provenance attestation, SHA-pinned actions. |
| 5 | P2, blocking | Locally packed packages embedded absolute build paths (which can contain a user name) and commit IDs that did not exist on GitHub, while the README suggested publishing them. | Every Release build maps paths to `/_/`. The build scripts warn when a package isn't publishable, and the docs require CI-built packages for releases. |
| 6 | P3 | `MLKemDecapsulationKey`'s finalizer wiped the secrets without marking the key disposed, so use after finalization computed with zeroed secrets. | The finalizer marks the key disposed and drops the leases before wiping. |
| 7 | P3 | Key generation accumulated the secret-dependent Â∘ŝ in a caller buffer that can live on the GC heap. | Accumulated in a wiped stack buffer; only the public t̂ reaches the caller. |
| 8 | P3 | `build.sh` aborted on bash < 4.4 (stock macOS), and its runtime check passed with only one of the two runtimes. | Bash 3.2-safe array expansion; each runtime checked separately. |
| 9 | P3 | The `FORBIDDEN_TERMS` secret was visible to every build step, and the guard skipped silently when the secret was missing. | The secret is scoped to the guard step and required on release tags. |
| 10 | P3 | Test gaps: rejection vectors only tampered with the u region; the float check missed floats on the IL stack; no tests for the deferred wipe, failed operations or the decapsulation key's finalizer. | Vectors extended to the v region and checked against J(z ‖ c′); IL-level float scan with a self-test; lifecycle tests for every wipe path. |
| 11 | P3 | Stale documentation (file names, test counts, an overstated memory claim, open items already closed). | Documentation revised. |

## Optional suggestions

Done:

- `IsValidDecapsulationKey` is now exactly as strict as `ImportDecapsulationKey`.
- Missing `<exception>` documentation added; `TryExportPrivateSeed` follows the Try pattern.
- The Keccak state is wiped with `CryptographicOperations.ZeroMemory`; the CBD buffer is wiped in `finally`.
- Debug-only assertions check the lazy-reduction bounds; dead code (`Ntt.IsVectorized`) removed.
- `persist-credentials: false` on checkout; release runs are never cancelled; `.editorconfig` rules enforced in the build.
- `SECURITY.md` and a release guide added; the vector file ends with a newline.

Not done, deliberately:

- **Dependabot.** Its commits are authored by a bot account, which the attribution rule forbids. Action pins are
  updated by hand.
- **Hiding internal members from the shipped XML documentation.** Cosmetic, and the SDK has no switch for it.
- **`PackageValidationBaselineVersion`.** It can only be set once 1.0.0 is published.

## Not covered by this review

- macOS (the CI job is manual) and the publish job, which runs only for a release tag.
- Repository settings: secrets, environments and rulesets were not visible to the reviewers.
- NIST ACVP vectors and an automated timing test (see [Known gaps](../FIPS203-CONFORMANCE.md#known-gaps)).
