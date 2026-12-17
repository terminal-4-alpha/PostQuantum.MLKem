# Review: PostQuantum.MLKem 1.0.0 — five-axis code review (v3) and independent PR review

## Update — independent review of PR #1 (2026-12-17)

Three independent reviewers covered the crypto core, the public API and tests, and build, CI and docs. They raised
11 validated findings on `22ec49a`. All of them, and the optional suggestions listed after the table, are fixed in
this branch.

| # | Finding | Fix |
|---|---|---|
| 1 | Branch commits were not attributed to terminal-4-alpha | History rewritten to the terminal-4-alpha identity; a CI allowlist guard now checks author and committer of every commit |
| 2 | `MLKemKeyPair`'s finalizer could wipe `dk` under a caller still using its span | The span property is gone. Secrets are only copied out (`ExportDecapsulationKey`, `ExportPrivateSeed`) with a post-copy recheck and `GC.KeepAlive` |
| 3 | Public "KeyGen_internal" contradicted the conformance claim; asymmetric seed APIs | One 64-byte private-seed format: `GenerateKeyPairFromSeed(p, privateSeed)` ↔ `ExportPrivateSeed`/`TryExportPrivateSeed` ↔ `ImportPrivateSeed(p, privateSeed)`, documented as §3.3 stored-seed expansion; structural contract test |
| 4 | Publish path: any `v*` tag on any commit, version not from the tag, silent `--skip-duplicate`, long-lived key in job scope | Tag filter `v[0-9]*`, a release gate (semver format, commit on `main`), version from the tag, no `--skip-duplicate`, NuGet Trusted Publishing in a `release` environment, provenance attestation, SHA-pinned actions |
| 5 | Local packages embedded absolute paths and unpushed commit IDs | Every Release build maps paths to `/_/`, the scripts warn when a package isn't publishable, and the README points releases to CI only |
| 6 | `MLKemDecapsulationKey`'s finalizer left the key usable | The finalizer marks the key disposed and drops the leases before wiping |
| 7 | Secret-dependent Â∘ŝ accumulated in caller (heap) memory | Accumulated in a wiped stack buffer; only the public t̂ reaches the caller |
| 8 | `build.sh` broke on bash < 4.4; the runtime check passed with one runtime | Array expansion is safe on bash 3.2, and each runtime is checked separately |
| 9 | `FORBIDDEN_TERMS` visible to every step; guard failed open | Step-scoped secret; required (fails) on release tags, warning otherwise |
| 10 | Test gaps | Rejection vectors now cover the v region and are recomputed as J(z ‖ c′); IL-level float scan with a self-test; lifecycle tests for deferred wipe, failed operations and both finalizers |
| 11 | Stale docs | README, conformance checklist, verification report and changelog updated; REVIEW.md marked historical |

The optional suggestions are also done:

- `IsValidDecapsulationKey` is now exactly as strict as `ImportDecapsulationKey`.
- The missing `<exception>` docs are added.
- `TryExportPrivateSeed` follows the Try pattern.
- The Keccak state is wiped with `ZeroMemory`, which is never elided.
- The CBD buffer is wiped in `finally`.
- A debug assertion checks the lazy-reduction bounds.
- `Ntt.IsVectorized` is removed.
- `persist-credentials: false` is set on checkout.
- Tag runs are never cancelled.
- `EnforceCodeStyleInBuild` is on.
- `SECURITY.md` and `docs/RELEASING.md` are added.
- The vector file ends with a newline.

**Deliberately not done:**

- **Dependabot.** Its commits are authored by `dependabot[bot]` and would break the attribution rule. Action pins are
  updated by hand.
- **Hiding internal members from the shipped XML docs.** This is cosmetic, and the SDK has no switch for it.
- **`PackageValidationBaselineVersion`.** This can only be set once 1.0.0 is published.

---

## Original v3 review

**Scope:** all shipped code (`src/PostQuantum.MLKem`, 13 files, ~2,060 lines), the tests that guard it, and the build/CI files.
**Reviewer caveat:** the reviewer is also the author. The review was deliberately adversarial, and every claimed bug was reproduced by a failing test before it was fixed, but this does not replace an independent review (see "Open items").

## Context
- [x] I understand what this change does and why. The repo packages a managed ML-KEM (FIPS 203) as a reusable NuGet library for .NET 10/11. The review checks it is fit to publish as 1.0.0.

## Findings

| # | Severity | Axis | Finding | Status |
|---|---|---|---|---|
| 1 | **Critical** (only triggered by an app bug) | Security / Correctness | `MLKemDecapsulationKey.Dispose()` racing an in-flight `Decapsulate` wiped z and ŝ mid-operation. Re-encryption then fails, and implicit rejection returns **J(0³² ‖ c)**, a "shared secret" anyone who knows c can compute. Reproduced: **31–40 wrong secrets per 1,200 racing calls**. It also falsified a claim in `REVIEW.md` ("wrong result, never a leak"). | ✅ Fixed: SafeHandle-style lease counting. Operations hold a lease, `Dispose` drops the owner's lease, and the wipe happens when the last lease is released. After the fix: 0 wrong secrets in 13 runs (300 rounds × 4 threads each). Cost: within benchmark noise (ML-KEM-768 decaps 39.6 → 40.5 µs, σ ≈ 1.2 µs). |
| 2 | Required | Correctness (tests) | `Dispose_WipesDecapsulationKey` and `Dispose_DestroysSecrets_AndBlocksFurtherUse` only checked for `ObjectDisposedException`. Their names claimed wiping that nothing verified. | ✅ Renamed to what they test. New tests read the internal buffers and assert zeros for both key types. |
| 3 | Required | Correctness (tests) | No test checked that `ImportDecapsulationKey` → `ExportDecapsulationKey` reproduces the exact bytes. | ✅ Added for all three parameter sets. |
| 4 | Required | Documentation | `REVIEW.md` residual risk #5 understated the race (see #1). | ✅ Corrected, with the reason. |
| 5 | Consider | Security / API | `MLKemKeyPair.DecapsulationKey` returns a span over the internal buffer, so disposal can't be made safe for a caller still holding the span. This is inherent to the span design. | ✅ Superseded by the PR #1 review (finding 2): the span is gone; secrets are copied out. |
| 6 | Nit | Build | CI ran `./build.sh`, which fails if the executable bit is lost (e.g. when committed from Windows). | ✅ CI now runs `bash ./build.sh`. |
| 7 | Nit | Readability | Dead code: `Ntt.IsVectorized` has no callers. | ✅ Removed. |
| 8 | Consider | Architecture / API | The name `MLKemReference` meant "the stateless span API" but read as "reference implementation, not for production", and renaming after the first publish would be a breaking change. (`MLKem` was ruled out: it collides with `System.Security.Cryptography.MLKem`.) | ✅ Renamed to **`MLKemOneShot`** (owner's decision), using .NET's own term for static one-call crypto APIs such as `SHA256.HashData`. |
| 9 | Consider | API consistency | The seed APIs are asymmetric: `MLKemOneShot.GenerateKeyPairFromSeed(p, d, z)` takes two 32-byte spans, while `MLKemDecapsulationKey.ImportPrivateSeed(p, seed)` takes one 64-byte span. | ✅ Resolved: one 64-byte `privateSeed` everywhere (PR #1 review, finding 3). |
| 10 | Nit | Readability | `Ntt.MultiplyAccumulate` overwrites its output (r ← Σ), but the name suggests r +=. A future caller could misuse it. Suggest `DotProduct`. | Open (optional) |
| 11 | Nit | Performance | `ImportDecapsulationKey` hashes ek twice: once for the §7.3 check, once in `MLKemEncapsulationKey.Import`. About 5 µs, once per import. | Open (optional) |
| 12 | FYI | Robustness | `default(KeccakSponge)` has rate 0 and would loop forever in `Absorb`. The type is internal and only built through factory methods. | No action |
| 13 | FYI | Correctness | A malformed dk with non-canonical ŝ coefficients (≥ q) imports correctly (decoded mod q, like the spec), but exports in canonical form, so the bytes differ from the input. This matches the spec's behaviour. | No action |

## Checklist

### Correctness
- [x] Matches the spec: FIPS 203 Algorithms 2–21, §3.3, §7, Table 2/3 (`FIPS203-CONFORMANCE.md`)
- [x] Edge cases handled: wrong lengths, coefficients ≥ q, corrupted hash, overlapping buffers, disposed keys, concurrent disposal (#1)
- [x] Error paths: invalid keys → `CryptographicException`; tampered ciphertext → implicit rejection, never an exception
- [x] Tests cover the change: 256 tests per runtime; the tests that only pretended to check wiping are now real (#2, #3)

### Readability
- [x] Names clear, with two exceptions flagged (#8, #10)
- [x] The non-obvious tricks (Montgomery via mulhi/mullo, `BitCast` mask, `DivQ`) are documented and checked exhaustively
- [x] No dead code: `Ntt.IsVectorized` (#7) removed

### Architecture
- [x] Clear layering: public API → `MLKemCore` → `KPke` → primitives; no cycles; internals not reachable (enforced by a test)
- [x] Zero package dependencies
- [x] Abstraction level fits: two API levels, each justified by measured cost (validate-once saves ~50% per operation)

### Security
- [x] No secrets in code or logs; all inputs validated at the public boundary (§7.2/§7.3, lengths, overlap)
- [x] No secret-dependent branches or divisions (x64 assembly inspected in v2; the core arithmetic is unchanged since)
- [x] Secrets kept out of GC-movable memory, wiped, and now **race-safe on disposal** (#1)
- [x] External data (keys, ciphertexts) treated as untrusted

### Performance
- [x] No unbounded operations on secret data. SampleNTT is unbounded by design (FIPS 203 Appendix B) and only touches the public seed.
- [x] 0 B allocated per encapsulate/decapsulate; the fix (#1) costs nothing measurable

### Verification
- [x] Build: 0 warnings (warnings are errors, latest-recommended analyzers, trim/AOT analyzers)
- [x] Tests: 494 passed / 0 failed on net10.0 + net11.0; 488 passed / 0 failed with AVX2 disabled; 18 skips = platform interop (needs OpenSSL ≥ 3.5)
- [x] Regression tests written first and seen failing (31, 33 and 40 wrong secrets in three runs) before the fix
- [x] Packed library checked through the consumer smoke test: 41/41 on .NET 10, .NET 11 and Native AOT

## Verdict
- [x] **Approve.** All Critical and Required findings are fixed and verified. Items 7–9 need a decision from you before the first publish; 10–11 are optional.

## Open items (not verifiable by this reviewer)
- **Independent review.** An author's review can't catch the author's blind spots. Before publishing, have someone else review the code (a colleague, or a separate reviewer agent if you ask for one), focusing on `MLKemCore`, `KPke` and `MLKemDecapsulationKey`.
- **CI coverage.** Windows (including the platform-interop tests) and Linux x64/ARM64 run on every PR; macOS is manual because of GitHub runner capacity. NIST ACVP vectors are still to do (see `FIPS203-CONFORMANCE.md`).

## Change description (for the commit)

```
Make MLKemDecapsulationKey safe against Dispose racing in-flight operations

Dispose() wiped ŝ and z while Decapsulate could still be running on another
thread. With z zeroed, implicit rejection returned J(0^32 || c), a shared
secret computable by anyone holding c. Reproduced by DisposalSafetyTests
(31-40 wrong secrets per run).

Operations now hold a lease (same scheme as SafeHandle); Dispose releases the
owner's lease and the secrets are wiped when the last lease is released.
Calls started after Dispose throw ObjectDisposedException. No measurable cost
(ML-KEM-768 decaps 39.6 -> 40.5 us, within noise).

Also: replace two tests whose names claimed to verify wiping with tests that
do, add an import/export round-trip test, document the span-lifetime caveat on
MLKemKeyPair, run build.sh through bash in CI, and correct REVIEW.md.
```
