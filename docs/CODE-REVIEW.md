# Review: PostQuantum.MLKem 1.0.0 — five-axis code review (v3)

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
| 5 | Consider | Security / API | `MLKemKeyPair.DecapsulationKey` returns a span over the internal buffer, so disposal can't be made safe for a caller still holding the span. This is inherent to the span design. | ✅ Documented on the type and property; `MLKemDecapsulationKey` is recommended for shared keys. |
| 6 | Nit | Build | CI ran `./build.sh`, which fails if the executable bit is lost (e.g. when committed from Windows). | ✅ CI now runs `bash ./build.sh`. |
| 7 | Nit | Readability | Dead code: `Ntt.IsVectorized` has no callers. | ⏸ **Ask:** remove it? |
| 8 | Consider | Architecture / API | The name `MLKemReference` meant "the stateless span API" but read as "reference implementation, not for production", and renaming after the first publish would be a breaking change. (`MLKem` was ruled out: it collides with `System.Security.Cryptography.MLKem`.) | ✅ Renamed to **`MLKemOneShot`** (owner's decision), using .NET's own term for static one-call crypto APIs such as `SHA256.HashData`. |
| 9 | Consider | API consistency | The seed APIs are asymmetric: `MLKemOneShot.GenerateKeyPairFromSeed(p, d, z)` takes two 32-byte spans, while `MLKemDecapsulationKey.ImportPrivateSeed(p, seed)` takes one 64-byte span. | ⏸ Your call (bundle with #8) |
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
- [ ] No dead code: `Ntt.IsVectorized` (#7) awaiting your decision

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
