# Security and performance review — v1 → v2 (2026-12-16)

> **Point-in-time record.** This review, performed by the AI assistant that wrote the code, covers the v1 → v2
> rewrite and is kept for its measurements and reasoning.
> Its test counts and open items describe that date. Since then, platform interop has been verified in CI, residual
> risk 5 was corrected in the [code review v3](2026-12-16-code-review.md), and the `MLKemKeyPair` span caveat was
> removed after the [independent review of PR #1](2026-12-17-pr-1-independent-review.md). Current state:
> [FIPS203-CONFORMANCE.md](../FIPS203-CONFORMANCE.md) and [VERIFICATION.md](../VERIFICATION.md).
>
> *Edited after the fact:* type names use their current form (`MLKemOneShot` was called `MLKemReference` at the
> time), and residual risk 5 carries the correction made in the v3 review. "v1", "v2" and "v3" are successive
> internal revisions of the code before its first release, not package versions.

**Verdict.** v1 was functionally correct but had real §3.3 hygiene gaps (secrets in GC-movable memory, no finalizer) and was 4–12× slower than necessary. v2 fixes every finding below, stays byte-identical to the independent implementation, and is now **4–12× faster (3.9–12.3× in the table below) with zero allocations per operation**. The remaining risks are inherent to managed code and are listed explicitly.

**Method.**

1. Baseline benchmark (BenchmarkDotNet).
2. Line-by-line review against FIPS 203 §3.3 (destruction of intermediates, internal interfaces) and §7 (input checks), plus a side-channel review (secret-dependent branches, divisions and memory access).
3. Fixes.
4. Re-verification: 243 tests, run three times (AVX2, AVX2 disabled, all hardware intrinsics disabled).
5. Inspection of the JIT's x64 assembly for the secret-handling methods.
6. Same-settings before/after benchmark.

---

## 1. Findings

### Security

| ID | Severity | Finding (v1) | Fix (v2) | Evidence |
|---|---|---|---|---|
| S1 | **Medium** | Secret intermediates (s, e, y, ŝ, w, m′, K′‖r′, J input z‖c, c′, Keccak state) lived in **GC-movable heap arrays**. They were wiped in `finally`, but a compacting GC can copy an array before the wipe and leave an unwiped copy. That breaks the intent of §3.3 ("intermediate data … shall be destroyed"). | All intermediates moved to **stack memory** (`stackalloc`, and a `ref struct` sponge with an `[InlineArray]` state), which the GC never relocates. Long-lived secrets (ŝ, z, seed, encoded dk) go to **pinned-object-heap** arrays. | Benchmarks: **0 B allocated** per encaps/decaps. Code: `KPke`, `MLKemCore`, `Keccak.cs`. |
| S2 | **Medium** | `MLKemKeyPair` had **no finalizer**: a forgotten `Dispose()` left dk in memory indefinitely. | Finalizer as a safety net; wipe is idempotent and thread-safe (`Interlocked.Exchange`). Same pattern on the new `MLKemDecapsulationKey`. | Test `Finalizer_WipesUndisposedKeyPair` reads the internal buffer after GC + finalization and asserts all zeros. |
| S3 | Low | The §7.1 **key-pair check** wasn't available, so there was no way to vet third-party keys or self-test after generation (FIPS 140-3 modules generally need a pair-wise consistency test). | `MLKemOneShot.IsConsistentKeyPair` runs checks 2–4: ek check, dk check, and encaps→decaps comparison. | `KeyPairCheck_AcceptsGenuinePairs_AndRejectsMismatches` |
| S4 | Low | Output buffers could **alias inputs** (e.g. shared secret overlapping the ciphertext), producing silent garbage. | `Overlaps` guards throw `ArgumentException`, matching the BCL `MLKem` behaviour. | `OverlappingBuffers_AreRejected` |
| S5 | Low | A dk whose embedded ek has a coefficient ≥ q passes §7.3, but its public key would then fail §7.2 for any encapsulator. | `ImportDecapsulationKey` also runs §7.2 on the embedded ek. This is **deliberately stricter than the spec** and documented: honestly generated keys always pass. | `ImportDecapsulationKey` |

**Already correct in v1, verified again:**

| Check | Status | Evidence |
|---|---|---|
| **KyberSlash** (variable-time division on secret data in Compress/Decrypt) | Not vulnerable. Division is a multiply plus a branch-free correction. | `DivQ` checked against exact division for all 2²⁴ inputs; JIT asm shows **0 `div` instructions** in `Compress` and `PolynomialToMessage`. |
| Implicit-reject flag never branched on or returned (§6.3) | ✅ | JIT asm of `ConstantTimeSelect`: the mask is built with `neg` + `movzx`; every conditional jump compares lengths or the loop counter. |
| CBD sampling branch-free | ✅ | JIT asm of `Cbd2`: jumps only on loop counters. |
| §7.2 / §7.3 input checks; ciphertext length checked on **every** call | ✅ | Tests. |
| SampleNTT is variable-time only on the public seed ρ; loop unbounded (Appendix B) | ✅ | Code. |
| RNG: OS CSPRNG (`RandomNumberGenerator`) | ✅ | Code. |

### Performance

| ID | Impact | Finding (v1) | Fix (v2) | Measured |
|---|---|---|---|---|
| P1 | **High** | Keccak permutation used a heap `ulong[]` state, `% 5` indexing, bounds checks and per-call allocation. Hashing was ~70% of the run time. | Fully **unrolled permutation with lanes in locals**, generated from the FIPS 202 tables (`tools/keccak_gen.py`); `ref struct` sponge with no allocation. | SHA3-256 over 1184 B: **26.3 → 5.0 µs** |
| P2 | **High** | Matrix Â was regenerated on every encaps/decaps (k² SHAKE128 expansions). | **Cached Â** in `MLKemEncapsulationKey` / `MLKemDecapsulationKey`, which §3.3 explicitly allows. | ~20 µs saved per op at ML-KEM-768 |
| P3 | Medium | The dk hash check (SHA3-256 over ek) ran on every decapsulation. | Runs once at import (§7.3 allows: "need not be performed … with every execution"). | ~5 µs per decaps |
| P4 | Medium | Each operation allocated 20–61 KB. | Zero allocations. | See §2 |
| P5 | Medium | Every multiply did a 64-bit Barrett reduction, and every add/sub reduced. | 16-bit **Montgomery** arithmetic with **lazy reduction**: one reduction per k-term dot product, using the same coefficient bounds as the Kyber reference. | `MultiplyAccumulate` 1.26 → 0.59 µs |
| P6 | Medium | Scalar NTT. | **AVX2/SSE2** for layers with len ≥ 8, plus vector Barrett reduction. **Bit-identical** to the scalar path (tested on 203 random and extreme inputs; Barrett on all 65,536 values). Scalar fallback for ARM64 and older CPUs. | NTT 2.80 → **0.59 µs**; inverse 2.85 → **0.85 µs** |
| P7 | Low | CBD sampling read bits one at a time. | Word-parallel bit counting (the standard Kyber trick). | PRF + CBD → 0.96 µs |
| P8 | Low | Bit-serial ByteEncode/ByteDecode. | 64-bit accumulator; loop count depends only on the public width d. | — |

---

## 2. Benchmarks

Same settings for both versions: BenchmarkDotNet 0.15.8 in-process, 3 warmup + 15 iterations, Intel Xeon @ 2.1 GHz (2 vCPU, AVX2/AVX-512), .NET 11.0.1, Linux.

| Set | Operation | v1 | v2 static API | v2 cached key | Speed-up |
|---|---|---:|---:|---:|---:|
| ML-KEM-512 | KeyGen | 152.5 µs | 31.7 µs | — | 4.8× |
| | Encapsulate | 164.5 µs | 32.3 µs | **21.6 µs** | 5.1× / 7.6× |
| | Decapsulate | 225.5 µs | 48.9 µs | **34.2 µs** | 4.6× / 6.6× |
| ML-KEM-768 | KeyGen | 249.3 µs | 63.8 µs | — | 3.9× |
| | Encapsulate | 268.7 µs | 56.8 µs | **25.9 µs** | 4.7× / **10.4×** |
| | Decapsulate | 299.5 µs | 73.5 µs | **39.6 µs** | 4.1× / **7.6×** |
| ML-KEM-1024 | KeyGen | 327.5 µs | 79.9 µs | — | 4.1× |
| | Encapsulate | 439.4 µs | 79.4 µs | **35.7 µs** | 5.5× / 12.3× |
| | Decapsulate | 435.7 µs | 104.8 µs | **55.9 µs** | 4.2× / 7.8× |

Allocations per encaps/decaps: **v1 20–61 KB → v2 0 B**. KeyGen allocates only the returned key arrays.

In practice: ~25,000 ML-KEM-768 decapsulations per second per core with a cached key.

---

## 3. Verification

| Check | Result |
|---|---|
| Cross-implementation vectors (kyber-py), 10 per parameter set: KeyGen_internal, Encaps_internal, Decaps, implicit rejection. Run through the static API, a seed-imported key and an imported dk. | **150/150 byte-identical** |
| Optimized building blocks against a literal FIPS 203 transcription (`SpecOracle`): NTT, NTT⁻¹ ∘ basemul at k = 4 (lazy-reduction worst case), CBD η = 2 and 3, Compress/Decompress for every x ∈ ℤq, message encoding, bit order of ByteEncode | Pass |
| `MontgomeryReduce` over its entire input range (\|a\| < q·2¹⁵, 218 M values); Barrett and canonical form for every 16-bit value; `DivQ` for all 2²⁴ values | Pass |
| AVX2 NTT / NTT⁻¹ / Barrett bit-identical to scalar | Pass |
| Full suite with `DOTNET_EnableAVX2=0` and with `DOTNET_EnableHWIntrinsic=0` (scalar path end to end) | Pass |
| Keccak against platform SHA3-256/512 and SHAKE128/256: 14 message lengths, uneven absorb and squeeze chunks | Pass |
| Concurrency: 2,000 parallel decapsulations on one key | Pass |
| **Totals** | **243 tests.** Normal run: 234 passed, 9 skipped (the platform-interop tests; this machine has OpenSSL 3.0). Scalar-only runs: 231 passed, 12 skipped (the 3 AVX2-equivalence tests also skip). |

---

## 4. Residual risks (accepted, not fixable in managed code)

1. **No formal constant-time guarantee.** The assembly was inspected only for x64, .NET 11 JIT, fully optimized code. Tier-0 code, ARM64 and future JIT versions were **not** inspected. Mitigation: re-run the disassembly check in CI (`DOTNET_JitDisasm`) and add a dudect-style timing test.
2. **Register spills.** The JIT may spill secrets to stack slots that the explicit wipes don't reach. Unavoidable in C#.
3. **Process memory.** Pinned secrets are still visible to swap, core dumps and debuggers. Use OS controls: disable core dumps, encrypted swap, HSM/KMS for long-term keys.
4. **Physical side channels (power, EM).** No masking. Out of scope for server workloads.
5. ~~**Dispose racing an in-flight `Decapsulate`.**~~ **Corrected in the v3 code review:** the original claim ("wrong result, never a leak") was false. A wipe mid-operation zeroed z, so implicit rejection returned J(0³² ‖ c), a value anyone who knows c can compute. Fixed with lease counting (see `DisposalSafetyTests`). `MLKemKeyPair` hands out spans and remains the caller's responsibility (documented).
6. **Not CMVP-validated.** Official NIST ACVP vectors not yet run, and interop with `System.Security.Cryptography.MLKem` is untested here.

---

## 5. API changes

- **New:**
  - `MLKemEncapsulationKey`: immutable, thread-safe, validated once.
  - `MLKemDecapsulationKey`: `IDisposable`, pinned secrets, finalizer, seed export.
  - `MLKemOneShot.IsConsistentKeyPair`.
- **Unchanged signatures:** the static `MLKemOneShot` API (now allocation-free) and `MLKemKeyPair` (now pinned + finalizer).
- **New exceptions:** `ArgumentException` for overlapping buffers.

## 6. Recommended next steps (ordered by value)

1. **NIST ACVP JSON vectors.** Speed is no longer the bottleneck; audit evidence is.
2. Run `PlatformInteropTests` on OpenSSL ≥ 3.5 or Windows with PQC.
3. Timing-leak test (dudect-style) plus a disassembly check in CI.
4. Optional performance work:
   - 4-way SHAKE128 with `Vector256<ulong>` for matrix expansion (KeyGen ≈ 2×).
   - AVX2 basemul and the len 4/2 NTT layers.
   - ARM64 `AdvSimd` path.
