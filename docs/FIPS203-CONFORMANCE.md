# FIPS 203 conformance checklist

Every algorithm and normative requirement in FIPS 203 (August 13, 2024 edition, with the August 22, 2024 minor corrections), mapped to the code that
implements it and the test that proves it. Test names refer to `tests/PostQuantum.MLKem.Tests`.
"KAT" = byte-exact comparison with kyber-py, an independent implementation (30 vectors, see `TestVectors/`).

Status legend: ✅ implemented and tested · ⚠️ implemented, verification partial or platform-dependent · ❌ not done.

## Algorithms

| FIPS 203 | Implementation | Verified by | Status |
|---|---|---|---|
| Alg. 2 — XOF incremental API (SHAKE128) | `Internal/Keccak.cs` — `KeccakSponge.Shake128`, `Absorb`, `Squeeze` | `Shake_IncrementalSqueeze_MatchesPlatformOneShot` (against the platform SHAKE128, uneven chunks) | ✅ |
| Eq. 4.2–4.5 — PRF, H, J, G | `KeccakSponge.Shake256`, `Sha3_256`, `Sha3_512` | `Sha3_MatchesPlatformImplementation`, `Shake_…`, plus all KATs | ✅ |
| Alg. 3–4 — BitsToBytes / BytesToBits | Folded into `Encoding.ByteEncode/ByteDecode` (64-bit accumulator) | `ByteEncode_MatchesSpecBitOrder_AndRoundTrips` (bit-by-bit check of the Alg. 5 bit order) | ✅ |
| Alg. 5 — ByteEncode_d | `Encoding.ByteEncode` | `ByteEncode_MatchesSpecBitOrder_AndRoundTrips` (d = 1, 4, 5, 10, 11, 12) | ✅ |
| Alg. 6 — ByteDecode_d (mod q for d = 12) | `Encoding.ByteDecode` | `ByteEncode_…_AndRoundTrips`, `ByteDecode12_ReducesOutOfRangeValuesModuloQ` | ✅ |
| Eq. 4.7–4.8 — Compress_d / Decompress_d | `Encoding.Compress/Decompress` (constant-time `Field.DivQ`) | `CompressAndDecompress_MatchSpecForEveryElement` (every x ∈ ℤq), `DivQ_IsExactOverEntireDomain` | ✅ |
| Alg. 7 — SampleNTT | `Sampling.SampleNtt` | `SampleNtt_MatchesSpecAlgorithm7` (platform SHAKE128 + literal 3-byte loop) | ✅ |
| Alg. 8 — SamplePolyCBD_η | `Sampling.SampleCbd` (word-parallel) | `SampleCbd_MatchesSpecAlgorithm8` (η = 2, 3) | ✅ |
| Alg. 9 — NTT | `Ntt.Forward` (AVX2 / scalar) | `ForwardNtt_MatchesSpec`, `Avx2Forward_IsBitIdenticalToScalar` | ✅ |
| Alg. 10 — NTT⁻¹ | `Ntt.InverseToMont` (AVX2 / scalar) | `MultiplyAccumulate_ThenInverse_MatchesSpecForVectorsOfFour`, `Avx2Inverse_IsBitIdenticalToScalar` | ✅ |
| Alg. 11–12 — MultiplyNTTs / BaseCaseMultiply | `Ntt.MultiplyAccumulate` (lazy reduction) | `MultiplyAccumulate_…`, `NttPipeline_MatchesSchoolbookNegacyclicProduct` | ✅ |
| Appendix A — ζ and γ tables | `Ntt.ZetasMont`, `Ntt.GammasMont` (Montgomery form) | `ZetaTables_MatchFips203AppendixA` (all 128 + 128 entries) | ✅ |
| Appendix B — SampleNTT loop not bounded | `Sampling.SampleNtt` (unbounded `while`) | Code review | ✅ |
| Alg. 13 — K-PKE.KeyGen | `Internal/KPke.KeyGen` | KATs: `KeyGenInternal_ProducesIdenticalKeys` | ✅ |
| Alg. 14 — K-PKE.Encrypt | `Internal/KPke.Encrypt` | KATs: `EncapsInternal_ProducesIdenticalCiphertextAndKey` | ✅ |
| Alg. 15 — K-PKE.Decrypt | `Internal/KPke.Decrypt` | KATs: `Decapsulate_RecoversKey_AndImplicitlyRejectsTamperedCiphertext` | ✅ |
| Alg. 16 — ML-KEM.KeyGen_internal | `MLKemCore.KeyGen` | `KeyGenInternal_ProducesIdenticalKeys`, `KeyObjects_FromSeed_MatchVectors_AndDecapsulate` | ✅ |
| Alg. 17 — ML-KEM.Encaps_internal | `MLKemCore.Encaps` | `EncapsInternal_ProducesIdenticalCiphertextAndKey` | ✅ |
| Alg. 18 — ML-KEM.Decaps_internal (implicit rejection) | `MLKemCore.Decaps`, `ConstantTimeSelect` | `Decapsulate_RecoversKey_AndImplicitlyRejectsTamperedCiphertext`, `KeyObjects_*_MatchVectors` | ✅ |
| Alg. 19 — ML-KEM.KeyGen | `MLKemDecapsulationKey.Generate`, `MLKemOneShot.GenerateKeyPair` | `RoundTrip_*`, package smoke test | ✅ |
| Alg. 20 — ML-KEM.Encaps | `MLKemEncapsulationKey.Encapsulate`, `MLKemOneShot.Encapsulate` | `RoundTrip_*`, `KeyObjects_InteroperateWithStaticApi` | ✅ |
| Alg. 21 — ML-KEM.Decaps | `MLKemDecapsulationKey.Decapsulate`, `MLKemOneShot.Decapsulate` | `RoundTrip_*`, KATs | ✅ |

## Parameters (§8)

| Requirement | Implementation | Verified by | Status |
|---|---|---|---|
| Table 2 — n, q, k, η1, η2, du, dv | `MLKemParameters` | KATs (any wrong value changes the bytes) | ✅ |
| Table 3 — key, ciphertext and shared-secret sizes | `MLKemParameters.*Size` | `Sizes_MatchFips203Table3`, smoke test | ✅ |
| G(d ‖ k) domain separation between parameter sets | `KPke.KeyGen` | `SameSeed_DifferentParameterSets_GiveUnrelatedKeys` | ✅ |
| ML-KEM-768 as the recommended default | Documentation, samples | — | ✅ |

## Requirements of §3.3 (implementation requirements)

| Requirement | Implementation | Verified by | Status |
|---|---|---|---|
| Randomness from an approved RBG, strength ≥ 128/192/256 bits | `RandomNumberGenerator.Fill` (OS CSPRNG) | Code review | ⚠️ Approval depends on the OS: Windows CNG and FIPS-mode OpenSSL use SP 800-90A DRBGs; a non-FIPS Linux kernel RNG is strong but not "approved" |
| Input checking before Encaps/Decaps | §7.2/§7.3 checks (below) | see §7 rows | ✅ |
| Destruction of intermediate values | Stack-only intermediates, `ZeroMemory` in `finally`; pinned long-lived secrets; `Dispose` + finalizers | `DisposalSafetyTests` (buffers zeroed; Dispose racing Decapsulate never yields a wrong secret), `Finalizer_WipesUndisposedKeyPair`; 0 B allocated per operation (benchmarks) | ⚠️ Best effort: JIT register spills can't be wiped from C# |
| Exception 1 — seed (d, z) may be stored | `TryExportPrivateSeed`, `ImportPrivateSeed` | `Seed_RoundTrips_AndReproducesTheKey`, smoke test | ✅ |
| Exception 2 — matrix Â may be stored | Cached in `MLKemEncapsulationKey` | All key-object tests | ✅ |
| No floating-point arithmetic | Integer-only code | `Assembly_UsesNoFloatingPointTypes` (compiled assembly), source grep | ✅ |
| Internal interfaces (§6, K-PKE) not exposed to applications | `internal` types, `InternalsVisibleTo` for tests only | `InternalAlgorithms_AreNotReachableByApplications`, `PublicSurface_IsExactlyTheDocumentedTypes` | ✅ |
| Shared secret used directly or via an approved KDF (SP 800-108 / 56C) | Documented: HKDF (SP 800-56C) in README and sample | Sample + smoke test | ✅ (guidance) |

## Section 7 checks

| Requirement | Implementation | Verified by | Status |
|---|---|---|---|
| §7.1 key-pair check (ek check, dk check, pair-wise consistency) | `MLKemOneShot.IsConsistentKeyPair` | `KeyPairCheck_AcceptsGenuinePairs_AndRejectsMismatches`, smoke test | ✅ (the optional seed-consistency check 1 is not exposed) |
| §7.2 ek type check + modulus check | `MLKemCore.TryDecodeEncapsulationKey`; on import and on every stateless `Encapsulate` | `Encapsulate_RejectsKeyWithCoefficientOutOfRange`, `Encapsulate_RejectsWrongLengthKey`, `EncapsulationKeyImport_RejectsOutOfRangeCoefficient` | ✅ |
| §7.3 dk type check + hash check | `MLKemCore.HasValidHash`; on import and on every stateless `Decapsulate` | `Decapsulate_RejectsDecapsulationKeyWithBadHash`, `ImportDecapsulationKey_RejectsBadHash` | ✅ (deliberately stricter: the embedded ek must also pass §7.2) |
| §7.3 ciphertext type check on **every** execution | Length check in both Decapsulate paths | `Ciphertext_WrongLength_IsRejected_EveryCall`, `Decapsulate_RejectsWrongLengthCiphertext` | ✅ |
| §6.3 — the implicit-reject flag is destroyed and never output | Local `bool` → mask, `ConstantTimeSelect` | `ConstantTimeSelect_PicksTheRightSource`; x64 assembly inspected (no branch on the flag) | ⚠️ The assembly check was manual and covered x64 .NET 11 only |

## Known gaps

| Gap | Impact | Next action |
|---|---|---|
| NIST ACVP / CAVP official vectors not run | Correctness rests on an independent implementation, literal spec transcriptions and the Appendix A tables, not on NIST's own vectors | Import the ACVP `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` JSON files and run them |
| Interop with `System.Security.Cryptography.MLKem` on Linux (OpenSSL ≥ 3.5) | ✅ **Verified on Windows** (GitHub Actions `windows-latest`, CNG ML-KEM): the seed-import, platform→library and library→platform tests passed for all three parameter sets on .NET 10 and 11, with both AVX2 and scalar paths. Not yet run against OpenSSL ≥ 3.5. | Optional: add a Linux CI job on an image with OpenSSL ≥ 3.5 |
| Constant-time behaviour not checked automatically | Regression risk with future JIT versions | Add a dudect-style timing test and a `DOTNET_JitDisasm` check in CI |
| Not a CMVP-validated module | Not acceptable where FIPS 140-3 validation is mandatory | Use the OS provider (`System.Security.Cryptography.MLKem`) there |
