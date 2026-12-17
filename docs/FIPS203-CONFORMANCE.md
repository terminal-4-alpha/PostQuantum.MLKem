# FIPS 203 conformance checklist

Every algorithm and normative requirement in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (August 13, 2024),
mapped to the code that implements it and the test that verifies it. Test names refer to
`tests/PostQuantum.MLKem.Tests`; code paths are relative to `src/PostQuantum.MLKem`.

Status legend: ✅ implemented and tested · 📝 implemented, verified by code review only · ⚠️ implemented, verification
partial or platform-dependent · ❌ not done.

## Terms

| Term | Meaning |
|---|---|
| ek, dk | Encapsulation key (public) and decapsulation key (secret), in their FIPS 203 encodings |
| d ‖ z | The two 32-byte random seeds of key generation; together, the 64-byte *private seed* |
| u, v | The two parts of a ciphertext (FIPS 203 Algorithm 14); tampering tests cover both |
| Â, ŝ, t̂ | The public matrix, the secret vector and the public vector, in the NTT domain |
| Implicit rejection | On a modified ciphertext, decapsulation returns the pseudorandom value J(z ‖ c) instead of failing (§6.3) |
| KAT | Known-answer test: a byte-exact comparison with [kyber-py](https://github.com/GiacomoPope/kyber-py) 1.2.0, an independent implementation (30 vectors in `TestVectors/`, each with implicit-rejection cases in u and in v) |
| ACVP | NIST's Automated Cryptographic Validation Protocol, which publishes the official test vectors; all 240 ML-KEM cases run in `AcvpVectorTests` (provenance in `TestVectors/acvp/README.md`) |
| Differential | `BouncyCastleDifferentialTests`: for 1,000 fixed and 100 random seeds per parameter set, BouncyCastle 2.7.0 (test-only dependency) must derive identical keys, decapsulate our ciphertexts and we theirs, and return the same implicit-rejection key for a tampered ciphertext |
| Fuzzing | `ParserFuzzTests`: 45,000 deterministic random and mutated inputs at exact, off-by-one and random lengths to every parser (ek and dk import and validation, one-shot decapsulation, ciphertexts, seeds); only `CryptographicException` (or `ArgumentException` for a wrong seed length) may be thrown, and validation must agree with import |
| CMVP | NIST's Cryptographic Module Validation Program (FIPS 140-3 validation) |
| KyberSlash | A class of timing leaks from secret-dependent division in Kyber implementations, avoided here by `Field.DivQ` |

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
| Appendix B — SampleNTT loop not bounded | `Sampling.SampleNtt` (unbounded `while`) | Code review | 📝 |
| Alg. 13 — K-PKE.KeyGen | `Internal/KPke.KeyGen` | KATs: `KeyGenInternal_ProducesIdenticalKeys` | ✅ |
| Alg. 14 — K-PKE.Encrypt | `Internal/KPke.Encrypt` | KATs: `EncapsInternal_ProducesIdenticalCiphertextAndKey` | ✅ |
| Alg. 15 — K-PKE.Decrypt | `Internal/KPke.Decrypt` | KATs: `Decapsulate_RecoversKey_AndImplicitlyRejectsTamperedCiphertext` | ✅ |
| Alg. 16 — ML-KEM.KeyGen_internal | `MLKemCore.KeyGen` | ACVP: `KeyGen_FromSeed_MatchesNist` (75 cases); `KeyGenInternal_ProducesIdenticalKeys`, `KeyObjects_FromSeed_MatchVectors_AndDecapsulate` | ✅ |
| Alg. 17 — ML-KEM.Encaps_internal | `MLKemCore.Encaps` | ACVP: `Encapsulation_Deterministic_MatchesNist` (75 cases); `EncapsInternal_ProducesIdenticalCiphertextAndKey` | ✅ |
| Alg. 18 — ML-KEM.Decaps_internal (implicit rejection) | `MLKemCore.Decaps`, `ConstantTimeSelect` | ACVP: `Decapsulation_MatchesNist`, `Decapsulation_WithKeyObject_MatchesNist` (30 cases each, including modified ciphertexts); `Decapsulate_RecoversKey_AndImplicitlyRejectsTamperedCiphertext` (tampering in u and in v; K̄ also recomputed as SHAKE256(z ‖ c′)), `Vectors_TamperBothCiphertextRegions`, `KeyObjects_FromSeed_MatchVectors_AndDecapsulate`, `KeyObjects_ImportedDecapsulationKey_MatchesVectors` | ✅ |
| Alg. 19 — ML-KEM.KeyGen | `MLKemDecapsulationKey.Generate`, `MLKemOneShot.GenerateKeyPair` | `RoundTrip_*`, package smoke test | ✅ |
| Alg. 20 — ML-KEM.Encaps | `MLKemEncapsulationKey.Encapsulate`, `MLKemOneShot.Encapsulate` | `RoundTrip_*`, `KeyObjects_InteroperateWithStaticApi` | ✅ |
| Alg. 21 — ML-KEM.Decaps | `MLKemDecapsulationKey.Decapsulate`, `MLKemOneShot.Decapsulate` | `RoundTrip_*`, KATs | ✅ |

## Parameters (§8)

| Requirement | Implementation | Verified by | Status |
|---|---|---|---|
| Table 2 — n, q, k, η1, η2, du, dv | `MLKemParameters` | KATs (any wrong value changes the bytes) | ✅ |
| Table 3 — key, ciphertext and shared-secret sizes | `MLKemParameters.*Size` | `Sizes_MatchFips203Table3`, smoke test | ✅ |
| G(d ‖ k) domain separation between parameter sets | `KPke.KeyGen` | `SameSeed_DifferentParameterSets_GiveUnrelatedKeys` | ✅ |
| ML-KEM-768 as the recommended default | Documentation, samples | Code review | 📝 |

## Requirements of §3.3 (implementation requirements)

| Requirement | Implementation | Verified by | Status |
|---|---|---|---|
| Randomness from an approved RBG, strength ≥ 128/192/256 bits | `RandomNumberGenerator.Fill` (OS CSPRNG) | Code review | ⚠️ Approval depends on the OS: Windows CNG and FIPS-mode OpenSSL use SP 800-90A DRBGs; a non-FIPS Linux kernel RNG is strong but not "approved" |
| Input checking before Encaps/Decaps | §7.2/§7.3 checks (below) | see §7 rows | ✅ |
| Destruction of intermediate values | Stack-only intermediates (including Â∘ŝ in key generation), `ZeroMemory` in `finally`; pinned long-lived secrets, only ever copied out; `Dispose` + finalizers (which also mark the key disposed) | `DisposalSafetyTests` (Dispose racing Decapsulate never yields a wrong secret), `KeyLifecycleTests` (deferred wipe, wipe after failed operations, both finalizers), `Finalizer_WipesUndisposedKeyPair`; 0 B allocated per operation (benchmarks) | ⚠️ Best effort: JIT register spills can't be wiped from C# |
| Exception 1 — seed (d, z) may be stored | One 64-byte seed format: `TryExportPrivateSeed`, `MLKemKeyPair.ExportPrivateSeed` → `ImportPrivateSeed`, `GenerateKeyPairFromSeed` | `Seed_RoundTrips_AndReproducesTheKey`, `PrivateSeed_RegeneratesTheSameKeys_InBothKeyTypes`, smoke test | ✅ |
| Exception 2 — matrix Â may be stored | Cached in `MLKemEncapsulationKey` | All key-object tests | ✅ |
| No floating-point arithmetic | Integer-only code | `Assembly_UsesNoFloatingPointArithmetic`: signatures, fields and locals, plus an IL scan for float constants, conversions and calls (its detector is itself tested by `FloatingPointScanner_DetectsFloatsOnTheEvaluationStack`) | ✅ |
| Internal interfaces (§6, K-PKE) not exposed to applications | K-PKE, `Encaps_internal`, `Decaps_internal` are `internal`. `KeyGen_internal` is reachable only as the §3.3 stored-seed expansion of one 64-byte seed. `InternalsVisibleTo` covers the test and benchmark projects, which is a convention and not a security boundary, because the assembly is not strong-named. | `InternalAlgorithms_AreNotReachableByApplications` (structural: no public parameter for d, z or m; encapsulation takes no input besides ek; exactly two seed entry points), `PublicSurface_IsExactlyTheDocumentedTypes` | ✅ |
| Shared secret used directly or via an approved KDF (SP 800-108 / 56C) | Documented: HKDF (SP 800-56C) in README and sample | Sample + smoke test | ✅ (guidance only: the library returns the shared secret) |

## Section 7 checks

| Requirement | Implementation | Verified by | Status |
|---|---|---|---|
| §7.1 key-pair check (ek check, dk check, pair-wise consistency) | `MLKemOneShot.IsConsistentKeyPair` | `KeyPairCheck_AcceptsGenuinePairs_AndRejectsMismatches`, smoke test | ✅ (the optional seed-consistency check 1 is not exposed) |
| §7.2 ek type check + modulus check | `MLKemCore.TryDecodeEncapsulationKey`; on import and on every one-shot `MLKemOneShot.Encapsulate` | ACVP: `EncapsulationKeyCheck_MatchesNist` (30 cases); `Encapsulate_RejectsKeyWithCoefficientOutOfRange`, `Encapsulate_RejectsWrongLengthKey`, `EncapsulationKeyImport_RejectsOutOfRangeCoefficient` | ✅ |
| §7.3 dk type check + hash check | `MLKemCore.HasValidHash`; on import and on every one-shot `MLKemOneShot.Decapsulate` | ACVP: `DecapsulationKeyCheck_MatchesNist` (30 cases, through `IsValidDecapsulationKey`, the one-shot `Decapsulate` and `ImportDecapsulationKey`); `Decapsulate_RejectsDecapsulationKeyWithBadHash`, `ImportDecapsulationKey_RejectsBadHash` | ✅ (`ImportDecapsulationKey` and `IsValidDecapsulationKey` are deliberately stricter and agree: the embedded ek must also pass §7.2; `IsValidDecapsulationKey_AgreesWithImport_OnABadEmbeddedEncapsulationKey`. §7.3 does not check ŝ: a non-canonical ŝ is reduced mod q and exported canonically; `ImportDecapsulationKey_NonCanonicalSecretVector_BehavesIdentically_AndExportsCanonically`) |
| §7.3 ciphertext type check on **every** execution | Length check in both Decapsulate paths | `Ciphertext_WrongLength_IsRejected_EveryCall`, `Decapsulate_RejectsWrongLengthCiphertext` | ✅ |
| §6.3 — the implicit-reject flag is destroyed and never output | Local `bool` → mask, `ConstantTimeSelect` | `ConstantTimeSelect_PicksTheRightSource`; x64 assembly inspected (no branch on the flag) | ⚠️ The assembly check was manual and covered x64 .NET 11 only |

## Known gaps

| Gap | Impact | Next action |
|---|---|---|
| Constant-time behaviour only partly verified by machine | CI checks the machine code for hardware division at every JIT tier, on x64 and ARM64, for .NET 10 and 11 ([constant-time evidence](CONSTANT-TIME.md)). Secret-dependent branches and memory indexes in the machine code are not checked automatically (x64 .NET 11 inspected manually once). The statistical timing test is inconclusive on shared runners. | Run the timing test on a quiet, dedicated machine with 10⁷ or more samples per class; consider an automated branch check of the decapsulation path |
| Register spills | The JIT may copy secrets to registers or stack slots that the explicit wipes cannot reach | None possible in managed code; limit exposure with OS controls (no core dumps, encrypted swap) |
| Physical side channels (power, electromagnetic) | No masking or other countermeasures | Out of scope for server workloads; use hardware-protected modules where this matters |
| No independent human cryptographic review | All reviews so far were done with AI assistance (see [Reviews](reviews/README.md)) | Commission an expert review of `MLKemCore`, `KPke` and `MLKemDecapsulationKey` |
| macOS not verified in CI | The manual macOS job has not completed a run | Run the job (Actions → ci → Run workflow → macos) before relying on macOS |
| Platform interop not tested on ARM64 | The ARM64 runner has OpenSSL 3.0, so the interop tests skip there (they pass on Linux x64 and Windows) | Run on an ARM64 image with OpenSSL 3.5 or later |
| Not a CMVP-validated module | Not acceptable where FIPS 140-3 validation is mandatory | Use `System.Security.Cryptography.MLKem` on a validated OS module in FIPS mode |

Resolved: interop with `System.Security.Cryptography.MLKem` is verified in CI against both OS implementations
(Windows CNG and OpenSSL 3.5 or later): seed import, platform-to-library and library-to-platform, for all three
parameter sets, on .NET 10 and .NET 11, on both the AVX2 and the scalar path. The latest results are in
[VERIFICATION.md](VERIFICATION.md).
