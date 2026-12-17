# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] — Unreleased

### Added
- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203): key generation, encapsulation, decapsulation.
- `MLKemDecapsulationKey` / `MLKemEncapsulationKey`: validated-once, pre-expanded key objects (thread-safe, allocation-free operations).
- `MLKemOneShot`: stateless span-based API, FIPS 203 §7 input checks, §7.1 key-pair check.
- One private-seed format across the API: `MLKemKeyPair.ExportPrivateSeed` and `MLKemDecapsulationKey.TryExportPrivateSeed`
  export the 64-byte seed d ‖ z; `MLKemOneShot.GenerateKeyPairFromSeed` and `MLKemDecapsulationKey.ImportPrivateSeed`
  restore from it (FIPS 203 §3.3 stored-seed expansion).
- AVX2-accelerated NTT on x64 (AVX2 with 128-bit lanes for the last layers) with a bit-identical scalar fallback (ARM64, older CPUs).
- Targets `net10.0` and `net11.0`; trim- and Native-AOT-compatible; no dependencies.
- Encryption sample (`samples/PostQuantum.MLKem.Samples.Encryption`): messages and files with ML-KEM → HKDF-SHA256 →
  AES-256-GCM, streaming in authenticated chunks, tamper-detection scenarios, `keygen`/`encrypt`/`decrypt` CLI.
- One-command build/verify/pack scripts (`build.sh`, bash 3.2+; `build.ps1`), consumer smoke test against the packed
  `.nupkg`, CI on Linux x64/ARM64 and Windows.
- Release pipeline: tag-driven, main-only, version taken from the tag, NuGet Trusted Publishing behind a protected
  environment, build-provenance attestation, SHA-pinned actions (`docs/RELEASING.md`).
- Documentation: package README, FIPS 203 conformance checklist, code reviews, verification report, release guide, security policy.

### Security
- Secret intermediates live on the stack, including Â∘ŝ during key generation; long-lived secrets live in pinned
  arrays, wiped on `Dispose` and by finalizers.
- `MLKemKeyPair` copies secrets out (`ExportDecapsulationKey`, `ExportPrivateSeed`) instead of handing out a span over
  its buffer, so neither `Dispose` nor the finalizer can wipe a key under a caller still using it.
- `MLKemDecapsulationKey` is safe against `Dispose` racing in-flight operations (lease counting), and its finalizer
  marks the key disposed, so use after finalization throws instead of computing with zeroed secrets. Before these
  fixes, both situations could yield an attacker-computable implicit-rejection key J(0³² ‖ c).
- No secret-dependent branches or divisions (verified in x64 JIT output for .NET 11); no floating point anywhere in
  the compiled IL (checked by a test).
- Release packages carry machine-independent paths only (`/_/…`), and CI rejects commits not attributed to the
  project account.
