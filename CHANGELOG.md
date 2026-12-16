# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-12-16

### Added
- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203): key generation, encapsulation, decapsulation.
- `MLKemDecapsulationKey` / `MLKemEncapsulationKey`: validated-once, pre-expanded key objects (thread-safe, allocation-free operations).
- `MLKemReference`: stateless span-based API, FIPS 203 §7 input checks, §7.1 key-pair check.
- AVX2/SSE2-accelerated NTT on x64 with a bit-identical scalar fallback (ARM64, older CPUs).
- Targets `net10.0` and `net11.0`; trim- and Native-AOT-compatible; no dependencies.
- One-command build/verify/pack scripts (`build.sh`, `build.ps1`), consumer smoke test against the packed `.nupkg`, CI workflow.
- Documentation: package README, FIPS 203 conformance checklist, security & performance review, verification report.

### Security
- Secret intermediates live on the stack; long-lived secrets in pinned arrays, wiped on `Dispose` and by finalizers.
- No secret-dependent branches or divisions (verified in x64 JIT output for .NET 11).
- `MLKemDecapsulationKey` is safe against `Dispose` racing in-flight operations (lease counting); before the fix, such a race could return an attacker-computable implicit-rejection key.
