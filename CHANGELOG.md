# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

The first release, planned as 1.0.0.

### Added

- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203): key generation, encapsulation, decapsulation.
- `MLKemDecapsulationKey` / `MLKemEncapsulationKey`: key objects that are validated and expanded once; thread-safe,
  with allocation-free encapsulation and decapsulation through the span overloads.
- `MLKemOneShot`: one-shot, span-based operations on encoded keys, with the FIPS 203 §7 input checks and the §7.1
  key-pair check.
- One private-seed format across the API: `MLKemKeyPair.ExportPrivateSeed` and `MLKemDecapsulationKey.TryExportPrivateSeed`
  export the 64-byte private seed; `MLKemOneShot.GenerateKeyPairFromSeed` and `MLKemDecapsulationKey.ImportPrivateSeed`
  restore from it (FIPS 203 §3.3 stored-seed expansion).
- AVX2-accelerated NTT on x64, with a bit-identical scalar fallback (ARM64, older CPUs).
- Targets `net10.0` and `net11.0`; trim- and Native-AOT-compatible; no dependencies.
- Encryption sample (`samples/PostQuantum.MLKem.Samples.Encryption`): messages and files with ML-KEM → HKDF-SHA256 →
  AES-256-GCM, streaming in authenticated chunks, tamper-detection scenarios, `keygen`/`encrypt`/`decrypt` CLI.
- Output policy, enforced by the build: the library never logs; nothing in the repository uses `Console`; the
  samples and the smoke test log through `Microsoft.Extensions.Logging` ([docs/LOGGING.md](docs/LOGGING.md)).
- Verification: all 240 NIST ACVP vectors, differential tests against BouncyCastle, and deterministic fuzzing of every
  parser run in the test suite; CI hardened (attribution guard, CodeQL pinned and building C# for real).
- Constant-time evidence in CI: the library's machine code is checked for hardware division at every JIT tier, on x64
  and ARM64, for .NET 10 and 11; a dudect-style timing test runs weekly, report only ([docs/CONSTANT-TIME.md](docs/CONSTANT-TIME.md)).
- One-command build/verify/pack scripts (`build.sh`, written for bash 3.2 or later; `build.ps1`), consumer smoke test against the packed
  `.nupkg`, CI on Linux x64/ARM64 and Windows.
- Release pipeline: tag-driven, main-only, version taken from the tag, NuGet Trusted Publishing behind a protected
  environment, build-provenance attestation, SHA-pinned actions (`docs/RELEASING.md`).
- Documentation: package guide, FIPS 203 conformance checklist, verification report, release guide, security policy, review records.

### Security

- Secret intermediates live on the stack, including the secret-dependent product computed during key generation;
  long-lived secrets live in pinned arrays, wiped on `Dispose` and by finalizers.
- `MLKemKeyPair` only hands out copies of its secrets (`ExportDecapsulationKey`, `ExportPrivateSeed`), so neither
  `Dispose` nor the finalizer can wipe a key that a caller is still using.
- `MLKemDecapsulationKey` is safe against `Dispose` racing in-flight operations (lease counting), and its finalizer
  marks the key disposed, so use after finalization throws instead of computing with zeroed secrets (which would
  yield an attacker-computable implicit-rejection key).
- No secret-dependent branches or divisions in the source (x64 JIT output of .NET 11 inspected manually); no
  floating point anywhere in the compiled IL (checked by a test).
- Release packages carry machine-independent paths only (`/_/…`).

[Unreleased]: https://github.com/terminal-4-alpha/PostQuantum.MLKem/commits/main
