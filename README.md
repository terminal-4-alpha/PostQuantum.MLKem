# PostQuantum.MLKem — ML-KEM (FIPS 203) for .NET

[![ci](https://github.com/terminal-4-alpha/PostQuantum.MLKem/actions/workflows/ci.yml/badge.svg)](https://github.com/terminal-4-alpha/PostQuantum.MLKem/actions/workflows/ci.yml)

Managed, allocation-free implementation of **ML-KEM-512 / 768 / 1024** (FIPS 203) packaged as a NuGet library
for **.NET 10 (LTS) and .NET 11**. Portable (no OS crypto provider required), AVX2-accelerated on x64,
trim- and Native-AOT-compatible, zero dependencies.

| | |
|---|---|
| Package | `PostQuantum.MLKem` 1.0.0 — `lib/net10.0`, `lib/net11.0`, XML docs, symbols (`.snupkg`) |
| Speed (ML-KEM-768, cached key, Xeon 2.1 GHz) | encapsulate ≈ 26 µs, decapsulate ≈ 40 µs, 0 B allocated |
| Verification | 299 tests × 2 runtimes on Linux x64/ARM64 and Windows; byte-exact vectors from an independent implementation; interop with the OS ML-KEM (Windows CNG, OpenSSL ≥ 3.5); FIPS 203 checklist; consumer smoke test incl. Native AOT; runnable encryption sample |
| Docs | [Package README](docs/PACKAGE.md) · [Encryption sample](samples/PostQuantum.MLKem.Samples.Encryption/README.md) · [FIPS 203 conformance](docs/FIPS203-CONFORMANCE.md) · [Code review](docs/CODE-REVIEW.md) · [Verification report](docs/VERIFICATION.md) · [Releasing](docs/RELEASING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [Initial review (historical)](docs/REVIEW.md) |

> **When not to use it.** This is not a CMVP-validated module. Where `System.Security.Cryptography.MLKem.IsSupported`
> is true (OpenSSL ≥ 3.5, Windows with PQC) and FIPS 140-3 validation matters, use the built-in type. Use this
> package for portability (macOS, older OpenSSL), tests and interoperability.

## 1. Build it (one command)

Prerequisites: .NET SDK 11.0.100+ plus the .NET 10 runtime (the tests run on both).

```bash
./build.sh            # Linux / macOS
./build.ps1           # Windows / PowerShell 7+
./build.sh --aot      # also publish and run the smoke test as a Native AOT binary
./build.sh --version-suffix preview.1   # → 1.0.0-preview.1
./build.sh --version 1.2.3              # explicit version (what CI does for a v1.2.3 tag)
```

Each run executes, and stops at the first failure:

1. Restore and build (warnings and `.editorconfig` style violations are errors; trim/AOT analyzers on).
2. All unit tests on net10.0 and net11.0.
3. On x64 hosts, the same tests again with AVX2 disabled, to exercise the scalar path used on ARM64.
4. Every scenario of the [encryption sample](samples/PostQuantum.MLKem.Samples.Encryption/README.md), on both runtimes.
5. Pack `artifacts/packages/PostQuantum.MLKem.<version>.nupkg` (+ `.snupkg`), with NuGet package validation, and print its SHA-256.
6. A consumer smoke test that **installs that `.nupkg`** into a separate app and runs 44 checks (known answers, round trips, error behaviour, thread safety) on both runtimes.

`build.sh` runs on bash 3.2 or later, so it works with the stock `/bin/bash` on macOS.

## 2. Use it in another project

**Local feed (no publishing needed):**

```bash
# once per consuming solution
dotnet new nugetconfig
dotnet nuget add source /path/to/MLKem/artifacts/packages --name mlkem-local --configfile nuget.config
dotnet add package PostQuantum.MLKem
```

**Shared feeds and nuget.org: publish CI-built packages only.** A local package is fine for local testing, but its
Source Link commit may not exist on GitHub, and the build script warns about that. Releases go through CI: push a
`v1.2.3` tag on a commit on `main`, and the workflow builds, verifies and publishes it with NuGet Trusted Publishing
(no stored API key). The steps and the one-time setup are in [docs/RELEASING.md](docs/RELEASING.md).

The CI workflow (`.github/workflows/ci.yml`) builds and tests on Linux x64, Linux ARM64 and Windows for every PR. It
also checks that every commit is attributed to terminal-4-alpha and scans for forbidden terms. A macOS run is
available on demand (Actions → ci → Run workflow).

**Minimal usage:**

```csharp
using PostQuantum.MLKem;

using MLKemDecapsulationKey recipient = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
byte[] publicKey = recipient.EncapsulationKey.ExportEncapsulationKey();

MLKemEncapsulationKey sender = MLKemEncapsulationKey.Import(MLKemParameters.MLKem768, publicKey);
sender.Encapsulate(out byte[] ciphertext, out byte[] senderSecret);

byte[] recipientSecret = recipient.Decapsulate(ciphertext);   // == senderSecret → derive keys with HKDF
```

**Encrypting data.** ML-KEM only agrees on a secret, so encryption means ML-KEM, then HKDF, then AES-256-GCM. The
[encryption sample](samples/PostQuantum.MLKem.Samples.Encryption/README.md) implements this for messages and files.
It includes a copy-ready `HybridEncryption` class, tamper-detection demos and a small `keygen`/`encrypt`/`decrypt` CLI.

The full API guide (which type to use, key storage, sizes, error behaviour, AOT note) is in [docs/PACKAGE.md](docs/PACKAGE.md),
which is also the README shown on NuGet.

## 3. Repository layout

```
src/PostQuantum.MLKem/          the library (the only shipped project)
  MLKem{Parameters,EncapsulationKey,DecapsulationKey,KeyPair,OneShot}.cs   public API
  Internal/                     Keccak, field arithmetic, NTT (AVX2 + scalar), encoding, sampling, K-PKE, core
tests/PostQuantum.MLKem.Tests/  xUnit v3 — vectors, spec oracle, exhaustive arithmetic, SIMD equivalence, contracts
tests/PackageSmokeTest/         consumer app that installs the packed .nupkg (not in the solution, by design)
benchmarks/                     BenchmarkDotNet
samples/PostQuantum.MLKem.Samples.Encryption/   encrypt/decrypt messages and files (ML-KEM → HKDF → AES-256-GCM), CLI
samples/PostQuantum.MLKem.Sample/                minimal KEM + AEAD, side by side with System.Security.Cryptography.MLKem
tools/keccak_gen.py             generates the unrolled Keccak permutation
docs/                           package README, FIPS 203 checklist, reviews, verification report, release guide
Directory.Build.props           version, authors, shared build settings — bump VersionPrefix here
Directory.Packages.props        all third-party package versions (central package management)
```

## 4. Design notes

- **Two API levels.** Key objects validate and expand a key once and are thread-safe; the stateless
  `MLKemOneShot` span API re-validates on every call. Both are allocation-free per operation.
- **FIPS 203 internals stay internal.** K-PKE and the `_internal` algorithms are not public (§3.3). Seed material
  enters only through stored-seed expansion of one 64-byte seed (`GenerateKeyPairFromSeed`, `ImportPrivateSeed`), as
  §3.3 and §7.1 permit. A test checks this from the method signatures, not from names.
- **The library's own secrets never sit in GC-movable memory.** Intermediates use stack buffers, and keys and seeds
  use pinned arrays, wiped on `Dispose` and by finalizers. Keys are only copied out, never lent out, so a key can't
  be wiped while a caller still holds it. Values the library hands you (the `byte[]` convenience overloads,
  exported keys) are yours: zero them when done.
- **No secret-dependent branches or divisions** (x64 JIT output inspected), no floating point (enforced by a test).
- **Managed Keccak** instead of `Shake128`: incremental squeezing is not available on every platform provider.

## 5. Trade-offs to be honest about

- For transport security, prefer a **hybrid** (X25519 + ML-KEM-768): it holds unless both are broken.
- ML-KEM establishes a key; it does **not authenticate** the peer. Add signatures, mTLS or a PAKE.
- Key and ciphertext sizes (1184 / 1088 B at ML-KEM-768) matter for tokens, headers and cookies.
- Open items (NIST ACVP vectors, automated timing tests) are tracked in the conformance checklist. Interop with the
  OS implementations (Windows CNG, OpenSSL ≥ 3.5) is verified in CI.
