# PostQuantum.MLKem — ML-KEM (FIPS 203) for .NET

[![ci](https://github.com/terminal-4-alpha/PostQuantum.MLKem/actions/workflows/ci.yml/badge.svg)](https://github.com/terminal-4-alpha/PostQuantum.MLKem/actions/workflows/ci.yml)

A managed implementation of **ML-KEM-512, ML-KEM-768 and ML-KEM-1024**, the post-quantum key-encapsulation mechanism
standardized by NIST in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), packaged as a NuGet library for
**.NET 10 (LTS) and .NET 11**. It is pure managed code with no OS crypto dependency and no package dependencies,
AVX2-accelerated on x64, and trim- and Native-AOT-compatible. Encapsulation and decapsulation through the span
overloads allocate nothing.

| | |
|---|---|
| Package | `PostQuantum.MLKem` 1.0.0: `lib/net10.0`, `lib/net11.0`, XML docs, symbols (`.snupkg`) |
| Speed | See [Performance](#performance) |
| Platforms verified in CI | Linux x64, Linux ARM64, Windows x64; .NET 10 and .NET 11; Native AOT on Linux x64 |
| Verification | 592 tests per runtime; all 240 official NIST ACVP vectors; byte-exact vectors from an independent implementation; differential tests against BouncyCastle (3,300 key pairs per run); 45,000 fuzzed inputs to every parser; interop with the OS implementations (Windows CNG, OpenSSL ≥ 3.5); a consumer smoke test of the packed package |
| License | [MIT](LICENSE) |

> **Built-in type first.** Where `System.Security.Cryptography.MLKem.IsSupported` is true (Linux with OpenSSL 3.5 or
> later, and Windows versions whose CNG includes ML-KEM), prefer that type. If you need FIPS 140-3 validation, you
> must use it, on a validated OS module running in FIPS mode: this package is not a validated module. Use this
> package where the built-in type is unavailable (for example Linux with an older OpenSSL, or macOS, which is not
> yet verified in CI), and for testing and interoperability.

## Install

`PostQuantum.MLKem` is published by terminal-4-alpha. It is not affiliated with other packages whose IDs start
with `PostQuantum.`.

**Version 1.0.0 is not on nuget.org yet.** Until it is, build a local package with a pre-release suffix, so it can
never be confused with the official 1.0.0 in your NuGet cache, and add it from a local folder:

```bash
./build.sh --version-suffix local.1        # → artifacts/packages/PostQuantum.MLKem.1.0.0-local.1.nupkg

# in the consuming solution, once
dotnet new nugetconfig
dotnet nuget add source /path/to/PostQuantum.MLKem/artifacts/packages --name mlkem-local --configfile nuget.config
dotnet add package PostQuantum.MLKem --prerelease
```

Once it is published:

```bash
dotnet add package PostQuantum.MLKem
```

## Quick start

```csharp
using PostQuantum.MLKem;

using MLKemDecapsulationKey recipient = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
byte[] publicKey = recipient.EncapsulationKey.ExportEncapsulationKey();

MLKemEncapsulationKey sender = MLKemEncapsulationKey.Import(MLKemParameters.MLKem768, publicKey);
sender.Encapsulate(out byte[] ciphertext, out byte[] senderSecret);

byte[] recipientSecret = recipient.Decapsulate(ciphertext);   // == senderSecret → derive keys with HKDF
```

Zero the shared secrets with `CryptographicOperations.ZeroMemory` once you have derived your keys from them.

**Encrypting data.** ML-KEM only lets two parties agree on a secret; it does not encrypt data. To encrypt, combine it
with a key-derivation function and an authenticated cipher: ML-KEM, then HKDF, then AES-256-GCM (the KEM/DEM
pattern, as in [HPKE](https://www.rfc-editor.org/rfc/rfc9180)). The
[encryption sample](samples/PostQuantum.MLKem.Samples.Encryption/README.md) does this for messages and files. It
includes a copy-ready `HybridEncryption` class, tamper-detection scenarios and a small command-line tool.

The [package guide](docs/PACKAGE.md) covers choosing an API, storing keys, sizes, error behaviour and Native AOT. It
is also the README shown on NuGet.

## Documentation

| Document | Contents |
|---|---|
| [Package guide](docs/PACKAGE.md) | API usage, key storage, sizes, behaviour to know |
| [Encryption sample](samples/PostQuantum.MLKem.Samples.Encryption/README.md) | Encrypting messages and files, envelope format, security notes |
| [FIPS 203 conformance](docs/FIPS203-CONFORMANCE.md) | Every algorithm and requirement mapped to code and tests; known gaps |
| [Verification report](docs/VERIFICATION.md) | Latest local and CI results |
| [Constant-time evidence](docs/CONSTANT-TIME.md) | Division check of the JIT output in CI; statistical timing test and its results |
| [Logging policy](docs/LOGGING.md) | No `Console` anywhere; the library never logs; applications use `ILogger` |
| [Releasing](docs/RELEASING.md) | One-time setup and the release procedure |
| [Reviews](docs/reviews/README.md) | Dated review records |
| [Security policy](SECURITY.md) | Reporting a vulnerability |
| [Changelog](CHANGELOG.md) | Release notes |

## Build from source

Prerequisites: the .NET SDK 11.0.100 or later, plus the .NET 10 runtime (the tests run on both).

```bash
./build.sh                              # Linux, macOS
./build.ps1                             # Windows, or any OS with PowerShell 7+
./build.sh --aot                        # also run the smoke test as Native AOT (on x64: without and with AVX2)
./build.sh --version-suffix preview.1   # → 1.0.0-preview.1
./build.sh --version 1.2.3              # explicit version, as CI does for a v1.2.3 tag
```

Each run stops at the first failure. It:

1. Restores and builds every project. Warnings and `.editorconfig` violations are errors; trim and AOT analyzers are on.
2. Runs all unit tests on .NET 10 and .NET 11.
3. On x64, runs them again with AVX2 disabled, to exercise the scalar path used on ARM64.
4. Runs every scenario of the encryption sample on both runtimes.
5. Packs `artifacts/packages/PostQuantum.MLKem.<version>.nupkg` and `.snupkg` with NuGet package validation, and
   prints their SHA-256.
6. Installs that package into a separate app and runs 44 checks on both runtimes: known answers, round trips, error
   behaviour and thread safety.

`build.sh` is written for bash 3.2 or later (the stock `/bin/bash` on macOS); CI runs it with bash 5.

**Publishing.** Packages built locally are for local use. Releases are built and published by CI from a version
tag on `main`, with NuGet Trusted Publishing (no stored API key); see [RELEASING.md](docs/RELEASING.md).

**Continuous integration.** Every pull request is built and tested on Linux x64, Linux ARM64 and Windows; a macOS
run is available on demand (Actions → ci → Run workflow).

**Contributing.** Issues are welcome. Note that CI enforces this repository's commit policy: every commit must be
authored by the project account (terminal-4-alpha), and files and history must not contain any term from a private
list kept as a repository secret. See [RELEASING.md](docs/RELEASING.md#repository-policy-checks).

## Repository layout

```text
src/PostQuantum.MLKem/                         the library (the only shipped project)
  MLKem{Parameters,EncapsulationKey,DecapsulationKey,KeyPair,OneShot}.cs   public API
  Internal/                                    Keccak, field arithmetic, NTT, encoding, sampling, K-PKE, core
tests/PostQuantum.MLKem.Tests/                 xUnit v3: NIST ACVP and kyber-py vectors, BouncyCastle differential tests,
                                               parser fuzzing, spec oracle, exhaustive arithmetic, contracts
tests/PackageSmokeTest/                        installs the packed .nupkg (deliberately outside the solution)
samples/PostQuantum.MLKem.Samples.Encryption/  messages and files: ML-KEM → HKDF → AES-256-GCM, with a CLI
samples/PostQuantum.MLKem.Sample/              minimal example, side by side with System.Security.Cryptography.MLKem
benchmarks/                                    BenchmarkDotNet
tools/keccak_gen.py                            generates the unrolled Keccak permutation
tools/ConstantTimeCheck/, constant-time-check.sh, check_jit_division.py
                                               constant-time evidence: JIT division check, timing test
docs/                                          package guide, conformance, verification, releasing, reviews
Directory.Build.props                          version, authors, shared build settings (bump VersionPrefix here)
Directory.Packages.props                       third-party package versions (central package management)
```

## Design notes

- **Two API levels.** Key objects validate and expand a key once and are thread-safe. The one-shot API
  (`MLKemOneShot`) works on encoded keys and re-validates them on every call. Encapsulation and decapsulation
  allocate nothing through either API's span overloads; key generation and the `byte[]` convenience overloads
  allocate their results.
- **FIPS 203 internals stay internal.** K-PKE and the `_internal` algorithms are not public (§3.3). Seed material
  enters only through expansion of a stored 64-byte seed (`GenerateKeyPairFromSeed`, `ImportPrivateSeed`), as §3.3
  and §7.1 permit. A test checks this from the method signatures.
- **The library's secrets stay out of GC-movable memory.** Intermediates live in stack buffers; keys and seeds in
  pinned arrays, wiped on `Dispose` and by finalizers. Keys are only copied out, never lent, so no wipe can happen
  under a caller still using a key. Copies the library returns (exported keys, `byte[]` shared secrets) belong to
  the caller, who should zero them after use.
- **Constant-time design.** The source has no secret-dependent branches or divisions. CI checks the machine code
  for hardware division at every JIT tier, on x64 and ARM64, for .NET 10 and 11; a statistical timing test runs
  weekly but is inconclusive on shared runners ([constant-time evidence](docs/CONSTANT-TIME.md)). Branches in the
  machine code were inspected manually once (x64, .NET 11). No floating point is used anywhere,
  which a test enforces on the compiled IL.
- **No output from the library.** It never logs or emits telemetry, so secrets and secret-dependent timing
  cannot leak through output; it reports failures through exceptions. Nothing in the repository writes to
  `Console`: applications use `ILogger`, and the build enforces both rules ([logging policy](docs/LOGGING.md)).
- **Managed Keccak** instead of `System.Security.Cryptography.Shake128`, because incremental squeezing is not
  available on every platform provider.

## Performance

x64 with AVX2 (Intel Xeon at 2.1 GHz), .NET 11.0.1, measured on 2026-12-17 with a BenchmarkDotNet short run
(3 iterations), so the figures have wide error margins: treat them as indicative. Key generation is
`MLKemOneShot.GenerateKeyPair`; encapsulation and decapsulation use cached `MLKemEncapsulationKey` and
`MLKemDecapsulationKey` objects with the span overloads.

| Parameter set | Key generation | Encapsulate | Decapsulate | Allocated per encapsulate / decapsulate |
|---|---:|---:|---:|---:|
| ML-KEM-512 | 33 µs | 17 µs | 26 µs | 0 B |
| ML-KEM-768 | 54 µs | 22 µs | 35 µs | 0 B |
| ML-KEM-1024 | 81 µs | 28 µs | 56 µs | 0 B |

Key generation allocates only the returned key pair (2.6–4.9 KB). To reproduce these runs, or omit `--job short` for
a full, more precise run:

```bash
dotnet run -c Release --project benchmarks/PostQuantum.MLKem.Benchmarks -- --filter '*CachedKey*' '*KeyGen*' --job short --inProcess
```

On ARM64 and on x64 without AVX2, the scalar path is slower. Native AOT on x64 uses the scalar path unless the app
targets a newer CPU baseline (see the [package guide](docs/PACKAGE.md#behaviour-you-should-know)).

## Limitations

- **Peer authentication.** ML-KEM establishes a key but does not authenticate the peer. Add signatures or mTLS.
- **Hybrid key exchange.** For transport security, consider combining ML-KEM with X25519, as hybrid TLS key
  exchange and X-Wing do: the result stays secure unless both are broken, which hedges against both future
  cryptanalysis and implementation flaws.
- **Sizes.** Encapsulation keys and ciphertexts are large (1184 and 1088 bytes at ML-KEM-768), which matters for
  tokens, headers and cookies.
- **Open items.** A conclusive timing test on a dedicated machine, macOS CI coverage and an independent human
  cryptographic review are not done yet; see [Known gaps](docs/FIPS203-CONFORMANCE.md#known-gaps).
