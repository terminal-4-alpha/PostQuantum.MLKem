# Verification report — PostQuantum.MLKem 1.0.0

**Date:** 2026-12-16
**Environment:** Linux x64 (Intel Xeon @ 2.1 GHz, AVX2/AVX-512), .NET SDK 11.0.101, runtimes .NET 10.0.16 and 11.0.1, PowerShell 7.6.11.
**Procedure:** the repository was zipped, unzipped into an empty directory, and `./build.sh --aot` was run there. Separately, `./build.ps1 -VersionSuffix preview.1` was run, and the README's consumer instructions were followed verbatim in a new app.

## Results

| # | Stage | Result |
|---|---|---|
| 1 | Restore + build, all projects, warnings as errors, trim/AOT analyzers, `latest-recommended` code analysis | ✅ 0 warnings, 0 errors |
| 2 | Unit tests, net10.0 + net11.0 | ✅ 480 passed, 0 failed, 18 skipped (9 per runtime: interop with `System.Security.Cryptography.MLKem`, which needs OpenSSL ≥ 3.5) |
| 3 | Unit tests with AVX2 disabled (the scalar path used on ARM64) | ✅ 474 passed, 0 failed, 24 skipped (+3 AVX2-only tests per runtime) |
| 4 | Pack + NuGet package validation | ✅ `PostQuantum.MLKem.1.0.0.nupkg` (52 KB) + `.snupkg` (29 KB) |
| 5 | Consumer smoke test: `.nupkg` installed from a local feed into an isolated app, 41 checks, net10.0 | ✅ 41/41 |
| 6 | Same, net11.0 | ✅ 41/41 |
| 7 | Same, Native AOT binary (linux-x64, 2.3 MB, no trim/AOT warnings) | ✅ 41/41 (also verified with `IlcInstructionSet=x86-64-v3` → AVX2 on) |
| 8 | Same pipeline via `build.ps1` with `-VersionSuffix preview.1` | ✅ `1.0.0-preview.1` built, packed, consumed: 41/41 on both runtimes |
| 9 | README "Use it in another project" commands, verbatim, in a new `net10.0` console app | ✅ package installed from the local feed, snippet runs, secrets match |
| 10 | Negative control: one known answer deliberately corrupted | ✅ smoke test reports 3 failures, exit code 1 (the gate works) |

## Package contents

```
PostQuantum.MLKem.nuspec      id, version, MIT license expression, readme, tags; no dependencies
README.md                     docs/PACKAGE.md
LICENSE
lib/net10.0/PostQuantum.MLKem.dll + .xml (IntelliSense docs)
lib/net11.0/PostQuantum.MLKem.dll + .xml
PostQuantum.MLKem.1.0.0.snupkg → lib/net10.0/*.pdb, lib/net11.0/*.pdb
```

## Continuous integration (GitHub Actions, first runs)

| Runner | Result |
|---|---|
| `ubuntu-latest` (`build.sh --aot`) | ✅ passed |
| `windows-latest` (`build.ps1`) | ✅ passed: **512/512 tests, 0 skipped**. Windows CNG supports ML-KEM, so all 18 interop tests against `System.Security.Cryptography.MLKem` ran and passed on .NET 10 and 11. Scalar-path run: 506 passed, 6 skipped (AVX2-only tests). Smoke test 41/41 on both runtimes. |
| `macos-latest` (ARM64) | ❌ never started: GitHub reported "job was not acquired by Runner of type hosted even after multiple attempts" (macOS arm64 capacity). Replaced by `ubuntu-24.04-arm` for ARM64 coverage on every PR; macOS is now a manual, opt-in job. |

## What the 41 consumer checks cover

- **Known answers:** per parameter set, from kyber-py vectors, through the public API only: ek and dk via seed import, decapsulation, implicit rejection, imported dk, the stateless API, and seed export.
- **Round trips:** all parameter sets, both API styles crossed.
- **Spec checks:** the §7.1 key-pair check, and the Table 3 sizes.
- **Errors:** an invalid encapsulation key, a wrong ciphertext length, a corrupted decapsulation key and a wrong seed length are all rejected; a disposed key refuses to work.
- **Concurrency:** 400 parallel decapsulations on one key.
- **The package README quick start, verbatim.**

## Not verified here

| Item | Why | Covered by |
|---|---|---|
| macOS (ARM64) | Hosted macOS runners were never acquired (GitHub capacity) | Manual run: Actions → ci → Run workflow → tick "macos" |
| Interop with `System.Security.Cryptography.MLKem` on Linux | OpenSSL 3.0 here | A machine or CI image with OpenSSL ≥ 3.5 |
| NIST ACVP vectors | Not imported yet | See `FIPS203-CONFORMANCE.md`, Known gaps |
| PowerShell 7.7.1 | Crashed at startup in this sandbox (policy-settings bug, before any script line ran) | Script verified with 7.6.11 |
