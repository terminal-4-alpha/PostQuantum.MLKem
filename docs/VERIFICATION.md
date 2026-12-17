# Verification report — PostQuantum.MLKem 1.0.0 release candidate

**Date:** 2026-12-17. **Scope:** two runs. The latest covers the remediation of the
[audit of `main`](reviews/2026-12-17-audit-of-main.md) (PRs #2–#8). The earlier one covers the `feature/mlkem-1.0.0`
branch after the fixes from the [independent review of PR #1](reviews/2026-12-17-pr-1-independent-review.md).

## Latest local verification (after the audit remediation)

**Environment:** Linux x64 (Intel Xeon at 2.1 GHz, AVX2 and AVX-512), .NET SDK 11.0.101, runtimes .NET 10.0.16 and
11.0.1. **Procedure:** `./build.sh --aot` on the tip of the remediation branches (exit code 0, 52 seconds), plus
`actionlint` on both workflows.

| # | Stage | Result |
|---|---|---|
| 1 | Build, all projects, warnings as errors, including the banned-API analyzer (no `Console`, no logging in the library) | ✅ 0 warnings, 0 errors |
| 2 | Unit tests, net10.0 + net11.0 | ✅ 583 passed per runtime, 9 skipped per runtime (interop with `System.Security.Cryptography.MLKem`, which needs OpenSSL ≥ 3.5) |
| 3 | …of which NIST ACVP vectors | ✅ 240 cases, plus the key-object decapsulation path (30) and a case-count check |
| 4 | …of which differential tests against BouncyCastle 2.7.0 | ✅ 1,000 fixed and 100 random seeds per parameter set |
| 5 | …of which parser fuzzing | ✅ 45,000 inputs per runtime |
| 6 | Unit tests with AVX2 disabled (scalar path) | ✅ 580 passed per runtime, 12 skipped (the 9 interop tests plus 3 AVX2-only tests) |
| 7 | Encryption sample, every scenario, net10.0 + net11.0 | ✅ all scenarios, output through `ILogger` |
| 8 | Consumer smoke test, 44 checks: .NET 10, .NET 11, Native AOT baseline (AVX2=False) and x86-64-v3 (AVX2=True) | ✅ 44/44 each |
| 9 | `actionlint` on `ci.yml` and `codeql.yml` | ✅ no findings |

## Release-candidate verification (before the audit)

**Environment:** Linux x64 (Intel Xeon at 2.1 GHz, AVX2 and AVX-512), .NET SDK 11.0.101, runtimes .NET 10.0.16 and
11.0.1, PowerShell 7.6.11.
**Procedure:** `./build.sh --aot` and `./build.ps1 -Version 1.0.0-rc.1` on the working tree. The packed `.nupkg` and
`.snupkg` were then unzipped and scanned for build paths and personal data.

| # | Stage | Result |
|---|---|---|
| 1 | Restore + build, all projects: warnings as errors, trim/AOT analyzers, `latest-recommended` code analysis, `.editorconfig` style enforced | ✅ 0 warnings, 0 errors |
| 2 | Unit tests, net10.0 + net11.0 | ✅ 580 passed, 0 failed, 18 skipped (9 per runtime: interop with `System.Security.Cryptography.MLKem`, which needs OpenSSL ≥ 3.5) |
| 3 | Unit tests with AVX2 disabled (the scalar path used on ARM64) | ✅ 574 passed, 0 failed, 24 skipped (the 18 interop tests plus 3 AVX2-only tests per runtime) |
| 4 | Unit tests in Debug (lazy-reduction bound assertions active), net11.0 | ✅ 290 passed, 9 skipped, 0 assertion failures |
| 5 | Encryption sample, every scenario, net10.0 + net11.0 | ✅ all scenarios: round trips, 11 tampering scenarios rejected (7 on messages, 4 on files), seed storage, file streaming |
| 6 | Pack + NuGet package validation | ✅ `PostQuantum.MLKem.1.0.0.nupkg` + `.snupkg`, SHA-256 printed |
| 7 | Consumer smoke test: `.nupkg` from a local feed into an isolated app, 44 checks, on net10.0, net11.0 and as a Native AOT binary (linux-x64) | ✅ 44/44 each |
| 8 | Same pipeline via `build.ps1 -Version 1.0.0-rc.1` | ✅ `1.0.0-rc.1` built, packed and consumed, 44/44 on both runtimes (the version comes from the argument, as CI does for tags) |
| 9 | Package scan: no absolute build path in the DLL debug record, the PDBs or the Source Link map (all `/_/…`); no personal data | ✅ |
| 10 | `actionlint` on `.github/workflows/ci.yml` | ✅ no findings |

## Package contents

```text
PostQuantum.MLKem.nuspec      id, version, MIT license expression, readme, tags; no dependencies
README.md                     (packed from docs/PACKAGE.md)
LICENSE
lib/net10.0/PostQuantum.MLKem.dll + .xml (IntelliSense docs)
lib/net11.0/PostQuantum.MLKem.dll + .xml
PostQuantum.MLKem.1.0.0.snupkg → lib/net10.0/*.pdb, lib/net11.0/*.pdb
```

## Continuous integration (GitHub Actions)

[Run 50031514468](https://github.com/terminal-4-alpha/PostQuantum.MLKem/actions/runs/50031514468) on commit `5312ac8`
(2026-12-17), with all review fixes in place. Later commits on the branch change documentation only.

| Job | Runner | Result |
|---|---|---|
| linux-x64 | `ubuntu-latest` = Ubuntu 26.04 (`build.sh --aot`) | ✅ **598/598 tests, 0 skipped**. OpenSSL ≥ 3.5 provides ML-KEM, so the interop tests against `System.Security.Cryptography.MLKem` ran and passed. Scalar run: 592 passed (6 AVX2-only skipped). Encryption sample: all scenarios on both runtimes. Smoke test 44/44 on .NET 10, .NET 11 and Native AOT. Identity guard: every commit attributed to terminal-4-alpha. |
| windows-x64 | `windows-latest` (`build.ps1`) | ✅ **598/598 tests, 0 skipped**, including interop against Windows CNG ML-KEM. Scalar run: 592 passed. Sample: all scenarios. Smoke test 44/44 on both runtimes. |
| linux-arm64 | `ubuntu-24.04-arm` (real ARM64, scalar path) | ✅ 574 passed, 0 failed, 24 skipped (18 interop, because that image has OpenSSL 3.0; 6 AVX2-only). Sample: all scenarios. Smoke test 44/44 on both runtimes. |
| macos-arm64 | `macos-latest` (manual only) | Not run: opt-in through Run workflow, because hosted macOS capacity is unreliable. |
| publish | release tags on `main` only | Not run (no tag). |

The forbidden-terms guard reported that the `FORBIDDEN_TERMS` secret is not set, so it was skipped with a warning.
It is required for release tags (see [RELEASING.md](RELEASING.md)).

## What the 44 consumer checks cover

- **Known answers:** per parameter set, from kyber-py vectors, through the public API only: ek and dk via seed import, decapsulation, implicit rejection, imported dk, the one-shot API, seed export, and the key pair regenerated from the same seed.
- **Round trips:** all parameter sets, both API styles crossed.
- **Spec checks:** the §7.1 key-pair check, and the Table 3 sizes.
- **Errors:** an invalid encapsulation key, a wrong ciphertext length, a corrupted decapsulation key and a wrong seed length are all rejected; a disposed key refuses to work.
- **Concurrency:** 400 parallel decapsulations on one key.
- **The package README quick start, verbatim.**

## Not verified here

| Item | Why | Covered by |
|---|---|---|
| macOS (ARM64) | Hosted macOS runners were never acquired in automatic runs (GitHub capacity) | Manual run: Actions → ci → Run workflow → tick "macos" |
| Conclusive timing test | Shared machines are too noisy (an A/A control exceeds the threshold) | [Constant-time evidence](CONSTANT-TIME.md); the division check of the JIT output runs in CI |
| Platform interop on ARM64 | The ARM64 runner has OpenSSL 3.0 | Interop passes on Linux x64 and Windows |
| PowerShell 7.7.1 | Crashed at startup in the verification environment (a policy-settings bug, before any script line ran) | Script verified with 7.6.11 |
| bash 3.2 (stock macOS) | Not available in the verification environment | The construct that failed on bash < 4.4 is gone; the manual macOS CI job runs `build.sh` with `/bin/bash` |
| Publish job | Runs only for a release tag on `main` | The first release; see [RELEASING.md](RELEASING.md) |
