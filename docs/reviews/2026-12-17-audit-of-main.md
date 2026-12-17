# Audit of `main` — 2026-12-17

**Commit:** `9e8255f` (`main`, after the merge of PR #1 and the CodeQL workflow).
**Method:** evidence-driven review with no code changes during the audit: a fresh clone, the full build and test
script, and a scratch harness outside the repository that ran NIST's official vectors, differential tests, fuzzing
and a statistical timing test. Performed with AI assistance, like the earlier reviews (see the [index](README.md)).

## Results

| Check | Result |
|---|---|
| `./build.sh --aot` | Pass: 290 tests passed per runtime (9 interop tests skipped, no OpenSSL 3.5), scalar path, sample, smoke test 44/44 on .NET 10 and 11 and both Native AOT builds |
| NIST ACVP vectors (ACVP-Server `c719d09`) | 240 of 240: key generation 75, encapsulation 75, decapsulation 30, §7.2 checks 30, §7.3 checks 30 |
| Differential testing against BouncyCastle 2.7.0 | 1,500 random seeds: identical keys, ciphertexts decapsulate across both libraries in both directions, identical implicit-rejection keys |
| Fuzzing | 200,000 random and mutated inputs to every parser: no unexpected exception; validation always agreed with import |
| Timing (dudect-style Welch t-test, ML-KEM-768 decapsulation, 2 × 200,000 samples per class) | No \|t\| above 4.5: no evidence of leakage, but inconclusive on a shared 2-vCPU machine |
| FIPS 203 errata (NIST's potential-updates list) | Two editorial entries; no change needed |

No defect was found in the ML-KEM implementation.

## Findings and remediation

| ID | Finding | Severity | Remediation |
|---|---|---|---|
| F-01 | CI failed on `main`: the attribution guard rejected the web-UI squash merge, authored under the account's display name | Medium | PR #2 |
| F-02 | `main` and release tags are not protected; the `release` environment has no required reviewer | Medium | Repository settings (owner) |
| F-03 | The NIST ACVP vectors were not part of the test suite | Medium | PR #3 |
| F-04 | No differential test against an independent, widely used implementation | Medium | PR #4 |
| F-05 | No fuzzing of the parsers | Medium | PR #5 |
| F-06 | Samples and the smoke test wrote to `Console`; nothing prevented the library from doing so | Low | PR #6 ([logging policy](../LOGGING.md)) |
| F-07 | CodeQL workflow: actions not pinned to commit SHAs, credentials persisted, buildless C# analysis | Low | PR #7 |
| F-08 | No RFC 9935 encodings (SubjectPublicKeyInfo, PKCS#8, PEM) | Low | Planned after 1.0.0 |
| F-09 | A decapsulation key with a non-canonical ŝ is accepted (FIPS 203 does not check ŝ) and exported in canonical form, which was undocumented | Low | Documented and pinned by a test (PR #8) |
| F-10 | Documentation lagged behind the verification state | Low | PR #8 |

## Not verified

- Constant-time behaviour of tiered (unoptimized) JIT code, of ARM64 code and of future JIT versions.
- Whether the JIT spills secrets to stack slots that the explicit wipes cannot reach.
- macOS.
- The publish job, which has never run.

## Other implementations

Seven other open-source or source-available ML-KEM implementations (.NET and C) were read for design comparison:
argument checks, constant-time techniques, key-material hygiene and test strategy. Observations about third-party
code are not published here.
