# NIST ACVP test vectors for ML-KEM

These files are the official ML-KEM (FIPS 203) test vectors that NIST publishes for its Automated Cryptographic
Validation Protocol (ACVP). `AcvpVectorTests` runs every case in them.

| | |
|---|---|
| Source | <https://github.com/usnistgov/ACVP-Server>, folder `gen-val/json-files/` |
| Commit | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01) |
| Retrieved | 2026-12-17 |
| Licence | Work of the U.S. Government; not subject to copyright in the United States (see the repository's licence) |

| File | SHA-256 |
|---|---|
| `ML-KEM-keyGen-FIPS203/prompt.json` | `41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec` |
| `ML-KEM-keyGen-FIPS203/expectedResults.json` | `f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f` |
| `ML-KEM-encapDecap-FIPS203/prompt.json` | `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d` |
| `ML-KEM-encapDecap-FIPS203/expectedResults.json` | `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122` |

## What each function is tested through

| ACVP function | Cases | Library entry point |
|---|---|---|
| keyGen | 75 | `MLKemOneShot.GenerateKeyPairFromSeed(d ‖ z)` |
| encapsulation | 75 | `MLKemOneShot.EncapsInternal` (internal; the deterministic interface of FIPS 203 §6.2) |
| decapsulation | 30 | `MLKemOneShot.Decapsulate` and `MLKemDecapsulationKey.Decapsulate` |
| encapsulationKeyCheck | 30 | `IsValidEncapsulationKey` and `MLKemEncapsulationKey.Import` (§7.2) |
| decapsulationKeyCheck | 30 | `IsValidDecapsulationKey`, the one-shot `Decapsulate` and `ImportDecapsulationKey` (§7.3) |

## Updating

Replace the four files with the versions at a newer ACVP-Server commit, then update the commit, date and checksums
above. Check them with:

```bash
sha256sum ML-KEM-*/*.json
```

`VectorFiles_ContainEveryExpectedCase` pins the number of cases per function, so update it if NIST changes the counts.
