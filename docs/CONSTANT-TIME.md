# Constant-time evidence

The library is written so that no branch, memory index or division depends on secret data (see the design notes in
the [README](../README.md#design-notes)). Source review alone cannot prove that the machine code keeps that property:
the JIT chooses instructions, and it compiles each method several times (unoptimized Tier-0 code first, optimized
code later). Two automated checks run in the [`constant-time` workflow](../.github/workflows/constant-time.yml).

## 1. No hardware division in the machine code (blocking)

**Why:** hardware division (`div`/`idiv` on x64, `sdiv`/`udiv` on ARM64) takes data-dependent time on many CPUs. In
Kyber implementations that divided secret values, this was exploitable (KyberSlash). The library divides secrets only
through `Field.DivQ` (multiply and shift).

**How:** [`tools/constant-time-check.sh`](../tools/constant-time-check.sh) runs
[`tools/ConstantTimeCheck`](../tools/ConstantTimeCheck/Program.cs) `exercise`, which calls every secret-handling
operation on every parameter set, with valid and tampered inputs. `DOTNET_JitDisasm` captures the machine code of
every library method that the JIT compiles. [`tools/check_jit_division.py`](../tools/check_jit_division.py) fails on
any division outside a short, justified allowlist, and also fails if the capture is empty or misses key methods.

| Dimension | Covered |
|---|---|
| Runtimes | .NET 10, .NET 11 |
| Architectures | x64 (`ubuntu-latest`), ARM64 (`ubuntu-24.04-arm`) |
| JIT configurations | Default tiering (Tier-0, instrumented Tier-0, OSR and Tier-1 code), tiering off (fully optimized), AVX2 disabled (the scalar NTT) |

**Allowlist:** `Ntt.BuildTable`, which computes the ζ/γ tables from public constants at type initialization.

**Proof the check works:** with `Field.DivQ` in `Encoding.Compress` replaced by `/ Field.Q`, the fully optimized run
stays clean, because the JIT turns division by a constant into a multiplication. The default tiered run fails on the
`idiv` in `Compress`'s Tier-0 code. That is the reason every tier is checked.

**Not covered:** secret-dependent *branches* and *memory indexes* in the machine code are not checked automatically.
The source has none, and the x64 .NET 11 code of the decapsulation path was inspected manually once.

## 2. Statistical timing test (report only)

**How:** `ConstantTimeCheck timing` is a dudect-style test (Reparaz, Balasch and Verbauwhede, *Dude, is my code
constant time?*, 2017) of ML-KEM-768 decapsulation. Class 0 is copies of one valid ciphertext; class 1 is tampered
ciphertexts, which take the implicit-rejection path. Both classes cycle through pools of the same size, so they differ
only in content, not in memory access. Classes are interleaved at random. Welch's t-test runs on raw timings and on
timings cropped at the 99th, 90th and 50th percentiles; |t| > 4.5 is the conventional threshold.

**Where:** weekly and on demand (Actions → constant-time → Run workflow), on x64 and ARM64 hosted runners, with
1,000,000 samples per class by default. The job never blocks: shared runners are noisy, and a result is evidence,
not proof, either way.

**Results so far (2026-12-17, shared 2-vCPU x64 VM, .NET 11, 200,000 samples per class):**

| Runs | \|t\| | Note |
|---|---|---|
| A/A control (both classes valid), 4 runs | max over all crops: 2.66, 5.11, 7.54, 1.56 | The noise floor of this machine is above 4.5 |
| Valid vs tampered, 3 runs | max over all crops: 14.22, 5.71, 2.63 | |
| Valid vs tampered, 6 more runs | 50th-percentile crop: 0.73, 5.55, 5.07, 1.10, 0.40, 0.83; raw: at most 1.71 | The median difference changed sign between runs (+62, −21, +8, +2, −10, +9 ns of about 33 µs) |

All values above 4.5 came from the 50th-percentile crop, the most drift-sensitive statistic, and the A/A control
exceeds the threshold too. The one high value (14.22) did not reproduce in eight later runs. **Conclusion: no
consistent evidence of a timing difference, and this machine is too noisy to show its absence.** A conclusive result
needs a quiet, dedicated machine (no other load, fixed CPU frequency, pinned core) and 10⁷ or more samples per class.

## Reproducing

```bash
tools/constant-time-check.sh                       # the division check; listings in artifacts/constant-time/
dotnet build tools/ConstantTimeCheck -c Release
dotnet tools/ConstantTimeCheck/bin/Release/net11.0/ConstantTimeCheck.dll timing 1000000
```
