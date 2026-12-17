#!/usr/bin/env python3
"""Fail if the JIT emitted a hardware division in any PostQuantum.MLKem method (KyberSlash class of timing leaks).

Hardware division (x64 div/idiv, ARM64 sdiv/udiv) takes data-dependent time on many CPUs. The library divides
secrets only through Field.DivQ (multiply and shift), and the source has no division of secret values, but a
compiler may still emit one: the unoptimized Tier-0 code of `x / q` is an idiv, while optimized code is not.
This script reads a DOTNET_JitDisasm listing (DOTNET_JitStdOutFile) captured while tools/ConstantTimeCheck exercises
the library, and checks every compiled method of the library, at every tier.

Usage: check_jit_division.py LISTING [LISTING ...]
Exit codes: 0 = no division outside the allowlist, 1 = division found or the listing is unusable.
See docs/CONSTANT-TIME.md.
"""

import re
import sys

# Methods that may divide, because they only ever divide public constants. Keep each entry justified.
ALLOWED = {
    # Builds the zeta/gamma tables from the public constants of FIPS 203 Appendix A, once, at type initialization.
    "PostQuantum.MLKem.Internal.Ntt:BuildTable",
}

# Methods that handle secrets and must appear in the listing; if they are missing, the capture did not work.
REQUIRED = (
    "PostQuantum.MLKem.Internal.MLKemCore:Decaps",
    "PostQuantum.MLKem.Internal.KPke:Decrypt",
)

LISTING_HEADER = re.compile(r"^; Assembly listing for method (?P<name>[^(]+)\S*(?P<rest>.*)$")
DIVISION = re.compile(r"^\s+(?:idiv|div|sdiv|udiv)\s", re.IGNORECASE)


def check(path):
    methods = 0
    seen = set()
    findings = []
    current = None
    with open(path, encoding="utf-8", errors="replace") as listing:
        for line in listing:
            header = LISTING_HEADER.match(line)
            if header:
                current = header.group("name").strip()
                methods += 1
                seen.add(current)
                continue
            if current and current.startswith("PostQuantum.MLKem.") and DIVISION.match(line):
                if current not in ALLOWED:
                    findings.append((current, line.strip()))

    ok = True
    if methods == 0:
        print(f"{path}: no method listings; was DOTNET_JitDisasm set?", file=sys.stderr)
        return False
    missing = [name for name in REQUIRED if name not in seen]
    if missing:
        print(f"{path}: expected methods missing from the listing: {', '.join(missing)}", file=sys.stderr)
        ok = False
    for method, instruction in findings:
        print(f"{path}: hardware division in {method}: {instruction}", file=sys.stderr)
        ok = False
    print(f"{path}: {methods} method listings checked, {len(findings)} division(s) outside the allowlist")
    return ok


def main(paths):
    if not paths:
        print(__doc__, file=sys.stderr)
        return 1
    results = [check(path) for path in paths]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
