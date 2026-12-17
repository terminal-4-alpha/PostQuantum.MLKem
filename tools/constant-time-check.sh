#!/usr/bin/env bash
# Hardware-division check of the JIT output (docs/CONSTANT-TIME.md): runs tools/ConstantTimeCheck on each target
# framework under three JIT configurations, captures the library's machine code with DOTNET_JitDisasm, and fails if
# any library method contains div/idiv (x64) or sdiv/udiv (ARM64) outside the allowlist in check_jit_division.py.
#
#   tools/constant-time-check.sh [output-directory]       (default: artifacts/constant-time)
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:-artifacts/constant-time}"
mkdir -p "$out"

dotnet build tools/ConstantTimeCheck -c Release --nologo -v quiet

status=0
for framework in net10.0 net11.0; do
  # tiered:   the default; captures Tier-0, instrumented, OSR and Tier-1 code (Tier-0 is where `x / q` becomes idiv)
  # fullopts: tiering off, every method fully optimized at first call
  # scalar:   AVX2 disabled, so the scalar NTT used on ARM64 and older x64 CPUs is compiled too
  for mode in tiered fullopts scalar; do
    listing="$out/jit-$framework-$mode.txt"
    rm -f "$listing"
    settings=(DOTNET_JitDisasm='PostQuantum.MLKem.*:*' DOTNET_JitStdOutFile="$listing")
    case "$mode" in
      fullopts) settings+=(DOTNET_TieredCompilation=0) ;;
      scalar) settings+=(DOTNET_EnableAVX2=0) ;;
    esac
    env "${settings[@]}" dotnet "tools/ConstantTimeCheck/bin/Release/$framework/ConstantTimeCheck.dll" exercise 300
    python3 tools/check_jit_division.py "$listing" || status=1
  done
done
exit "$status"
