#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────────────────────
# One command to verify and package PostQuantum.MLKem:
#   restore → build (warnings = errors) → tests on net10.0 + net11.0 → scalar-path tests (x64)
#   → pack (.nupkg + .snupkg, package validation) → consumer smoke test against the .nupkg
#   → optional Native AOT smoke test.
#
# Usage: ./build.sh [--configuration Release] [--version-suffix preview.1] [--skip-tests] [--aot]
# Output: artifacts/packages/PostQuantum.MLKem.<version>.nupkg
# ──────────────────────────────────────────────────────────────────────────────────────────────
set -euo pipefail
cd "$(dirname "$0")"

CONFIGURATION="Release"
VERSION_SUFFIX=""
SKIP_TESTS=false
AOT=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c|--configuration) CONFIGURATION="$2"; shift 2 ;;
    --version-suffix)   VERSION_SUFFIX="$2"; shift 2 ;;
    --skip-tests)       SKIP_TESTS=true; shift ;;
    --aot)              AOT=true; shift ;;
    -h|--help)          sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
VERSION_ARGS=()
[[ -n "$VERSION_SUFFIX" ]] && VERSION_ARGS=("-p:VersionSuffix=$VERSION_SUFFIX")

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

step "SDK $(dotnet --version)"
dotnet --list-runtimes | grep -E "Microsoft.NETCore.App (10|11)\." || {
  echo "Both the .NET 10 and .NET 11 runtimes are needed to run the tests on both targets." >&2; exit 1; }

step "Restore"
dotnet restore

step "Build ($CONFIGURATION)"
dotnet build -c "$CONFIGURATION" --no-restore "${VERSION_ARGS[@]}"

if [[ "$SKIP_TESTS" == false ]]; then
  step "Unit tests (net10.0 + net11.0)"
  dotnet test -c "$CONFIGURATION" --no-build

  if [[ "$(uname -m)" == "x86_64" ]]; then
    step "Unit tests on the scalar fallback path (AVX2 disabled, as on ARM64)"
    DOTNET_EnableAVX2=0 dotnet test -c "$CONFIGURATION" --no-build
  fi
fi

step "Pack"
rm -rf artifacts/packages
dotnet pack src/PostQuantum.MLKem -c "$CONFIGURATION" --no-build "${VERSION_ARGS[@]}"
PACKAGE="$(ls artifacts/packages/PostQuantum.MLKem.*.nupkg | grep -v '\.snupkg$' | head -n1)"
VERSION="$(basename "$PACKAGE" .nupkg)"; VERSION="${VERSION#PostQuantum.MLKem.}"
echo "Package: $PACKAGE (version $VERSION)"

if [[ "$SKIP_TESTS" == false ]]; then
  step "Consumer smoke test: install the .nupkg into a fresh app (net10.0 + net11.0)"
  rm -rf tests/PackageSmokeTest/{bin,obj,.packages}
  for tfm in net10.0 net11.0; do
    dotnet run --project tests/PackageSmokeTest -c "$CONFIGURATION" -f "$tfm" -p:MLKemPackageVersion="$VERSION"
  done

  if [[ "$AOT" == true ]]; then
    RID="$(dotnet --info | awk -F': *' '/^ *RID:/ {print $2; exit}')"
    step "Native AOT smoke test ($RID)"
    dotnet publish tests/PackageSmokeTest -c "$CONFIGURATION" -f net11.0 -r "$RID" \
      -p:PublishAot=true -p:MLKemPackageVersion="$VERSION" -o artifacts/aot
    ./artifacts/aot/PackageSmokeTest
  fi
fi

step "Done"
ls -l artifacts/packages
