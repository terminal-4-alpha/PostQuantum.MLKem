#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────────────────────
# One command to verify and package PostQuantum.MLKem:
#   restore → build (warnings = errors) → tests on net10.0 + net11.0 → scalar-path tests (x64)
#   → encryption sample scenarios → pack (.nupkg + .snupkg, package validation) → consumer smoke test against the .nupkg
#   → optional Native AOT smoke test.
#
# Usage: ./build.sh [--configuration Release] [--version 1.2.3 | --version-suffix preview.1] [--skip-tests] [--aot]
# Works with bash 3.2+ (the stock /bin/bash on macOS).
#
# Packages built here are for local use and testing. Publish only packages built by CI from a commit on main
# (see docs/PACKAGE.md): they carry verified metadata and a Source Link commit that exists on GitHub.
# Output: artifacts/packages/PostQuantum.MLKem.<version>.nupkg
# ──────────────────────────────────────────────────────────────────────────────────────────────
set -euo pipefail
cd "$(dirname "$0")"

CONFIGURATION="Release"
VERSION_SUFFIX=""
PACKAGE_VERSION=""
SKIP_TESTS=false
AOT=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c|--configuration) CONFIGURATION="$2"; shift 2 ;;
    --version)          PACKAGE_VERSION="$2"; shift 2 ;;
    --version-suffix)   VERSION_SUFFIX="$2"; shift 2 ;;
    --skip-tests)       SKIP_TESTS=true; shift ;;
    --aot)              AOT=true; shift ;;
    -h|--help)          sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
if [[ -n "$PACKAGE_VERSION" && -n "$VERSION_SUFFIX" ]]; then
  echo "Use either --version or --version-suffix, not both." >&2; exit 2
fi

# Always non-empty: "${arr[@]}" on an empty array aborts under `set -u` with bash < 4.4.
VERSION_ARGS=("-p:ContinuousIntegrationBuild=true")
[[ -n "$PACKAGE_VERSION" ]] && VERSION_ARGS+=("-p:Version=$PACKAGE_VERSION")
[[ -n "$VERSION_SUFFIX" ]] && VERSION_ARGS+=("-p:VersionSuffix=$VERSION_SUFFIX")

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

step "SDK $(dotnet --version)"
RUNTIMES="$(dotnet --list-runtimes)"
for major in 10 11; do
  grep -q "Microsoft.NETCore.App ${major}\." <<<"$RUNTIMES" || {
    echo "The .NET ${major} runtime is missing: both .NET 10 and .NET 11 are needed to test both targets." >&2; exit 1; }
done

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

  step "Encryption sample: every scenario (net10.0 + net11.0)"
  for tfm in net10.0 net11.0; do
    dotnet run --project samples/PostQuantum.MLKem.Samples.Encryption -c "$CONFIGURATION" -f "$tfm" --no-build -- demo
  done
fi

step "Pack"
rm -rf artifacts/packages
dotnet pack src/PostQuantum.MLKem -c "$CONFIGURATION" --no-build "${VERSION_ARGS[@]}"
PACKAGE="$(ls artifacts/packages/PostQuantum.MLKem.*.nupkg | grep -v '\.snupkg$' | head -n1)"
VERSION="$(basename "$PACKAGE" .nupkg)"; VERSION="${VERSION#PostQuantum.MLKem.}"
echo "Package: $PACKAGE (version $VERSION)"
if [[ -n "$PACKAGE_VERSION" && "$VERSION" != "$PACKAGE_VERSION" ]]; then
  echo "Packed version $VERSION differs from the requested $PACKAGE_VERSION." >&2; exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then sha256sum artifacts/packages/*; else shasum -a 256 artifacts/packages/*; fi

# Provenance warning for local builds: a package is publishable only if it was built from a clean commit that is on
# origin/main (its Source Link commit must exist on GitHub). CI enforces this for releases.
if [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
  if [[ -n "$(git status --porcelain 2>/dev/null)" ]] || \
     ! git merge-base --is-ancestor HEAD origin/main >/dev/null 2>&1; then
    printf '\033[1;33mNote: local package from uncommitted changes or a commit not on origin/main. Use it for local testing only; publish CI-built packages.\033[0m\n'
  fi
fi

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

    # The default AOT baseline excludes AVX2, so the run above covers the scalar path only.
    if [[ "$RID" == *-x64 ]]; then
      step "Native AOT smoke test with AVX2 ($RID, x86-64-v3)"
      dotnet publish tests/PackageSmokeTest -c "$CONFIGURATION" -f net11.0 -r "$RID" \
        -p:PublishAot=true -p:IlcInstructionSet=x86-64-v3 -p:MLKemPackageVersion="$VERSION" -o artifacts/aot-avx2
      ./artifacts/aot-avx2/PackageSmokeTest | tee artifacts/aot-avx2/smoke.log
      if ! grep -q 'AVX2=True, AOT=True' artifacts/aot-avx2/smoke.log; then
        echo "The AVX2 Native AOT binary does not report AVX2=True, AOT=True." >&2; exit 1
      fi
    fi
  fi
fi

step "Done"
ls -l artifacts/packages
