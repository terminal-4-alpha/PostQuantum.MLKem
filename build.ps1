#!/usr/bin/env pwsh
<#
.SYNOPSIS
  One command to verify and package PostQuantum.MLKem (Windows, Linux, macOS — PowerShell 7+).

.DESCRIPTION
  restore -> build (warnings = errors) -> tests on net10.0 + net11.0 -> scalar-path tests (x64)
  -> encryption sample scenarios -> pack (.nupkg + .snupkg, package validation) -> consumer smoke test against the .nupkg
  -> optional Native AOT smoke test.
  Output: artifacts/packages/PostQuantum.MLKem.<version>.nupkg

.NOTES
  Packages built here are for local use and testing. Publish only packages built by CI from a commit on main
  (see docs/PACKAGE.md): they carry verified metadata and a Source Link commit that exists on GitHub.

.EXAMPLE
  ./build.ps1
  ./build.ps1 -VersionSuffix preview.1 -Aot
  ./build.ps1 -Version 1.2.3
#>
[CmdletBinding()]
param(
    [string] $Configuration = 'Release',
    [string] $Version = '',
    [string] $VersionSuffix = '',
    [switch] $SkipTests,
    [switch] $Aot
)

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'

if ($Version -and $VersionSuffix) { throw 'Use either -Version or -VersionSuffix, not both.' }
$versionArgs = @('-p:ContinuousIntegrationBuild=true')
if ($Version) { $versionArgs += "-p:Version=$Version" }
if ($VersionSuffix) { $versionArgs += "-p:VersionSuffix=$VersionSuffix" }

function Step([string] $message) { Write-Host "`n==> $message" -ForegroundColor Cyan }

function Invoke-Dotnet {
    & dotnet @args
    if ($LASTEXITCODE -ne 0) { throw "dotnet $($args -join ' ') failed with exit code $LASTEXITCODE" }
}

Step "SDK $(dotnet --version)"
$runtimes = (& dotnet --list-runtimes) -join "`n"
if ($runtimes -notmatch 'Microsoft\.NETCore\.App 10\.' -or $runtimes -notmatch 'Microsoft\.NETCore\.App 11\.') {
    throw 'Both the .NET 10 and .NET 11 runtimes are needed to run the tests on both targets.'
}

Step 'Restore'
Invoke-Dotnet restore

Step "Build ($Configuration)"
Invoke-Dotnet build -c $Configuration --no-restore @versionArgs

if (-not $SkipTests) {
    Step 'Unit tests (net10.0 + net11.0)'
    Invoke-Dotnet test -c $Configuration --no-build

    if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'X64') {
        Step 'Unit tests on the scalar fallback path (AVX2 disabled, as on ARM64)'
        $env:DOTNET_EnableAVX2 = '0'
        try { Invoke-Dotnet test -c $Configuration --no-build }
        finally { Remove-Item Env:DOTNET_EnableAVX2 }
    }

    Step 'Encryption sample: every scenario (net10.0 + net11.0)'
    foreach ($tfm in 'net10.0', 'net11.0') {
        Invoke-Dotnet run --project samples/PostQuantum.MLKem.Samples.Encryption -c $Configuration -f $tfm --no-build -- demo
    }
}

Step 'Pack'
Remove-Item -Recurse -Force artifacts/packages -ErrorAction SilentlyContinue
Invoke-Dotnet pack src/PostQuantum.MLKem -c $Configuration --no-build @versionArgs
$package = Get-ChildItem artifacts/packages -Filter 'PostQuantum.MLKem.*.nupkg' | Select-Object -First 1
$version = $package.BaseName.Substring('PostQuantum.MLKem.'.Length)
Write-Host "Package: $($package.FullName) (version $version)"
if ($Version -and $version -ne $Version) { throw "Packed version $version differs from the requested $Version." }
Get-ChildItem artifacts/packages | Get-FileHash -Algorithm SHA256 | Format-Table Hash, Path -AutoSize

# Provenance warning for local builds (see build.sh).
if ($env:GITHUB_ACTIONS -ne 'true') {
    $dirty = (& git status --porcelain 2>$null)
    & git merge-base --is-ancestor HEAD origin/main 2>$null
    if ($dirty -or $LASTEXITCODE -ne 0) {
        Write-Host 'Note: local package from uncommitted changes or a commit not on origin/main. Use it for local testing only; publish CI-built packages.' -ForegroundColor Yellow
    }
    $global:LASTEXITCODE = 0
}

if (-not $SkipTests) {
    Step 'Consumer smoke test: install the .nupkg into a fresh app (net10.0 + net11.0)'
    foreach ($dir in 'bin', 'obj', '.packages') {
        Remove-Item -Recurse -Force (Join-Path 'tests/PackageSmokeTest' $dir) -ErrorAction SilentlyContinue
    }
    foreach ($tfm in 'net10.0', 'net11.0') {
        Invoke-Dotnet run --project tests/PackageSmokeTest -c $Configuration -f $tfm "-p:MLKemPackageVersion=$version"
    }

    if ($Aot) {
        # A lingering MSBuild process would keep ILCompiler.Build.Tasks.dll open in .packages and break the next run.
        # Restored afterwards, so an interactive PowerShell session keeps its own settings.
        $savedNodeReuse = $env:MSBUILDDISABLENODEREUSE
        $savedMsbuildServer = $env:DOTNET_CLI_USE_MSBUILD_SERVER
        $env:MSBUILDDISABLENODEREUSE = '1'
        $env:DOTNET_CLI_USE_MSBUILD_SERVER = '0'
        try {
            $rid = ((& dotnet --info) | Select-String '^\s*RID:\s*(\S+)').Matches[0].Groups[1].Value
            Step "Native AOT smoke test ($rid)"
            Invoke-Dotnet publish tests/PackageSmokeTest -c $Configuration -f net11.0 -r $rid `
                "-p:PublishAot=true" "-p:MLKemPackageVersion=$version" -o artifacts/aot
            $exe = if ($IsWindows) { 'artifacts/aot/PackageSmokeTest.exe' } else { './artifacts/aot/PackageSmokeTest' }
            & $exe
            if ($LASTEXITCODE -ne 0) { throw "Native AOT smoke test failed with exit code $LASTEXITCODE" }

            # The default AOT baseline excludes AVX2, so the run above covers the scalar path only.
            if ($rid -like '*-x64') {
                Step "Native AOT smoke test with AVX2 ($rid, x86-64-v3)"
                Invoke-Dotnet publish tests/PackageSmokeTest -c $Configuration -f net11.0 -r $rid `
                    "-p:PublishAot=true" "-p:IlcInstructionSet=x86-64-v3" "-p:MLKemPackageVersion=$version" -o artifacts/aot-avx2
                $exe = if ($IsWindows) { 'artifacts/aot-avx2/PackageSmokeTest.exe' } else { './artifacts/aot-avx2/PackageSmokeTest' }
                & $exe | Tee-Object -Variable smokeOutput
                if ($LASTEXITCODE -ne 0) { throw "AVX2 Native AOT smoke test failed with exit code $LASTEXITCODE" }
                if (($smokeOutput -join "`n") -notmatch 'AVX2=True, AOT=True') {
                    throw 'The AVX2 Native AOT binary does not report AVX2=True, AOT=True.'
                }
            }
        }
        finally {
            $env:MSBUILDDISABLENODEREUSE = $savedNodeReuse
            $env:DOTNET_CLI_USE_MSBUILD_SERVER = $savedMsbuildServer
        }
    }
}

Step 'Done'
Get-ChildItem artifacts/packages | Format-Table Name, Length
