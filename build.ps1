#!/usr/bin/env pwsh
<#
.SYNOPSIS
  One command to verify and package PostQuantum.MLKem (Windows, Linux, macOS — PowerShell 7+).

.DESCRIPTION
  restore -> build (warnings = errors) -> tests on net10.0 + net11.0 -> scalar-path tests (x64)
  -> pack (.nupkg + .snupkg, package validation) -> consumer smoke test against the .nupkg
  -> optional Native AOT smoke test.
  Output: artifacts/packages/PostQuantum.MLKem.<version>.nupkg

.EXAMPLE
  ./build.ps1
  ./build.ps1 -VersionSuffix preview.1 -Aot
#>
[CmdletBinding()]
param(
    [string] $Configuration = 'Release',
    [string] $VersionSuffix = '',
    [switch] $SkipTests,
    [switch] $Aot
)

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'

$versionArgs = @()
if ($VersionSuffix) { $versionArgs = @("-p:VersionSuffix=$VersionSuffix") }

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
}

Step 'Pack'
Remove-Item -Recurse -Force artifacts/packages -ErrorAction SilentlyContinue
Invoke-Dotnet pack src/PostQuantum.MLKem -c $Configuration --no-build @versionArgs
$package = Get-ChildItem artifacts/packages -Filter 'PostQuantum.MLKem.*.nupkg' | Select-Object -First 1
$version = $package.BaseName.Substring('PostQuantum.MLKem.'.Length)
Write-Host "Package: $($package.FullName) (version $version)"

if (-not $SkipTests) {
    Step 'Consumer smoke test: install the .nupkg into a fresh app (net10.0 + net11.0)'
    foreach ($dir in 'bin', 'obj', '.packages') {
        Remove-Item -Recurse -Force (Join-Path 'tests/PackageSmokeTest' $dir) -ErrorAction SilentlyContinue
    }
    foreach ($tfm in 'net10.0', 'net11.0') {
        Invoke-Dotnet run --project tests/PackageSmokeTest -c $Configuration -f $tfm "-p:MLKemPackageVersion=$version"
    }

    if ($Aot) {
        $rid = ((& dotnet --info) | Select-String '^\s*RID:\s*(\S+)').Matches[0].Groups[1].Value
        Step "Native AOT smoke test ($rid)"
        Invoke-Dotnet publish tests/PackageSmokeTest -c $Configuration -f net11.0 -r $rid `
            -p:PublishAot=true "-p:MLKemPackageVersion=$version" -o artifacts/aot
        $exe = if ($IsWindows) { 'artifacts/aot/PackageSmokeTest.exe' } else { './artifacts/aot/PackageSmokeTest' }
        & $exe
        if ($LASTEXITCODE -ne 0) { throw "Native AOT smoke test failed with exit code $LASTEXITCODE" }
    }
}

Step 'Done'
Get-ChildItem artifacts/packages | Format-Table Name, Length
