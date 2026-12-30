<#
.SYNOPSIS
  Compiles VaultGuard Phase 2 WDK kernel drivers (vault_minifilter.sys & vault_guard_ob.sys)
  using MSVC + Windows Driver Kit (WDK) on a Windows CI runner or isolated Windows VM.
  Does NOT install or load drivers and does NOT modify host Windows security settings.
#>
param(
    [string]$OutDir = "$PSScriptRoot\build"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Locate latest WDK include & lib directories
$kitsRoot = "C:\Program Files (x86)\Windows Kits\10"
if (-not (Test-Path "$kitsRoot\Include")) {
    Write-Warning "Windows Kits not found at $kitsRoot."
    exit 2
}

$kmVer = Get-ChildItem "$kitsRoot\Include" -Directory |
    Where-Object { Test-Path "$($_.FullName)\km\fltKernel.h" } |
    Sort-Object Name -Descending |
    Select-Object -First 1

if (-not $kmVer) {
    Write-Warning "WDK kernel headers (km\fltKernel.h) not installed on this runner."
    exit 2
}

$ver = $kmVer.Name
Write-Host "Found WDK version: $ver"

# Locate cl.exe & link.exe via vswhere
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    Write-Warning "vswhere.exe not found."
    exit 2
}
$vsPath = & $vswhere -latest -property installationPath
$cl = Get-ChildItem "$vsPath\VC\Tools\MSVC" -Recurse -Filter "cl.exe" |
    Where-Object { $_.FullName -match "Hostx64\\x64\\cl\.exe$" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1

if (-not $cl) {
    Write-Warning "MSVC x64 cl.exe not found."
    exit 2
}

$binDir = $cl.Directory.FullName
$link = Join-Path $binDir "link.exe"
$msvcRoot = $cl.Directory.Parent.Parent.Parent.FullName

$incFlags = @(
    "/I$kitsRoot\Include\$ver\km",
    "/I$kitsRoot\Include\$ver\shared",
    "/I$kitsRoot\Include\$ver\km\crt",
    "/I$msvcRoot\include",
    "/I$PSScriptRoot"
)

$commonCFlags = @(
    "/nologo", "/c", "/W4", "/WX", "/wd4324", "/wd4201", "/O2", "/kernel", "/GS", "/Zp8",
    "/D_AMD64_", "/D_WIN64", "/DAMD64", "/DNTDDI_VERSION=0x0A00000B", "/D_WIN32_WINNT=0x0A00"
) + $incFlags

$kmLib = "$kitsRoot\Lib\$ver\km\x64"

function Build-Driver($Name, $Source, $Libs) {
    $obj = Join-Path $OutDir "$Name.obj"
    $sys = Join-Path $OutDir "$Name.sys"
    Write-Host "Compiling $Name.sys ..."
    & $cl.FullName @commonCFlags "/Fo$obj" $Source
    if ($LASTEXITCODE -ne 0) { throw "Compilation failed for $Name" }

    $linkArgs = @(
        "/NOLOGO", "/DRIVER", "/SUBSYSTEM:NATIVE", "/NODEFAULTLIB",
        "/ENTRY:DriverEntry", "/INTEGRITYCHECK", "/OPT:REF", "/OPT:ICF",
        "/LIBPATH:$kmLib", "/OUT:$sys", $obj
    ) + $Libs
    & $link @linkArgs
    if ($LASTEXITCODE -ne 0) { throw "Link failed for $Name" }
    Write-Host "Built: $sys"
}

Build-Driver "vault_minifilter" "$PSScriptRoot\vault_minifilter\vault_minifilter.c" @("ntoskrnl.lib", "hal.lib", "fltMgr.lib", "wdmsec.lib")
Build-Driver "vault_guard_ob"   "$PSScriptRoot\vault_guard_ob\vault_guard_ob.c"     @("ntoskrnl.lib", "hal.lib", "wdmsec.lib")
Copy-Item "$PSScriptRoot\vault_guard.inf" -Destination $OutDir -Force
Write-Host "SUCCESS: WDK kernel drivers compiled cleanly (unsigned dev build — VM Test Signing only)."
