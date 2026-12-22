<#
.SYNOPSIS
  Compares the exports of pqcore_ffi.dll with the canonical pqcore.def list.

.DESCRIPTION
  Reads the PE export table with the first available tool:
    dumpbin (MSVC; resolved from PATH or from a Visual Studio install),
    llvm-readobj --coff-exports (LLVM), or objdump -p (MinGW/binutils).
  Any extra or missing pqcore_* export fails the build, and the 36-symbol
  ABI 1 list in pqcore.def is itself checked. The script never compares a
  null export list: an unreadable DLL or an empty tool output is an explicit
  error.

  On a plain GitHub Windows runner dumpbin is usually installed but not on
  PATH. The script locates it through vswhere instead of requiring a
  Developer PowerShell, so the check works in any PowerShell step.
#>
param(
    [Parameter(Mandatory = $true)][string]$Dll,
    [string]$Def = "$PSScriptRoot\..\..\crates\ffi\pqcore-ffi\pqcore.def"
)

$ErrorActionPreference = "Stop"

# ABI 1 is fixed at 36 pqcore_* exports; pqcore.def is the canonical list.
$expectedAbiCount = 36

if (-not (Test-Path -LiteralPath $Dll)) {
    throw "exports check: DLL not found: $Dll"
}

$expected = @(Get-Content -LiteralPath $Def |
    Where-Object { $_ -match '^\s+pqcore_[a-z0-9_]+\s*$' } |
    ForEach-Object { $_.Trim() } |
    Sort-Object -Unique)

if ($expected.Count -ne $expectedAbiCount) {
    throw "exports check: pqcore.def lists $($expected.Count) pqcore_* symbols, expected $expectedAbiCount for ABI 1"
}

function Resolve-Dumpbin {
    $command = Get-Command dumpbin -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if (-not $programFilesX86) {
        return $null
    }
    $vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) {
        return $null
    }
    $installation = & $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationPath
    if (-not $installation) {
        return $null
    }
    $hostDir = if ([Environment]::Is64BitOperatingSystem) { 'Hostx64' } else { 'Hostx86' }
    $archDir = if ([Environment]::Is64BitProcess) { 'x64' } else { 'x86' }
    $pattern = Join-Path $installation "VC\Tools\MSVC\*\bin\$hostDir\$archDir\dumpbin.exe"
    $candidate = Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($candidate) {
        return $candidate.FullName
    }
    return $null
}

$tool = $null
$exports = @()

$dumpbin = Resolve-Dumpbin
if ($dumpbin) {
    $tool = "dumpbin"
    $exports = @(& $dumpbin /nologo /exports $Dll | ForEach-Object {
            if ($_ -match '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\S+)\s*$') { $Matches[1] }
        })
} elseif (Get-Command llvm-readobj -ErrorAction SilentlyContinue) {
    $tool = "llvm-readobj"
    $exports = @(& llvm-readobj --coff-exports $Dll | ForEach-Object {
            if ($_ -match '^\s*Name:\s+(\S+)\s*$') { $Matches[1] }
        })
} elseif (Get-Command objdump -ErrorAction SilentlyContinue) {
    $tool = "objdump"
    $exports = @(& objdump -p $Dll | ForEach-Object {
            if ($_ -match '^\s*\[\s*\d+\]\s+(\S+)\s*$') { $Matches[1] }
        })
} else {
    throw "exports check: no PE export reader found. Install the MSVC build tools (dumpbin), LLVM (llvm-readobj --coff-exports), or binutils (objdump -p)."
}

if ($exports.Count -eq 0) {
    throw "exports check: '$tool' returned no export entries for $Dll. The DLL may be unreadable or the tool is not usable in this environment."
}

$actual = @($exports | Where-Object { $_ -match '^pqcore_' } | Sort-Object -Unique)
if ($actual.Count -eq 0) {
    throw "exports check: '$tool' reported $($exports.Count) exports but none matched pqcore_* in $Dll."
}

$missing = @($expected | Where-Object { $actual -notcontains $_ })
$extra = @($actual | Where-Object { $expected -notcontains $_ })
if ($missing.Count -gt 0 -or $extra.Count -gt 0) {
    if ($missing.Count -gt 0) {
        Write-Host "exports check: missing from DLL: $($missing -join ', ')"
    }
    if ($extra.Count -gt 0) {
        Write-Host "exports check: not in pqcore.def: $($extra -join ', ')"
    }
    throw "exports check: DLL exports differ from pqcore.def (missing $($missing.Count), unexpected $($extra.Count))"
}

Write-Host "windows exports: passed ($($expected.Count) pqcore symbols via $tool)"
