<#
.SYNOPSIS
  Compares the exports of pqcore_ffi.dll with the canonical pqcore.def list.

.DESCRIPTION
  Uses dumpbin on MSVC developer prompts and objdump from MinGW otherwise.
  Any extra or missing pqcore_* export fails the build.
#>
param(
    [Parameter(Mandatory = $true)][string]$Dll,
    [string]$Def = "$PSScriptRoot\..\..\crates\ffi\pqcore-ffi\pqcore.def"
)

$ErrorActionPreference = "Stop"

$expected = Get-Content $Def |
    Where-Object { $_ -match '^\s+pqcore_[a-z0-9_]+\s*$' } |
    ForEach-Object { $_.Trim() } |
    Sort-Object -Unique

if (Get-Command dumpbin -ErrorAction SilentlyContinue) {
    $exports = & dumpbin /nologo /exports $Dll | ForEach-Object {
        if ($_ -match '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\S+)\s*$') { $Matches[1] }
    }
} elseif (Get-Command objdump -ErrorAction SilentlyContinue) {
    $exports = & objdump -p $Dll | ForEach-Object {
        if ($_ -match '^\s*\[\s*\d+\]\s+(\S+)\s*$') { $Matches[1] }
    }
} else {
    throw "exports check: dumpbin or objdump is required"
}

$actual = $exports | Where-Object { $_ -match '^pqcore_' } | Sort-Object -Unique
$difference = Compare-Object $expected $actual
if ($difference) {
    $difference | Format-Table | Out-String | Write-Host
    throw "exports check: DLL exports differ from pqcore.def"
}

Write-Host "windows exports: passed ($($expected.Count) pqcore symbols)"
