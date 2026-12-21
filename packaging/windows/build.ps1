<#
.SYNOPSIS
  Builds and stages the PQCore C ABI for a Windows target.

.DESCRIPTION
  Produces the static library and, unless -StaticOnly is set, the DLL plus its
  import library under a vcpkg-style prefix. Export names are checked against
  crates/ffi/pqcore-ffi/pqcore.def. Runs only on a Windows host.

.PARAMETER Target
  Rust target triple: x86_64-pc-windows-msvc, aarch64-pc-windows-msvc, or
  x86_64-pc-windows-gnu.

.PARAMETER Prefix
  Staging prefix (default: dist/windows).
#>
param(
    [ValidateSet("x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc", "x86_64-pc-windows-gnu")]
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$Prefix = "$PSScriptRoot\..\..\dist\windows",
    [switch]$StaticOnly
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
Push-Location $root
try {
    if (-not $IsWindows -and $env:OS -ne "Windows_NT") {
        throw "windows build: requires a Windows host"
    }
    cargo build -p pqcore-ffi --release --locked --target $Target
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

    $targetDir = Join-Path $root "target\$Target\release"
    $includeDir = Join-Path $Prefix "include"
    $libDir = Join-Path $Prefix "lib"
    $binDir = Join-Path $Prefix "bin"
    $pkgDir = Join-Path $Prefix "lib\pkgconfig"
    $cmakeDir = Join-Path $Prefix "share\pqcore\cmake"
    New-Item -ItemType Directory -Force -Path $includeDir, $libDir, $binDir, $pkgDir, $cmakeDir | Out-Null

    Copy-Item "include\pqcore.h" (Join-Path $includeDir "pqcore.h") -Force
    Copy-Item "LICENSE" (Join-Path $Prefix "LICENSE") -Force
    Copy-Item "crates\ffi\pqcore-ffi\pqcore.def" (Join-Path $libDir "pqcore.def") -Force

    $version = "0.1.0"
    $systemLibs = "-lkernel32 -ladvapi32 -lbcrypt -lntdll"

    if ($Target -like "*-windows-msvc") {
        Copy-Item (Join-Path $targetDir "pqcore_ffi.lib") (Join-Path $libDir "pqcore_ffi.lib") -Force
        if (-not $StaticOnly) {
            Copy-Item (Join-Path $targetDir "pqcore_ffi.dll") (Join-Path $binDir "pqcore_ffi.dll") -Force
            $importLib = Join-Path $targetDir "pqcore_ffi.dll.lib"
            if (Test-Path $importLib) {
                Copy-Item $importLib (Join-Path $libDir "pqcore_ffi.dll.lib") -Force
            }
        }
    } else {
        Copy-Item (Join-Path $targetDir "libpqcore_ffi.a") (Join-Path $libDir "libpqcore_ffi.a") -Force
        if (-not $StaticOnly) {
            Copy-Item (Join-Path $targetDir "pqcore_ffi.dll") (Join-Path $binDir "pqcore_ffi.dll") -Force
            if (Test-Path (Join-Path $targetDir "libpqcore_ffi.dll.a")) {
                Copy-Item (Join-Path $targetDir "libpqcore_ffi.dll.a") (Join-Path $libDir "libpqcore_ffi.dll.a") -Force
            }
        }
    }

    $pc = Get-Content "packaging\pkgconfig\pqcore.pc.in" -Raw
    $pc = $pc.Replace("@PREFIX@", $Prefix.Replace("\", "/"))
    $pc = $pc.Replace("@VERSION@", $version)
    $pc = $pc.Replace("@LIBS_PRIVATE@", $systemLibs)
    Set-Content -Path (Join-Path $pkgDir "pqcore.pc") -Value $pc

    $cmake = Get-Content "packaging\cmake\pqcoreConfig.cmake.in" -Raw
    $cmake = $cmake.Replace("@PREFIX@", $Prefix.Replace("\", "/"))
    $cmake = $cmake.Replace("@VERSION@", $version)
    $cmake = $cmake.Replace("@ABI_VERSION@", "1")
    $cmake = $cmake.Replace("@SHARED_LIBRARY@", (Join-Path $binDir "pqcore_ffi.dll").Replace("\", "/"))
    $cmake = $cmake.Replace("@STATIC_LIBRARY@", (Join-Path $libDir "pqcore_ffi.lib").Replace("\", "/"))
    $cmake = $cmake.Replace("@SYSTEM_LIBRARIES@", "kernel32;advapi32;bcrypt;ntdll")
    Set-Content -Path (Join-Path $cmakeDir "pqcoreConfig.cmake") -Value $cmake

    if (-not $StaticOnly) {
        & "$PSScriptRoot\check-exports.ps1" -Dll (Join-Path $binDir "pqcore_ffi.dll")
    }

    Write-Host "windows build: staged pqcore $version for $Target under $Prefix"
} finally {
    Pop-Location
}
