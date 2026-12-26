[CmdletBinding()]
param(
    [string]$Ndk = $(if ($env:ANDROID_NDK_HOME) { $env:ANDROID_NDK_HOME } elseif ($env:ANDROID_HOME) { Join-Path $env:ANDROID_HOME 'ndk\30.0.16248370' } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk\ndk\30.0.16248370' }),
    [string]$Output = (Join-Path $PSScriptRoot 'timer-songyuan')
)

$ErrorActionPreference = 'Stop'
$cc = Join-Path $Ndk 'toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang.cmd'
if (-not (Test-Path -LiteralPath $cc -PathType Leaf)) {
    throw "NDK compiler not found: $cc. Install NDK 30.0.16248370 or pass -Ndk <ndk-root>."
}

$Output = [IO.Path]::GetFullPath($Output)
$sourceDir = Join-Path $PSScriptRoot 'source\timer'
$timerArgs = @(
    '-O2', '-std=gnu11', '-static', '-fno-stack-protector', '-fno-pic', '-I.',
    '-ffunction-sections', '-fdata-sections', 'timer.c', '-o', $Output,
    '-Wl,--gc-sections', '-Wl,-s', '-Wl,--build-id=none', '-Wl,-z,norelro',
    '-pthread', '-Wall', '-Wextra'
)

Push-Location $sourceDir
try {
    & $cc @timerArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Compiler exited with code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

$item = Get-Item -LiteralPath $Output
$hash = Get-FileHash -Algorithm SHA256 -LiteralPath $Output
Write-Host ("built {0} ({1} bytes)" -f $Output, $item.Length)
Write-Host ("SHA256 {0}" -f $hash.Hash)
