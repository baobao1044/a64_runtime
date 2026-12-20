# Rebuild this original standalone ELF fixture; no dependency on an Android SDK.
[CmdletBinding()]
param([string]$OutputPath = (Join-Path $PSScriptRoot 'countdown.elf'))
$ErrorActionPreference = 'Stop'
$object = Join-Path ([IO.Path]::GetTempPath()) ("countdown-" + [Guid]::NewGuid() + ".o")
try {
    & llvm-mc -triple=aarch64-unknown-linux-gnu -filetype=obj -o $object (Join-Path $PSScriptRoot 'countdown.S')
    if ($LASTEXITCODE -ne 0) { throw 'llvm-mc failed' }
    & ld.lld -m aarch64elf -static --build-id=none --strip-all -z max-page-size=4096 -T (Join-Path $PSScriptRoot 'countdown.ld') -o $OutputPath $object
    if ($LASTEXITCODE -ne 0) { throw 'ld.lld failed' }
    & llvm-readelf -h -l -r $OutputPath
    if ($LASTEXITCODE -ne 0) { throw 'llvm-readelf failed' }
} finally {
    if (Test-Path -LiteralPath $object) { Remove-Item -LiteralPath $object }
}