param([Parameter(Mandatory)][string] $OutputDirectory)
$ErrorActionPreference = 'Stop'

function Invoke-Tool([string] $File, [string[]] $Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path -Leaf $File) failed with exit $LASTEXITCODE" }
}

$sdk = $env:ANDROID_HOME
if (-not $sdk) { $sdk = $env:ANDROID_SDK_ROOT }
$jdk = $env:JAVA_HOME_17_X64
if (-not $sdk -or -not $jdk -or -not $env:RUNNER_TEMP) {
    throw 'Hosted preinstalled SDK, JDK 17, and runner temp are required.'
}
$tools = Join-Path $sdk 'build-tools/35.0.0'
$android = Join-Path $sdk 'platforms/android-35/android.jar'
$javac = Join-Path $jdk 'bin/javac.exe'
$jar = Join-Path $jdk 'bin/jar.exe'
$d8 = Join-Path $tools 'd8.bat'
$aapt2 = Join-Path $tools 'aapt2.exe'
$dexdump = Join-Path $tools 'dexdump.exe'
foreach ($required in @($android, $javac, $jar, $d8, $aapt2, $dexdump)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Missing preinstalled tool/component $(Split-Path -Leaf $required); no SDK installation attempted."
    }
}
$env:JAVA_HOME = $jdk
$env:Path = "$(Join-Path $jdk 'bin');$env:Path"
$parent = (New-Item -Type Directory -Path (Join-Path $env:RUNNER_TEMP ('wave68-' + [Guid]::NewGuid().ToString('N')))).FullName
$classes = (New-Item -Type Directory -Path (Join-Path $parent 'classes')).FullName
$dex = (New-Item -Type Directory -Path (Join-Path $parent 'dex')).FullName
$bytecode = Join-Path $parent 'owned.jar'
$linkedManifest = Join-Path $parent 'linked-resources.apk'
Invoke-Tool $javac @('--release', '8', '-classpath', $android, '-d', $classes, (Join-Path $PSScriptRoot 'HarvestActivity.java'))
Invoke-Tool $jar @('--create', '--file', $bytecode, '-C', $classes, '.')
Invoke-Tool $d8 @('--min-api', '23', '--lib', $android, '--output', $dex, $bytecode)
Invoke-Tool $aapt2 @('link', '--manifest', (Join-Path $PSScriptRoot 'AndroidManifest.xml'), '-I', $android, '-o', $linkedManifest)
$disasm = Invoke-Tool $dexdump @('-d', (Join-Path $dex 'classes.dex')) | Out-String
$utf8 = [Text.UTF8Encoding]::new($false)
$disasmPath = Join-Path $parent 'dexdump.txt'
[IO.File]::WriteAllText($disasmPath, $disasm, $utf8)
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'component.py'), 'freeze',
    '--dex', (Join-Path $dex 'classes.dex'), '--linked', $linkedManifest, '--disassembly', $disasmPath,
    '--out', $OutputDirectory)
