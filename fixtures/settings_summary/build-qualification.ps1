param([Parameter(Mandatory)][string] $OutputDirectory)
$ErrorActionPreference = 'Stop'

function Invoke-Tool([string] $File, [string[]] $Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$(Split-Path -Leaf $File) failed with exit $LASTEXITCODE"
    }
}

$sdk = $env:ANDROID_HOME
if (-not $sdk) { $sdk = $env:ANDROID_SDK_ROOT }
$jdk = $env:JAVA_HOME_17_X64
if (-not $sdk -or -not $jdk -or -not $env:RUNNER_TEMP) {
    throw 'The preinstalled Android SDK, JDK 17, and runner temp directory are required.'
}
$env:JAVA_HOME = $jdk
$javaBin = Join-Path $jdk 'bin'
$env:Path = "$javaBin;$env:Path"
$bt = Join-Path $sdk 'build-tools/35.0.0'
$androidJar = Join-Path $sdk 'platforms/android-35/android.jar'
$aapt = Join-Path $bt 'aapt2.exe'
$d8 = Join-Path $bt 'd8.bat'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'
$javac = Join-Path $javaBin 'javac.exe'
$jar = Join-Path $javaBin 'jar.exe'
$keytool = Join-Path $javaBin 'keytool.exe'
foreach ($file in @($androidJar, $aapt, $d8, $zipalign, $apksigner, $javac, $jar, $keytool)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Missing preinstalled tool or platform file: $file"
    }
}
$javaVersion = Invoke-Tool $javac @('-version')
$javaVersion
git -C $PSScriptRoot rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Could not identify the fixture source commit.' }

if (Test-Path -LiteralPath $OutputDirectory) { throw 'The APK output directory must be new.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$work = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ("a64-wave2-" + [Guid]::NewGuid()))).FullName
$gen = (New-Item -ItemType Directory -Path (Join-Path $work 'gen')).FullName
$classes = (New-Item -ItemType Directory -Path (Join-Path $work 'classes')).FullName
$dex = (New-Item -ItemType Directory -Path (Join-Path $work 'dex')).FullName
$source = Join-Path $PSScriptRoot 'src/main'
$manifest = Join-Path $work 'AndroidManifest.xml'
$xml = [IO.File]::ReadAllText((Join-Path $source 'AndroidManifest.xml'))
# Supply the namespace normally merged by Gradle; keep the authored source unchanged.
if (-not $xml.StartsWith('<manifest xmlns:')) { throw 'Unexpected authored manifest shape.' }
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($manifest, $xml.Replace('<manifest xmlns:', '<manifest package="example.settingssummary" xmlns:'), $utf8)

$res = Join-Path $work 'resources.zip'
$unsigned = Join-Path $work 'unsigned.apk'
$classJar = Join-Path $work 'classes.jar'
$aligned = Join-Path $work 'aligned.apk'
$apk = Join-Path $out 'settings-summary.apk'
Invoke-Tool $aapt @('compile', '--dir', (Join-Path $source 'res'), '-o', $res)
Invoke-Tool $aapt @('link', '-I', $androidJar, '--manifest', $manifest, '--java', $gen,
    '--min-sdk-version', '23', '--target-sdk-version', '35', '--version-code', '1',
    '--version-name', '1', '-o', $unsigned, $res)
$sources = @(Get-ChildItem -Path (Join-Path $source 'java'),$gen -Recurse -File -Filter '*.java' | Sort-Object FullName | ForEach-Object FullName)
if ($sources.Count -ne 3) { throw "Expected two Activities and one generated R.java; got $($sources.Count)." }
Invoke-Tool $javac (@('--release', '8', '-encoding', 'UTF-8', '-classpath', $androidJar, '-d', $classes) + $sources)
Invoke-Tool $jar @('cf', $classJar, '-C', $classes, '.')
Invoke-Tool $d8 @('--lib', $androidJar, '--min-api', '23', '--output', $dex, $classJar)
if (-not (Test-Path -LiteralPath (Join-Path $dex 'classes.dex') -PathType Leaf)) { throw 'D8 did not emit classes.dex.' }
Invoke-Tool $jar @('uf', $unsigned, '-C', $dex, 'classes.dex')
Invoke-Tool $zipalign @('-f', '4', $unsigned, $aligned)

$key = Join-Path $work 'ephemeral-fixture.p12'
$env:A64_WAVE2_EPHEMERAL_PASS = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
try {
    Invoke-Tool $keytool @('-genkeypair', '-keystore', $key, '-storetype', 'PKCS12',
        '-storepass:env', 'A64_WAVE2_EPHEMERAL_PASS', '-alias', 'fixture',
        '-keyalg', 'RSA', '-keysize', '2048', '-validity', '3650', '-dname', 'CN=Owned Settings Summary Test Fixture')
    Invoke-Tool $apksigner @('sign', '--ks', $key, '--ks-key-alias', 'fixture',
        '--ks-pass', 'env:A64_WAVE2_EPHEMERAL_PASS', '--v1-signing-enabled', 'true',
        '--v2-signing-enabled', 'true', '--v3-signing-enabled', 'false', '--v4-signing-enabled', 'false',
        '--out', $apk, $aligned)
} finally {
    Remove-Item Env:A64_WAVE2_EPHEMERAL_PASS -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $key) { Remove-Item -LiteralPath $key -Force }
}
Invoke-Tool $zipalign @('-c', '4', $apk)
$verification = Invoke-Tool $apksigner @('verify', '--verbose', '--print-certs', $apk) | Out-String
$verification
if ($verification -notmatch '(?m)^Verified using v2 scheme .*: true\s*$') { throw 'The fixture must verify under APK Signature Scheme v2.' }
$bytes = (Get-Item -LiteralPath $apk).Length
if ($bytes -lt 1 -or $bytes -gt 2MB) { throw "APK size outside the Wave 1 input bounds: $bytes." }
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $apk).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS'), "$sha  settings-summary.apk" + [char]10, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'signing-verification.txt'), $verification, $utf8)
Write-Output "APK_SHA256=$sha APK_BYTES=$bytes"
if ($env:GITHUB_OUTPUT) { Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "apk_sha256=$sha" }
