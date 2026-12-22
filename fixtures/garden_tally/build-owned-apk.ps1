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
    throw 'Hosted preinstalled Android SDK, JDK 17 and runner temp are required.'
}
$bt = Join-Path $sdk 'build-tools/35.0.0'
$ndk = Join-Path $sdk 'ndk/27.3.13750724'
$cmake = Join-Path $sdk 'cmake/3.30.5/bin/cmake.exe'
$llvm = Join-Path $ndk 'toolchains/llvm/prebuilt/windows-x86_64/bin'
$required = [ordered]@{
    'API35' = (Join-Path $sdk 'platforms/android-35/android.jar')
    'existing SDK terms configuration' = (Join-Path $sdk 'licenses/android-sdk-license')
    'JDK17' = (Join-Path $jdk 'bin/javac.exe')
    'Build Tools 35 zipalign' = (Join-Path $bt 'zipalign.exe')
    'Build Tools 35 apksigner' = (Join-Path $bt 'apksigner.bat')
    'Build Tools 35 AAPT2' = (Join-Path $bt 'aapt2.exe')
    'NDK r27d' = (Join-Path $ndk 'source.properties')
    'NDK Clang' = (Join-Path $llvm 'clang++.exe')
    'NDK LLVM objdump' = (Join-Path $llvm 'llvm-objdump.exe')
    'NDK LLVM readelf' = (Join-Path $llvm 'llvm-readelf.exe')
    'Android SDK CMake 3.30.5' = $cmake
    'Android SDK CMake Ninja' = (Join-Path (Split-Path -Parent $cmake) 'ninja.exe')
}
$missing = @($required.Keys | Where-Object { -not (Test-Path -LiteralPath $required[$_] -PathType Leaf) })
if ($missing.Count) {
    throw "Missing preinstalled hosted tools: $($missing -join ', '). No SDK component installation or license acceptance was attempted."
}
Invoke-Tool $required['NDK Clang'] @('--version')
Invoke-Tool $cmake @('--version')
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe.py'), 'source')

$env:JAVA_HOME = $jdk
$env:Path = "$(Join-Path $jdk 'bin');$env:Path"
$work = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ("garden-" + [Guid]::NewGuid().ToString('N').Substring(0, 10)))).FullName
$env:ANDROID_USER_HOME = (New-Item -ItemType Directory -Path (Join-Path $work 'android-user')).FullName
$env:GRADLE_USER_HOME = (New-Item -ItemType Directory -Path (Join-Path $work 'gradle-user')).FullName
$gradleZip = Join-Path $work 'gradle-8.7-bin.zip'
$gradlePin = '544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d'
Invoke-WebRequest -Uri 'https://services.gradle.org/distributions/gradle-8.7-bin.zip' -OutFile $gradleZip
if ((Get-FileHash -LiteralPath $gradleZip -Algorithm SHA256).Hash.ToLowerInvariant() -cne $gradlePin) {
    throw 'The Gradle 8.7 archive did not match the published checksum.'
}
Expand-Archive -LiteralPath $gradleZip -DestinationPath $work
$gradle = Join-Path $work 'gradle-8.7/bin/gradle.bat'
Invoke-Tool $gradle @('--project-dir', $PSScriptRoot, '--no-daemon', '--no-build-cache',
    '--max-workers=2', '-Pandroid.builder.sdkDownload=false', ':app:assembleDebug')
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe.py'), 'source')

$debugApks = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'app/build/outputs/apk/debug') -File -Filter '*.apk')
if ($debugApks.Count -ne 1) { throw 'Expected exactly one ordinary AGP debug APK.' }
$original = $debugApks[0].FullName
Invoke-Tool $required['Build Tools 35 zipalign'] @('-c', '-p', '4', $original)
$verify = Invoke-Tool $required['Build Tools 35 apksigner'] @('verify', '--verbose', '--print-certs', $original) | Out-String
if ($verify -notmatch '(?m)^Verified using v2 scheme .*: true\s*$') { throw 'APK v2 signing did not verify.' }
$badging = Invoke-Tool $required['Build Tools 35 AAPT2'] @('dump', 'badging', $original) | Out-String
if (Test-Path -LiteralPath $OutputDirectory) { throw 'The pinned output directory must be new.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$apk = Join-Path $out 'garden-tally.apk'
Copy-Item -LiteralPath $original -Destination $apk
if ((Get-FileHash -LiteralPath $apk -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash) {
    throw 'Staging changed the APK bytes.'
}
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $out 'signing-verification.txt'), $verify, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'sdk-badging.txt'), $badging, $utf8)
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe.py'), 'freeze', '--apk', $apk, '--llvm', $llvm)
