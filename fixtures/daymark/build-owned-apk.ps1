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
    throw 'Hosted preinstalled Android SDK, JDK 17 and runner temp are required.'
}
$bt = Join-Path $sdk 'build-tools/35.0.0'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'
$aapt2 = Join-Path $bt 'aapt2.exe'
foreach ($file in @((Join-Path $sdk 'platforms/android-35/android.jar'),
    (Join-Path $sdk 'build-tools/35.0.0/source.properties'),
    (Join-Path $sdk 'licenses/android-sdk-license'),
    (Join-Path $jdk 'bin/javac.exe'), $zipalign, $apksigner, $aapt2)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw 'Missing hosted SDK/JDK tools or pre-existing Android SDK license configuration; no installation or license acceptance was attempted.'
    }
}
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe.py'), 'source')
$env:JAVA_HOME = $jdk
$env:Path = "$(Join-Path $jdk 'bin');$env:Path"
$work = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ("a64-daymark-" + [Guid]::NewGuid()))).FullName
$env:ANDROID_USER_HOME = (New-Item -ItemType Directory -Path (Join-Path $work 'android-user')).FullName
$env:GRADLE_USER_HOME = (New-Item -ItemType Directory -Path (Join-Path $work 'gradle-user')).FullName
$gradleZip = Join-Path $work 'gradle-8.7-bin.zip'
$gradlePin = '544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d'
Invoke-WebRequest -Uri 'https://services.gradle.org/distributions/gradle-8.7-bin.zip' -OutFile $gradleZip
if ((Get-FileHash -LiteralPath $gradleZip -Algorithm SHA256).Hash.ToLowerInvariant() -cne $gradlePin) {
    throw 'The Gradle 8.7 binary distribution does not match the official checksum.'
}
Expand-Archive -LiteralPath $gradleZip -DestinationPath $work
$gradle = Join-Path $work 'gradle-8.7/bin/gradle.bat'
Invoke-Tool $gradle @('--version')
Invoke-Tool $gradle @('--project-dir', $PSScriptRoot, '--no-daemon', '--no-build-cache',
    '--max-workers=2', '-Pandroid.builder.sdkDownload=false', ':app:assembleDebug')
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe.py'), 'source')
$debugApks = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'app/build/outputs/apk/debug') -File -Filter '*.apk')
if ($debugApks.Count -ne 1) { throw 'Expected exactly one ordinary AGP debug APK.' }
$original = $debugApks[0].FullName
Invoke-Tool $zipalign @('-c', '4', $original)
$verification = Invoke-Tool $apksigner @('verify', '--verbose', '--print-certs', $original) | Out-String
if ($verification -notmatch '(?m)^Verified using v2 scheme .*: true\s*$') { throw 'APK Signature Scheme v2 did not verify.' }
$badging = Invoke-Tool $aapt2 @('dump', 'badging', $original) | Out-String
$tree = Invoke-Tool $aapt2 @('dump', 'xmltree', $original, '--file', 'res/layout/daymark.xml') | Out-String
$resources = Invoke-Tool $aapt2 @('dump', 'resources', $original) | Out-String
if (Test-Path -LiteralPath $OutputDirectory) { throw 'The pinned output directory must be new.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$apk = Join-Path $out 'daymark.apk'
Copy-Item -LiteralPath $original -Destination $apk
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $apk).Hash -cne (Get-FileHash -Algorithm SHA256 -LiteralPath $original).Hash) {
    throw 'Artifact staging changed the signed AGP output bytes.'
}
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $out 'signing-verification.txt'), $verification, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'sdk-badging.txt'), $badging, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'sdk-layout-tree.txt'), $tree, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'sdk-resources.txt'), $resources, $utf8)
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe.py'), 'freeze', '--apk', $apk)
