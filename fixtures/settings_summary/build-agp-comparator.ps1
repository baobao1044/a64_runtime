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
    throw 'The hosted preinstalled Android SDK, JDK 17 and runner temp are required.'
}
$bt = Join-Path $sdk 'build-tools/35.0.0'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'
foreach ($file in @((Join-Path $sdk 'platforms/android-35/android.jar'),
    (Join-Path $sdk 'build-tools/34.0.0/source.properties'),
    (Join-Path $sdk 'licenses/android-sdk-license'),
    (Join-Path $jdk 'bin/javac.exe'), $zipalign, $apksigner)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Hosted SDK/JDK prerequisites or existing license setup missing: $file"
    }
}
$env:JAVA_HOME = $jdk
$env:Path = "$(Join-Path $jdk 'bin');$env:Path"
$work = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ("a64-agp-" + [Guid]::NewGuid()))).FullName
$env:ANDROID_USER_HOME = (New-Item -ItemType Directory -Path (Join-Path $work 'android-user')).FullName
$env:GRADLE_USER_HOME = (New-Item -ItemType Directory -Path (Join-Path $work 'gradle-user')).FullName
$gradleZip = Join-Path $work 'gradle-8.7-bin.zip'
$gradlePin = '544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d'
Invoke-WebRequest -Uri 'https://services.gradle.org/distributions/gradle-8.7-bin.zip' -OutFile $gradleZip
if ((Get-FileHash -LiteralPath $gradleZip -Algorithm SHA256).Hash.ToLowerInvariant() -cne $gradlePin) {
    throw 'The Gradle distribution does not match the published SHA-256.'
}
Expand-Archive -LiteralPath $gradleZip -DestinationPath $work
$gradle = Join-Path $work 'gradle-8.7/bin/gradle.bat'
Invoke-Tool $gradle @('--version')
Invoke-Tool $gradle @('--project-dir', $PSScriptRoot, '--no-daemon', '--no-build-cache',
    '--max-workers=2', '-Pandroid.builder.sdkDownload=false', 'assembleDebug')
$debugApks = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'build/outputs/apk/debug') -File -Filter '*.apk')
if ($debugApks.Count -ne 1) { throw "Expected exactly one ordinary debug APK; found $($debugApks.Count)." }
$originalApk = $debugApks[0].FullName
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'verify-comparator-zip.py'), $originalApk)
Invoke-Tool $zipalign @('-c', '4', $originalApk)
$verification = Invoke-Tool $apksigner @('verify', '--verbose', '--print-certs', $originalApk) | Out-String
$verification
if ($verification -notmatch '(?m)^Verified using v2 scheme .*: true\s*$') { throw 'The AGP artifact must verify under APK Signature Scheme v2.' }

if (Test-Path -LiteralPath $OutputDirectory) { throw 'The APK output directory must be new.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$apk = Join-Path $out 'settings-summary.apk'
Copy-Item -LiteralPath $originalApk -Destination $apk
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $apk).Hash.ToLowerInvariant()
$sourceSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $originalApk).Hash.ToLowerInvariant()
$wave2Pin = 'd0398d818237155bcf374fc6b08a67207ccfab0ebf905d30db1fd20a27d6ca7f'
if ($sha -cne $sourceSha -or $sha -ceq $wave2Pin) { throw 'Comparator is not a byte-identical copy of the distinct AGP output.' }
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS'), "$sha  settings-summary.apk" + [char]10, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'signing-verification.txt'), $verification, $utf8)
$bytes = (Get-Item -LiteralPath $apk).Length
Write-Output "AGP_APK_SHA256=$sha AGP_APK_BYTES=$bytes"
if ($env:GITHUB_OUTPUT) { Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "apk_sha256=$sha" }
