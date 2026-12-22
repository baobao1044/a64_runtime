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
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe-owned-apk.py'), '--source-only')
$env:JAVA_HOME = $jdk
$env:Path = "$(Join-Path $jdk 'bin');$env:Path"
$work = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ("a64-pocket-rally-" + [Guid]::NewGuid()))).FullName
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
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe-owned-apk.py'), '--source-only')
$debugApks = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'app/build/outputs/apk/debug') -File -Filter '*.apk')
if ($debugApks.Count -ne 1) { throw 'Expected exactly one ordinary AGP debug APK.' }
$original = $debugApks[0].FullName
Invoke-Tool $zipalign @('-c', '4', $original)
$verification = Invoke-Tool $apksigner @('verify', '--verbose', '--print-certs', $original) | Out-String
if ($verification -notmatch '(?m)^Verified using v2 scheme .*: true\s*$') { throw 'APK Signature Scheme v2 did not verify.' }
$badging = Invoke-Tool $aapt2 @('dump', 'badging', $original) | Out-String
if ($badging -notmatch "(?m)^package: name='org\.a64runtime\.scoreboard'" -or
    $badging -notmatch "(?m)^launchable-activity: name='org\.a64runtime\.scoreboard\.ScoreActivity'" -or
    $badging -notmatch "(?m)^sdkVersion:'23'" -or
    $badging -notmatch "(?m)^targetSdkVersion:'35'" -or
    $badging -match '(?m)^(uses-permission|native-code):') {
    throw 'Official APK metadata did not match the owned pure-SDK app.'
}
if (Test-Path -LiteralPath $OutputDirectory) { throw 'The pinned output directory must be new.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$apk = Join-Path $out 'pocket-rally.apk'
Copy-Item -LiteralPath $original -Destination $apk
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $apk).Hash.ToLowerInvariant()
if ($sha -cne (Get-FileHash -Algorithm SHA256 -LiteralPath $original).Hash.ToLowerInvariant()) {
    throw 'Artifact staging changed signed AGP output bytes.'
}
$size = (Get-Item -LiteralPath $apk).Length
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS'), "$sha  pocket-rally.apk" + [char]10, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'signing-verification.txt'), $verification, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'sdk-badging.txt'), $badging, $utf8)
$profilePath = Join-Path $out 'zip-profile.json'
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe-owned-apk.py'),
    '--archive-profile', $apk, '--out', $profilePath)
$profile = Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
$eligible = $profile.status -in @('canonical', 'official-local-alignment-only')
if ($profile.apk_sha256 -cne $sha -or $profile.apk_bytes -ne $size) {
    throw 'ZIP profile does not describe the independently pinned artifact.'
}
$proof = [ordered]@{
    project = 'org.a64runtime.scoreboard'
    source_commit = (& git rev-parse HEAD).Trim()
    build_task = ':app:assembleDebug'
    compile_sdk = 35
    build_tools = '35.0.0'
    agp = '8.6.1'
    gradle = '8.7'
    gradle_zip_sha256 = $gradlePin
    sdk_download_enabled = $false
    licenses_accepted_by_workflow = $false
    signing = 'AGP debug, isolated runner-local Android user home'
    apk_signing_v2_verified = $true
    central_zip_extra_fields_verified = $profile.central_directory_extra_fields_verified
    zip_crc_verified = $profile.archive_crc_verified
    fixture_zip_profile = $profile.status
    eligible_for_unchanged_runtime_baseline = $eligible
    zip_alignment_verified = $true
    apk_sha256 = $sha
    apk_bytes = $size
}
[IO.File]::WriteAllText((Join-Path $out 'build-provenance.json'), ($proof | ConvertTo-Json -Depth 3), $utf8)
Write-Output "POCKET_RALLY_APK_SHA256=$sha POCKET_RALLY_APK_BYTES=$size"
if ($env:GITHUB_OUTPUT) {
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "apk_sha256=$sha"
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "apk_bytes=$size"
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "eligible=$($eligible.ToString().ToLowerInvariant())"
}
