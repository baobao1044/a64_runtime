param([Parameter(Mandatory)][string] $OutputDirectory)
$ErrorActionPreference = 'Stop'

function Invoke-Tool([string] $File, [string[]] $Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path -Leaf $File) failed ($LASTEXITCODE)." }
}

$sdk = $env:ANDROID_HOME
if (-not $sdk) { $sdk = $env:ANDROID_SDK_ROOT }
$jdk = $env:JAVA_HOME_17_X64
if (-not $sdk -or -not $jdk -or -not $env:RUNNER_TEMP) {
    throw 'Hosted preinstalled Android SDK, JDK 17 and runner temp required.'
}
$bt = Join-Path $sdk 'build-tools/35.0.0'
$aapt2 = Join-Path $bt 'aapt2.exe'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'
foreach ($file in @((Join-Path $sdk 'platforms/android-35/android.jar'),
    (Join-Path $sdk 'build-tools/35.0.0/source.properties'),
    (Join-Path $sdk 'licenses/android-sdk-license'),
    (Join-Path $jdk 'bin/javac.exe'), $aapt2, $zipalign, $apksigner)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw 'Expected preinstalled SDK/JDK and existing SDK license setup; no terms accepted or SDK installation requested.'
    }
}
$env:JAVA_HOME = $jdk
$env:Path = "$(Join-Path $jdk 'bin');$env:Path"
$work = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ("a64-unicode-" + [Guid]::NewGuid()))).FullName
$env:ANDROID_USER_HOME = (New-Item -ItemType Directory -Path (Join-Path $work 'android-user')).FullName
$env:GRADLE_USER_HOME = (New-Item -ItemType Directory -Path (Join-Path $work 'gradle-user')).FullName
$gradleZip = Join-Path $work 'gradle-8.7-bin.zip'
$gradlePin = '544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d'
Invoke-WebRequest -Uri 'https://services.gradle.org/distributions/gradle-8.7-bin.zip' -OutFile $gradleZip
if ((Get-FileHash -LiteralPath $gradleZip -Algorithm SHA256).Hash.ToLowerInvariant() -cne $gradlePin) {
    throw 'The official Gradle distribution SHA-256 did not match.'
}
Expand-Archive -LiteralPath $gradleZip -DestinationPath $work
$gradle = Join-Path $work 'gradle-8.7/bin/gradle.bat'
Invoke-Tool $gradle @('--project-dir', $PSScriptRoot, '--no-daemon', '--no-build-cache',
    '--max-workers=2', '-Pandroid.builder.sdkDownload=false', 'assembleDebug')
$apks = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'build/outputs/apk/debug') -File -Filter '*.apk')
if ($apks.Count -ne 1) { throw 'Expected one original AGP debug APK.' }
$original = $apks[0].FullName
Invoke-Tool $zipalign @('-c', '4', $original)
$verified = Invoke-Tool $apksigner @('verify', '--verbose', '--print-certs', $original) | Out-String
if ($verified -notmatch '(?m)^Verified using v2 scheme .*: true\s*$') {
    throw 'The original AGP APK must independently verify under APK Signature Scheme v2.'
}
$badging = Invoke-Tool $aapt2 @('dump', 'badging', $original) | Out-String
$manifest = Invoke-Tool $aapt2 @('dump', 'xmltree', $original, '--file', 'AndroidManifest.xml') | Out-String
if ($badging -notmatch "(?m)^package: name='org\.a64runtime\.unicodeboard'" -or
    $badging -notmatch "(?m)^launchable-activity: name='org\.a64runtime\.unicodeboard\.LabelBoard'" -or
    $manifest -match "\buses-permission\b") { throw 'Not the exact owned fixture shape.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$apk = Join-Path $out 'unicode-board.apk'
Copy-Item -LiteralPath $original -Destination $apk
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $apk).Hash.ToLowerInvariant()
if ($sha -cne (Get-FileHash -Algorithm SHA256 -LiteralPath $original).Hash.ToLowerInvariant()) {
    throw 'Staging changed the signed debug APK.'
}
$size = (Get-Item -LiteralPath $apk).Length
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS'), "$sha  unicode-board.apk" + [char]10, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'signing-verification.txt'), $verified, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'sdk-badging.txt'), $badging, $utf8)
[IO.File]::WriteAllText((Join-Path $out 'sdk-manifest.txt'), $manifest, $utf8)
Invoke-Tool 'python' @('-B', (Join-Path $PSScriptRoot 'probe.py'), 'inspect', '--apk', $apk,
    '--sha256', $sha, '--bytes', "$size", '--out', (Join-Path $out 'compiled-unicode.json'))
$build = [ordered]@{
    source_commit = (& git rev-parse HEAD).Trim()
    compile_sdk = 35
    build_tools = '35.0.0'
    gradle = '8.7'
    gradle_sha256 = $gradlePin
    agp = '8.6.1'
    sdk_download_enabled = $false
    licenses_accepted_by_workflow = $false
    signature_v2_verified = $true
    zip_alignment_verified = $true
    apk_sha256 = $sha
    apk_bytes = $size
}
[IO.File]::WriteAllText((Join-Path $out 'build-provenance.json'), ($build | ConvertTo-Json), $utf8)
Write-Output "PINNED_UNICODE_APK_SHA256=$sha BYTES=$size"
if ($env:GITHUB_OUTPUT) {
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "apk_sha256=$sha"
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "apk_bytes=$size"
}
