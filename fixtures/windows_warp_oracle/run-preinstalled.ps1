param([Parameter(Mandatory)][string] $OutputDirectory)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or -not $env:RUNNER_TEMP) {
    throw 'This probe requires the approved hosted Windows x64 runner.'
}
$out = (New-Item -ItemType Directory -Path $OutputDirectory -Force).FullName
$utf8 = [Text.UTF8Encoding]::new($false)
function Save([string] $Name, [object] $Value) {
    $path = Join-Path $out $Name
    if (Test-Path -LiteralPath $path) { throw "Proof file was not new: $Name" }
    [IO.File]::WriteAllText($path, ($Value | ConvertTo-Json -Depth 8) + [char]10, $utf8)
}

function PeMachine([string] $Path) {
    $stream = [IO.File]::OpenRead($Path)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($stream.Length -lt 128 -or $reader.ReadUInt16() -ne 0x5a4d) { return 'not-pe' }
        $stream.Position = 60
        $offset = $reader.ReadUInt32()
        if ($offset -lt 64 -or $offset -gt ($stream.Length - 6)) { return 'not-pe' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { return 'not-pe' }
        return ('0x{0:x4}' -f $reader.ReadUInt16())
    }
    finally {
        $reader.Dispose()
    }
}

function SignatureMetadata([string] $File) {
    $item = Get-Item -LiteralPath $File
    $sign = Get-AuthenticodeSignature -LiteralPath $File
    $subject = if ($sign.SignerCertificate) { $sign.SignerCertificate.Subject } else { $null }
    [ordered]@{
        name = $item.Name
        size = $item.Length
        machine = PeMachine $File
        file_version = $item.VersionInfo.FileVersion
        product = $item.VersionInfo.ProductName
        signature_status = $sign.Status.ToString()
        signer = $subject
        sha256 = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

$system = Join-Path $env:SystemRoot 'System32'
$drive = $env:SystemDrive + '\'
# An inventory of exact, known locations, not a system scan or a DLL search
# path. Browser DLLs are metadata only and will never be passed to a loader.
$roots = [ordered]@{
    'system32' = $system
    'usual-standalone-program-files-bin' = (Join-Path $env:ProgramFiles 'ANGLE/bin')
    'usual-standalone-drive-bin' = (Join-Path $drive 'ANGLE/bin')
    'runtime-known-krita-bin' = (Join-Path $env:ProgramFiles 'Krita (x64)/bin')
    'vcpkg-default-x64-installed-bin' = (Join-Path $drive 'vcpkg/installed/x64-windows/bin')
}
$browsers = [ordered]@{
    'chrome-program-files' = (Join-Path $env:ProgramFiles 'Google/Chrome/Application')
    'edge-program-files' = (Join-Path $env:ProgramFiles 'Microsoft/Edge/Application')
    'edge-program-files-x86' = (Join-Path ${env:ProgramFiles(x86)} 'Microsoft/Edge/Application')
}
foreach ($name in $browsers.Keys) {
    $path = $browsers[$name]
    $roots[$name] = $path
    if (Test-Path -LiteralPath $path -PathType Container) {
        $versions = @(Get-ChildItem -LiteralPath $path -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object { [version] $_.Name } -Descending |
            Select-Object -First 3)
        foreach ($entry in $versions) { $roots["$name/$($entry.Name)"] = $entry.FullName }
    }
}
$inventory = foreach ($name in $roots.Keys) {
    $pair = @(foreach ($dll in @('libEGL.dll', 'libGLESv2.dll')) {
        $file = Join-Path $roots[$name] $dll
        if (Test-Path -LiteralPath $file -PathType Leaf) { SignatureMetadata $file }
    })
    [ordered]@{
        location = $name
        present = (Test-Path -LiteralPath $roots[$name] -PathType Container)
        egl_gles_candidates = $pair
        eligible_for_loading = $false
        reason = if ($name -match '^(chrome|edge)-') {
            'browser-private components, not standalone upstream ANGLE provisioning'
        } else {
            'no approved matched standalone upstream ANGLE build provenance supplied'
        }
    }
}
Save 'angle-inventory.json' ([ordered]@{
    host_architecture = $env:PROCESSOR_ARCHITECTURE
    hosted_image_os = $env:ImageOS
    hosted_image_version = $env:ImageVersion
    windows_version = [Environment]::OSVersion.Version.ToString()
    configured_angle_dir_present = -not [string]::IsNullOrWhiteSpace($env:A64_ANGLE_DIR)
    inspected = @($inventory)
    angle_loaded = $false
    actual_angle_qualified = $false
    checked_scope = 'bounded known provider/system/browser locations; unexpected DLLs are not eligible'
    repository_angle_mode = 'runtime loader requests EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE_ANGLE'
})

$trusted = foreach ($dll in @('d3d11.dll', 'dxgi.dll', 'd3d10warp.dll')) {
    $file = Join-Path $system $dll
    if (Test-Path -LiteralPath $file -PathType Leaf) { SignatureMetadata $file }
    else { [ordered]@{ name = $dll; signature_status = 'Missing' } }
}
$prereq = [ordered]@{ required_system_dlls = @($trusted); driver_install_attempted = $false;
                     sdk_component_install_attempted = $false; browser_dll_loaded = $false }
Save 'system-prerequisites.json' $prereq
$unsigned = @($trusted | Where-Object {
    $_.signature_status -ne 'Valid' -or $_.machine -ne '0x8664' -or
    $_.signer -notmatch '(?i)(^|,\s*)O=Microsoft Corporation(,|$)'
})
if ($unsigned.Count) {
    Save 'warp-status.json' ([ordered]@{ outcome = 'blocked'; stage = 'verified-system-prerequisites';
        reason = "Missing or unverified Microsoft AMD64 System32 module: $($unsigned.name -join ', ')";
        device_attempted = $false })
    exit 0
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = $null
if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
    $locations = @(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
    if ($LASTEXITCODE -eq 0 -and $locations.Count -eq 1) { $vs = $locations[0].Trim() }
}
$developer = if ($vs) { Join-Path $vs 'Common7/Tools/VsDevCmd.bat' } else { $null }
if (-not $developer -or -not (Test-Path -LiteralPath $developer -PathType Leaf)) {
    Save 'warp-status.json' ([ordered]@{ outcome = 'blocked'; stage = 'preinstalled-windows-sdk';
        reason = 'Visual Studio x64 C++ build environment not found at its supported installer location';
        device_attempted = $false })
    exit 0
}
$work = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ("wave65-" + [Guid]::NewGuid().ToString('N')))).FullName
$source = Join-Path $PSScriptRoot 'offscreen.cpp'
$exe = Join-Path $work 'offscreen.exe'
$batch = Join-Path $work 'compile.cmd'
$commands = @"
@echo off
call "$developer" -arch=x64 -host_arch=x64
if errorlevel 1 exit /b 1
echo VCToolsVersion=%VCToolsVersion%
echo WindowsSDKVersion=%WindowsSDKVersion%
cl.exe /nologo /std:c++17 /EHsc /O2 /MT /W4 /Fo"$work\offscreen.obj" /Fe"$exe" "$source"
exit /b %errorlevel%
"@
[IO.File]::WriteAllText($batch, $commands, [Text.Encoding]::ASCII)
Push-Location -LiteralPath $work
try {
    $log = & $env:ComSpec /d /c compile.cmd 2>&1 | Out-String
    $rc = $LASTEXITCODE
}
finally { Pop-Location }
[IO.File]::WriteAllText((Join-Path $out 'preinstalled-sdk-build.txt'), $log, $utf8)
if ($rc -ne 0 -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    Save 'warp-status.json' ([ordered]@{ outcome = 'build-failed'; stage = 'preinstalled-windows-sdk';
        reason = 'Windows SDK/MSVC compile did not produce the owned comparator'; device_attempted = $false })
    throw 'Windows SDK/MSVC comparator build failed; see proof.'
}
# Only the just-compiled comparator runs; the C++ code independently checks
# the loaded module paths against System32 and requests WARP, never hardware.
$observed = & $exe 2>&1 | Out-String
$rc = $LASTEXITCODE
[IO.File]::WriteAllText((Join-Path $out 'warp-readback.txt'), $observed, $utf8)
if ($rc -ne 0) {
    Save 'warp-status.json' ([ordered]@{ outcome = 'attempt-blocked-or-failed'; stage = 'system-warp-offscreen';
        reason = $observed.Trim(); comparator_launched = $true; device_attempted = $null; exit_code = $rc })
    exit 0
}
foreach ($module in $trusted) {
    $file = Join-Path $system $module.name
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne $module.sha256) {
        throw 'The observed system module changed during the qualification.'
    }
}
Save 'warp-status.json' ([ordered]@{ outcome = 'ran'; stage = 'system-warp-offscreen';
    device_attempted = $true; exit_code = 0; system_module_bytes_unchanged = $true;
    no_angle_loaded = $true; no_physical_device_requested = $true; no_window_or_swapchain = $true })
