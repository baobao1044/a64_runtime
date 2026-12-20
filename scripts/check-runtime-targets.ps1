# Read-only Windows release gate. Run with pwsh -NoProfile -File <this-script>.
# No package installs, builds, network, GUI, or official application launches.
# Expected values and hashes come from fixtures/arsc_label (AAPT2 dumps/provenance).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\a64_runtime.exe'
$utf8 = New-Object System.Text.UTF8Encoding($false, $true)
$fixtures = @(
    @('A', 'e558f782bd775a71e71319addf8e5ac2834e785ed0a55575f259f99d826672d2', '436166c3a920343220e29880'),
    @('B', 'd55a2113e756f04112f8fe4c913d65874173c1c59f99d4868535c3611067422f', '4368c3a06f20393920e29882')
)
$failed = $false
$results = foreach ($spec in $fixtures) {
    $name = 'label-' + $spec[0] + '.apk'
    $apk = Join-Path $root ('fixtures\arsc_label\' + $name)
    $expectedLabel = $utf8.GetString([byte[]]($spec[2] -split '(..)' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) }))
    $row = [ordered]@{ fixture = $name; sha256 = $null; expectedLabel = $expectedLabel; status = 'FAIL'; exitCode = $null; stdout = $null; stderr = $null; detail = $null }
    $proc = $null
    try {
        $hash = [Security.Cryptography.SHA256]::Create()
        try {
            $inputFile = [IO.File]::OpenRead($apk)
            try { $row.sha256 = [BitConverter]::ToString($hash.ComputeHash($inputFile)).Replace('-', '').ToLowerInvariant() }
            finally { $inputFile.Dispose() }
        } finally { $hash.Dispose() }
        if ($row.sha256 -cne $spec[1]) { throw 'Unexpected fixture digest; did not run.' }
        if (-not [IO.File]::Exists($exe)) { throw 'Release executable missing; did not run.' }
        $start = New-Object Diagnostics.ProcessStartInfo
        $start.FileName = $exe
        $start.WorkingDirectory = $root
        # Both arguments are fixed script-owned tokens. No shell or external path is accepted.
        $start.Arguments = 'apk-resource-label fixtures/arsc_label/' + $name
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.StandardOutputEncoding = $utf8
        $start.StandardErrorEncoding = $utf8
        $proc = [Diagnostics.Process]::Start($start)
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(15000)) {
            $proc.Kill(); $proc.WaitForExit(); $row.detail = 'Timed out after 15 seconds.'
        }
        $row.exitCode = $proc.ExitCode
        $row.stdout = $stdout.GetAwaiter().GetResult()
        $row.stderr = $stderr.GetAwaiter().GetResult()
        $expected = "resource_id=0x7f010001`nlabel=$expectedLabel`n"
        if ($null -eq $row.detail -and $row.exitCode -eq 0 -and [string]::Equals($row.stdout.Replace("`r`n", "`n"), $expected, [StringComparison]::Ordinal) -and $row.stderr -ceq '') {
            $row.status = 'PASS'
        } elseif ($null -eq $row.detail) { $row.detail = 'Exit code, stdout, or stderr did not match the fixture contract.' }
    } catch { $row.detail = $_.Exception.Message }
    finally { if ($null -ne $proc) { $proc.Dispose() } }
    if ($row.status -ne 'PASS') { $failed = $true }
    [pscustomobject]$row
}
$report = [ordered]@{
    checkedUtc = [DateTime]::UtcNow.ToString('o')
    executable = 'target/release/a64_runtime.exe'
    scope = 'Offline static resource resolution only; no app installation or execution.'
    fixtures = @($results)
    officialChromeAndroid = 'NOT RUN'
    officialRobloxAndroid = 'NOT RUN'
}
# Write actual UTF-8 rather than the host OEM code page (Windows PowerShell 5.1).
[Console]::OutputEncoding = $utf8
$report | ConvertTo-Json -Depth 4
if ($failed) { exit 1 }
exit 0
