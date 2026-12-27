# pwsh -NoProfile -File scripts/run-ui-smoke.ps1 -Apk .\app.apk -AdvanceMs 5000
param(
    [Parameter(Mandatory, Position = 0)][string]$Apk,
    [uint64]$AdvanceMs = 1000,
    [ValidateRange(1, 1000000)][int]$Fuel = 1000000
)

$ErrorActionPreference = 'Stop'
$runtime = Join-Path $PSScriptRoot '..\target\release\a64_runtime.exe'
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Apk)
if ($path -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($path).DriveType -eq 'Network' -or
    [IO.Path]::GetExtension($path) -ne '.apk' -or ![IO.File]::Exists($path)) {
    throw 'Expected an existing local .apk file.'
}
if (![IO.File]::Exists($runtime)) { throw "Missing release binary: $runtime" }

$timer = [Diagnostics.Stopwatch]::StartNew()
$lines = & $runtime apk-run-ui $path $Fuel --headless --advance-ms $AdvanceMs
$code = $LASTEXITCODE
$timer.Stop()
$lines
"advance_ms=$AdvanceMs wall_ms=$($timer.ElapsedMilliseconds) exit_code=$code"
if ($code -ne 0) { exit $code }
if (!($lines -match '^package=.* executed_steps=\d+ ')) { throw 'Missing CLI step report.' }
if (!($lines -match '^ui_text=')) { 'ui_text=<not reported>' }
if (!($lines -match '^status=STOPPED ')) { 'stop=<not reported>' }
