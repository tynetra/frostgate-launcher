$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$folder = Join-Path $root 'target/portable'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
$exe = Join-Path $folder 'Frostgate-Launcher.exe'
Copy-Item -LiteralPath (Join-Path $root 'target/release/frostgate-launcher.exe') -Destination $exe -Force
$process = Start-Process -FilePath $exe -ArgumentList '--smoke-test' -WindowStyle Hidden -PassThru
if (!$process.WaitForExit(45000)) {
    $process.Kill()
    throw 'Window startup timed out'
}
# Only the WebView readiness callback exits with this code.
if ($process.ExitCode -ne 42) { throw "Window failed to initialize ($($process.ExitCode))" }
Get-FileHash -LiteralPath $exe
