# Start the application in the background, on 127.0.0.1 only.
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot\..\.."
$python = "$root\.venv\Scripts\python.exe"
$pidFile = "$root\var\platform.pid"
if (-not (Test-Path $python) -or -not (Test-Path "$root\frontend\dist\index.html")) { throw "Run .\setup.ps1 first" }
Push-Location $root
try {
    $port = & $python -c "from cybersoc.api.config import PlatformSettings; print(PlatformSettings().port)"
    if ($LASTEXITCODE -ne 0) { throw "The settings in .env are not valid" }
    $url = "http://127.0.0.1:$port"
    if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) {
        throw "Port $port is already used. Run .\stop.ps1, or set PLATFORM_PORT in .env"
    }
    New-Item -ItemType Directory -Force var | Out-Null
    $process = Start-Process $python "-m cybersoc.api" -WorkingDirectory $root -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$root\var\platform.log" -RedirectStandardError "$root\var\platform.err.log"
    [IO.File]::WriteAllText($pidFile, [string]$process.Id)
    foreach ($attempt in 1..60) {
        if ($process.HasExited) { Get-Content "$root\var\platform.err.log" -Tail 15; throw "The application stopped at once. See var\platform.err.log" }
        try { Invoke-RestMethod "$url/api/health" -TimeoutSec 2 | Out-Null; $ready = $true; break } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $ready) { throw "The application does not answer. See var\platform.err.log" }
    & $python scripts/platform/check_model.py
    if ($LASTEXITCODE -ne 0) { Write-Warning "Investigations will fail until the model server answers." }
    Write-Host "CyberSOC AI is running at $url (accounts: var\demo_accounts.json)"
} finally { Pop-Location }
