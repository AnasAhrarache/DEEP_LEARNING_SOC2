# Prepare the complete application on Windows. Safe to run again. An existing .env is kept, except for the
# model server when -ModelUrl or -ModelName is given.
param([string]$ModelUrl, [string]$ModelName)
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot\..\.."
Push-Location $root
function Assert-Success($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" } }
try {
    if (-not (Test-Path .venv)) { python -m venv .venv; Assert-Success "Creating .venv" }
    $python = "$root\.venv\Scripts\python.exe"
    & $python -m pip install --quiet --disable-pip-version-check -r requirements/dev.txt -r requirements/models.txt -r requirements/knowledge.txt -r requirements/platform.txt -e .
    Assert-Success "Installing the Python packages"

    if (-not (Test-Path .env)) {
        # Every backend is real. The alerts are the validation set: the test set is for the final experiments.
        $lines = [IO.File]::ReadAllLines("$root\.env.example") -replace '^(\w+)_BACKEND=mock', '$1_BACKEND=real' `
            -replace '^ALERTS_PATH=.*', 'ALERTS_PATH=data/alerts/validation.jsonl' `
            -replace '^RESULTS_PATH=.*', 'RESULTS_PATH=results/summary.json'
        [IO.File]::WriteAllLines("$root\.env", $lines)
        Write-Host "Created .env, with every backend real"
    }
    $lines = [IO.File]::ReadAllLines("$root\.env")
    foreach ($pair in @(@("MODEL_BASE_URL", $ModelUrl), @("MODEL_NAME", $ModelName))) {
        if (-not $pair[1]) { continue }
        $line = "$($pair[0])=$($pair[1])"
        if ($lines -match "^$($pair[0])=") { $lines = @($lines | ForEach-Object { if ($_ -match "^$($pair[0])=") { $line } else { $_ } }) }
        else { $lines = @($lines) + $line }
        Write-Host "Set $line in .env"
    }
    [IO.File]::WriteAllLines("$root\.env", $lines)

    # Git holds only a small subset of the public knowledge. Files that are already there are not downloaded again.
    & $python scripts/knowledge/import_data.py
    if ($LASTEXITCODE -ne 0) { Write-Warning "ATT&CK, CWE and KEV were not imported: the index holds only the small subset. Do not measure anything with it. Run this script again with a network." }
    & $python scripts/knowledge/build_index.py; Assert-Success "Building the knowledge index"

    Push-Location frontend
    try {
        npm ci --no-fund --no-audit; Assert-Success "npm ci"
        npm run build; Assert-Success "Building the dashboard"
    } finally { Pop-Location }

    if (-not (Test-Path var\demo_accounts.json)) {
        & $python -m cybersoc.api.create_users; Assert-Success "Creating the demo accounts"
    } else { Write-Host "Demo accounts already exist: var\demo_accounts.json" }

    docker build --quiet --tag cybersoc-sandbox:1 --file sandbox/Dockerfile src/cybersoc/sandbox
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "The sandbox image was not built. Start Docker Desktop and run this script again. Until then, actions cannot be executed."
    }
    & $python scripts/platform/check_model.py
    if ($LASTEXITCODE -ne 0) { Write-Warning "The application starts without the model, but investigations will fail." }
    Write-Host "Ready. Start the application with: .\start.ps1"
} finally { Pop-Location }
