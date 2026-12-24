# Prepare the platform section on Windows. Safe to run again.
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot\..\.."
Push-Location $root
function Assert-Success($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" } }
try {
    if (-not (Test-Path .venv)) { python -m venv .venv; Assert-Success "Creating .venv" }
    $python = "$root\.venv\Scripts\python.exe"
    & $python -m pip install --quiet --disable-pip-version-check -r requirements/dev.txt -r requirements/knowledge.txt -r requirements/platform.txt -e .
    Assert-Success "Installing the Python packages"

    if (-not (Test-Path .env)) {
        # Everything is a mock at first, except the two backends of this section.
        $lines = (Get-Content .env.example) -replace '^(GUARD|AUDIT)_BACKEND=mock', '$1_BACKEND=real'
        [IO.File]::WriteAllLines("$root\.env", $lines)
        Write-Host "Created .env"
    }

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
    Write-Host "Ready. Start the application with: .\scripts\platform\start.ps1"
} finally { Pop-Location }
