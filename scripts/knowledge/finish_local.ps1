# Runs the steps of section 02 that need this PC: MiniLM index, Neo4j test, retrieval comparison and real model.
# Then it commits the results and pushes them to person2/knowledge-agents. Safe to run again: finished work is kept.
$ErrorActionPreference = 'Continue'
$Repo = Split-Path (Split-Path $PSScriptRoot)
Set-Location $Repo
$script:Problems = @()
$Branch = 'person2/knowledge-agents'

function Step($title, $why) {
    Write-Host "`n== $title" -ForegroundColor Cyan
    Write-Host "   Why: $why" -ForegroundColor DarkGray
}
function Problem($text) { Write-Host "   PROBLEM: $text" -ForegroundColor Yellow; $script:Problems += $text }
function Test-Ollama { try { $null = Invoke-RestMethod 'http://localhost:11434/api/tags' -TimeoutSec 3; $true } catch { $false } }

if ((git branch --show-current) -ne $Branch) { Write-Host "Switch to $Branch first." -ForegroundColor Red; exit 1 }

Step '1/7 Latest code' 'your branch on GitHub has the finished code.'
git pull --ff-only origin $Branch
if ($LASTEXITCODE -ne 0) { Write-Host 'The code could not be updated. Nothing else was done.' -ForegroundColor Red; exit 1 }

Step '2/7 Python libraries' 'installed in .venv, apart from your other projects.'
$Py = Join-Path $Repo '.venv\Scripts\python.exe'
if (-not (Test-Path $Py)) {
    $Base = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\python.exe'
    if (-not (Test-Path $Base)) { $Base = 'python' }
    & $Base -m venv .venv
}
& $Py -m pip install --quiet -r requirements/dev.txt -r requirements/knowledge.txt -e .
if ($LASTEXITCODE -ne 0) { Write-Host 'The libraries did not install. Send this text to Claude.' -ForegroundColor Red; exit 1 }

Step '3/7 Knowledge and index' 'downloads ATT&CK, CWE, exploited CVEs and the MiniLM model, then builds the search index.'
& $Py scripts/knowledge/import_data.py
& $Py scripts/knowledge/build_index.py
$Indexed = $LASTEXITCODE -eq 0
if (-not $Indexed) { Problem 'The index was not built, so the next measures cannot run.' }

Step '4/7 Neo4j' 'checks that Neo4j and NetworkX give the same answers, in a temporary database that is removed afterwards.'
New-Item -ItemType Directory -Force evaluation/retrieval/results | Out-Null
$Docker = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
$Parity = 'evaluation/retrieval/results/neo4j_parity.txt'
$ParityDone = (Test-Path $Parity) -and (Select-String -Quiet -SimpleMatch ' 1 passed' $Parity)
$null = docker info 2>$null
if (-not $ParityDone -and $LASTEXITCODE -ne 0 -and (Test-Path $Docker)) {
    Start-Process $Docker
    Write-Host '   Waiting for Docker Desktop...'
    for ($i = 0; $i -lt 60; $i++) { Start-Sleep 3; $null = docker info 2>$null; if ($LASTEXITCODE -eq 0) { break } }
}
$null = docker info 2>$null
if ($ParityDone) { Write-Host '   Already done. Delete neo4j_parity.txt to run it again.' }
elseif ($LASTEXITCODE -eq 0) {
    $env:TEST_NEO4J_URI = 'bolt://127.0.0.1:7688'
    $env:TEST_NEO4J_PASSWORD = [guid]::NewGuid().ToString('N')
    $env:NEO4J_AUTH = "neo4j/$env:TEST_NEO4J_PASSWORD"
    docker run -d --rm --name cybersoc-neo4j-test -p 127.0.0.1:7688:7687 -e NEO4J_AUTH neo4j:5-community
    if ($LASTEXITCODE -eq 0) {
        $Ready = $false
        for ($i = 0; $i -lt 60 -and -not $Ready; $i++) {
            Start-Sleep 3
            $null = docker exec cybersoc-neo4j-test cypher-shell -u neo4j -p $env:TEST_NEO4J_PASSWORD 'RETURN 1' 2>$null
            $Ready = $LASTEXITCODE -eq 0
        }
        $Log = & $Py -m pytest tests/knowledge -m neo4j -v --no-header --tb=short
        $Passed = $LASTEXITCODE -eq 0
        $Log | ForEach-Object { Write-Host $_ }
        [IO.File]::WriteAllLines((Join-Path $Repo 'evaluation/retrieval/results/neo4j_parity.txt'), [string[]]$Log)
        docker stop cybersoc-neo4j-test | Out-Null
        if (-not $Passed) { Problem 'The Neo4j comparison did not pass.' }
    } else { Problem 'The Neo4j container did not start.' }
    Remove-Item Env:NEO4J_AUTH, Env:TEST_NEO4J_PASSWORD, Env:TEST_NEO4J_URI -ErrorAction SilentlyContinue
} else { Problem 'Docker Desktop is not running, so the Neo4j comparison did not run.' }

Step '5/7 Retrieval comparison' 'measures vector, graph and hybrid search on 48 questions.'
if (Test-Path evaluation/retrieval/results/REPORT.md) { Write-Host '   Already done. Delete REPORT.md to run it again.' }
elseif ($Indexed) {
    & $Py evaluation/retrieval/run_eval.py
    if ($LASTEXITCODE -ne 0) { Problem 'The retrieval comparison failed.' }
}

Step '6/7 Real model' 'runs the 11 sample alerts with a local model. This is the long part: it is saved after each alert.'
$OllamaDir = Join-Path $env:LOCALAPPDATA 'Programs\Ollama'
if (-not (Get-Command ollama -ErrorAction SilentlyContinue) -and -not (Test-Path "$OllamaDir\ollama.exe")) {
    winget install --id Ollama.Ollama -e
}
$env:Path = "$OllamaDir;$env:Path"
if (-not (Test-Ollama) -and (Get-Command ollama -ErrorAction SilentlyContinue)) {
    Start-Process ollama -ArgumentList 'serve' -WindowStyle Hidden
    for ($i = 0; $i -lt 20 -and -not (Test-Ollama); $i++) { Start-Sleep 2 }
}
if (-not (Test-Ollama)) { Problem 'Ollama is not answering, so the real model did not run.' }
elseif ($Indexed) {
    & $Py scripts/shared/setup_ollama.py
    if ($LASTEXITCODE -eq 0) { & $Py scripts/knowledge/agent_smoke.py }
    if ($LASTEXITCODE -ne 0) { Problem 'The run with the real model did not finish. Start this script again to continue.' }
}

Step '7/7 Save on GitHub' 'puts the measured results on your branch, so that your team can see them.'
if (-not (git config user.name)) { git config user.name (Read-Host '   Your name for commits') }
if (-not (git config user.email)) { git config user.email (Read-Host '   Your GitHub email') }
$Results = @('evaluation/retrieval/results', 'evaluation/retrieval/agent_smoke') | Where-Object { Test-Path $_ }
git add -- $Results
git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    & $Py scripts/shared/check_secrets.py
    if ($LASTEXITCODE -eq 0) {
        git commit -m 'eval(knowledge): results measured on the local machine' -- $Results
        git push origin $Branch
        if ($LASTEXITCODE -ne 0) { Problem 'The results are saved here, but were not pushed to GitHub.' }
    } else { Problem 'The secret check failed, so nothing was committed.' }
} else { Write-Host '   No new result to save.' }

Write-Host ''
if ($script:Problems.Count) {
    Write-Host 'Finished with problems. Send these lines to Claude:' -ForegroundColor Yellow
    $script:Problems | ForEach-Object { Write-Host " - $_" -ForegroundColor Yellow }
    exit 1
}
Write-Host 'Everything is done and pushed.' -ForegroundColor Green
