# All checks of the connected sections, side by side. Use -SkipDocker when Docker is not running:
# the sandbox and end-to-end tests are then reported as not run.
param([switch]$SkipDocker)
$ErrorActionPreference = "Stop"
$root = "$(Resolve-Path "$PSScriptRoot\..\..")"
$python = "$root\.venv\Scripts\python.exe"
$pytest = "-m pytest -q --timeout 120 -p no:cacheprovider"
$fast = '-m "not gpu and not neo4j and not llm and not docker"'
$first = @(
    @("Ruff", $python, "-m ruff check src tests evaluation/security scripts/platform scripts/models scripts/knowledge experiments", $root),
    @("Contract, guard and audit tests", $python, "$pytest $fast tests/contract tests/platform/test_guard.py tests/platform/test_audit.py", $root),
    @("API and approval tests", $python, "$pytest $fast tests/platform/test_api.py tests/platform/test_approvals.py", $root),
    @("Agent tests", $python, "$pytest $fast tests/knowledge/test_agents.py", $root),
    @("Knowledge tests", $python, "$pytest $fast tests/knowledge --ignore tests/knowledge/test_agents.py", $root),
    @("Experiment tests", $python, "$pytest $fast tests/models/test_experiments.py", $root),
    @("Model tests", $python, "$pytest $fast tests/models --ignore tests/models/test_experiments.py", $root),
    @("Integration tests", $python, "$pytest $fast tests/integration", $root),
    @("ESLint", "cmd.exe", "/c npm run lint", "$root\frontend"),
    @("Type check and build", "cmd.exe", "/c npm run build", "$root\frontend"),
    @("Dashboard tests", "cmd.exe", "/c npm test", "$root\frontend"))
# After the build, because the end-to-end tests use it.
$second = @(
    @("Sandbox tests", $python, "$pytest tests/platform/test_sandbox.py", $root),
    @("End-to-end tests", $python, "scripts/platform/e2e.py", $root))

# The checks must not depend on the local .env, nor write in the local database.
$temporary = Join-Path ([IO.Path]::GetTempPath()) "cybersoc-test-$PID.db"
$saved = @{}
$forced = @{ DATABASE_PATH = $temporary }
"MODEL", "RETRIEVER", "GRAPH", "ENGINE", "GUARD", "AUDIT" | ForEach-Object { $forced["${_}_BACKEND"] = "mock" }
foreach ($name in $forced.Keys) {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
    [Environment]::SetEnvironmentVariable($name, $forced[$name])
}

$failed = @()
function Invoke-Together($checks) {
    $jobs = foreach ($check in $checks) {
        $log = [IO.Path]::GetTempFileName()
        $process = Start-Process $check[1] $check[2] -WorkingDirectory $check[3] -NoNewWindow -PassThru `
            -RedirectStandardOutput $log -RedirectStandardError "$log.err"
        $null = $process.Handle  # keeps the exit code readable
        @{ Name = $check[0]; Process = $process; Log = $log }
    }
    foreach ($job in $jobs) {
        $job.Process.WaitForExit()
        if ($job.Process.ExitCode -eq 0) { Write-Host "ok      $($job.Name)" }
        else {
            Write-Host "FAILED  $($job.Name)" -ForegroundColor Red
            Get-Content $job.Log, "$($job.Log).err" -Tail 60 | Out-Host
            $job.Name
        }
        Remove-Item $job.Log, "$($job.Log).err"
    }
}
try {
$failed += Invoke-Together $first
if ($SkipDocker) { $second | ForEach-Object { Write-Host "NOT RUN $($_[0])" -ForegroundColor Yellow } }
else { $failed += Invoke-Together $second }
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Remove-Item "$temporary*" -ErrorAction SilentlyContinue
}
if ($failed) { Write-Host "$(@($failed).Count) check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "All checks that ran passed"
