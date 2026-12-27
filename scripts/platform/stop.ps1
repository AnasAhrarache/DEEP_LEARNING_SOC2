# Stop the application that start.ps1 started, and nothing else.
$ErrorActionPreference = "Stop"
$pidFile = "$(Resolve-Path "$PSScriptRoot\..\..")\var\platform.pid"
if (-not (Test-Path $pidFile)) { Write-Host "The application was not started with start.ps1"; exit 0 }
$id = [int](Get-Content $pidFile)
$process = Get-CimInstance Win32_Process -Filter "ProcessId = $id"
# Windows can give an old number to another program: check that it is ours.
if ($process -and $process.CommandLine -like "*cybersoc.api*") {
    Get-CimInstance Win32_Process -Filter "ParentProcessId = $id" |
        Where-Object { $_.CommandLine -like "*cybersoc.api*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
    Write-Host "Stopped"
} else { Write-Host "It was not running" }
Remove-Item $pidFile
