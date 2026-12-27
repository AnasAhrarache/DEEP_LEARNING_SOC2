# Install and prepare the complete application. Safe to run again.
#   .\setup.ps1                                              local model with Ollama
#   .\setup.ps1 -ModelUrl http://192.168.1.20:8001/v1 -ModelName cybersoc-qwen-ft    model server elsewhere
param([string]$ModelUrl, [string]$ModelName)
& "$PSScriptRoot\scripts\platform\setup.ps1" @PSBoundParameters
