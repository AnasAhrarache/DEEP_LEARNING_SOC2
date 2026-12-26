# Every check of the three sections. Use -SkipDocker without Docker Desktop.
param([switch]$SkipDocker)
& "$PSScriptRoot\scripts\platform\test.ps1" @PSBoundParameters
exit $LASTEXITCODE
