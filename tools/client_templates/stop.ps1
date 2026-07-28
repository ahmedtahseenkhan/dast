# Stop NovaScan on Windows (PowerShell). Scans, findings and reports are kept —
# .\start.ps1 brings it all back. To also erase the stored data, run:
#     docker compose down -v
$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot
docker compose --profile demo down
Write-Host "Stopped. Your scan history is preserved; run .\start.ps1 to continue."
