# Start NovaScan on Windows (PowerShell). Safe to re-run — it only creates what
# is missing. If you prefer WSL2 or Git Bash, use ./start.sh instead.
#
#   Right-click this file > "Run with PowerShell", or from a PowerShell window:
#       cd <this folder>
#       .\start.ps1
#
# If Windows blocks the script, allow it for this session only:
#       Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "Docker is not installed, or Docker Desktop is not running."
    Write-Host "Install Docker Desktop for Windows, start it, then run .\start.ps1 again."
    exit 1
}

docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "'docker compose' is unavailable. Update Docker Desktop to 4.x or newer."
    exit 1
}

# First run: create .env with a generated encryption key. It stays on this
# machine. Keep it — losing it makes stored target-login credentials unreadable.
if (-not (Test-Path '.env')) {
    Write-Host "First run - creating .env"
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $secret = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $envText = @"
# Hostname or IP this server is reached at. Leave as localhost if you use
# NovaScan from this machine; set it to the server's address to reach the
# dashboard from another machine, then re-run .\start.ps1.
PUBLIC_HOST=localhost

# Encrypts stored target-login credentials. Generated once; do not change it.
DAST_SECRET_KEY=$secret
"@
    # Written without a byte-order mark: a BOM breaks docker compose's .env parser.
    [System.IO.File]::WriteAllText((Join-Path $PWD '.env'), $envText)
}

Write-Host "Starting NovaScan (the first run builds the images and takes a few minutes)..."
docker compose up -d --build
if ($LASTEXITCODE -ne 0) {
    Write-Host "The build failed. Check the output above, or run: docker compose logs"
    exit 1
}

$publicHost = 'localhost'
$line = Select-String -Path '.env' -Pattern '^PUBLIC_HOST=' -ErrorAction SilentlyContinue
if ($line) { $publicHost = ($line.Line -split '=', 2)[1].Trim('"', ' ') }
if (-not $publicHost) { $publicHost = 'localhost' }

Write-Host -NoNewline "Waiting for the API"
for ($i = 0; $i -lt 60; $i++) {
    try {
        Invoke-WebRequest -Uri 'http://localhost:48000/healthz' -UseBasicParsing -TimeoutSec 3 *> $null
        Write-Host " - up."
        break
    } catch {
        Write-Host -NoNewline "."
        Start-Sleep -Seconds 2
    }
}
Write-Host ""

Write-Host "Dashboard:  http://${publicHost}:45173"
Write-Host "API docs:   http://${publicHost}:48000/docs"
Write-Host ""
Write-Host "Sign-in details (printed once, on the very first start):"
docker compose logs api 2>$null | Select-String -Pattern 'AUTH login account created', 'LICENSE'
Write-Host ""
Write-Host "If no sign-in line appears above, the account was already created on an"
Write-Host "earlier run. Re-read it any time with:"
Write-Host "    docker compose logs api | Select-String AUTH"
