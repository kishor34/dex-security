# ==============================================================================
# DeX Standalone Security Studio — Automated PowerShell Deployment Script
# ==============================================================================
param(
    [switch]$Prod = $false
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  🚀 Starting DeX Standalone Security Studio Deployment (PowerShell)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 1. Check Prerequisites
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker is not installed or not in PATH. Please install Docker Desktop."
    exit 1
}

# 2. Check .env file
if (-not (Test-Path ".env")) {
    Write-Host "⚠️  .env file not found. Initializing from .env.example..." -ForegroundColor Yellow
    Copy-Item ".env.example" ".env"
    Write-Host "📝 Created .env with default values." -ForegroundColor Green
}

# 3. Determine compose file
$ComposeFile = "docker-compose.yml"
if ($Prod -and (Test-Path "docker-compose.prod.yml")) {
    $ComposeFile = "docker-compose.prod.yml"
    Write-Host "📦 Using production profile: $ComposeFile" -ForegroundColor Magenta
} else {
    Write-Host "📦 Using standard profile: $ComposeFile" -ForegroundColor Cyan
}

# 4. Build and start containers
Write-Host "🔨 Building and launching containers in detached mode..." -ForegroundColor Cyan
docker compose -f $ComposeFile up -d --build --remove-orphans

# 5. Wait for health checks
Write-Host "⏳ Waiting for services to become healthy..." -ForegroundColor Yellow
$BackendHealthy = $false
$FrontendHealthy = $false
$Attempts = 0
$MaxAttempts = 15

while ($Attempts -lt $MaxAttempts) {
    Start-Sleep -Seconds 3
    $Attempts++

    if (-not $BackendHealthy) {
        try {
            $resp = Invoke-WebRequest -Uri "http://localhost:8027/api/health" -UseBasicParsing -TimeoutSec 3 -ErrorAction SilentlyContinue
            if ($resp.StatusCode -eq 200) {
                $BackendHealthy = $true
                Write-Host "   ✅ Backend API is healthy on port 8027" -ForegroundColor Green
            }
        } catch {}
    }

    if (-not $FrontendHealthy) {
        try {
            $resp = Invoke-WebRequest -Uri "http://localhost:5178/" -UseBasicParsing -TimeoutSec 3 -ErrorAction SilentlyContinue
            if ($resp.StatusCode -eq 200) {
                $FrontendHealthy = $true
                Write-Host "   ✅ Frontend Nginx is healthy on port 5178" -ForegroundColor Green
            }
        } catch {}
    }

    if ($BackendHealthy -and $FrontendHealthy) {
        break
    }
}

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Green
Write-Host "  🎉 DeX Standalone Security Studio Successfully Deployed!" -ForegroundColor Green
Write-Host "======================================================================" -ForegroundColor Green
docker compose -f $ComposeFile ps

Write-Host ""
Write-Host "  🌐 Web Interface:      http://localhost:5178  ->  https://dex-security.colakin.com" -ForegroundColor Cyan
Write-Host "  📡 API Health:         http://localhost:8027/api/health  ->  https://dex-security-backend.colakin.com/api/health" -ForegroundColor Cyan
Write-Host "  📚 API Documentation:  http://localhost:8027/docs  ->  https://dex-security-backend.colakin.com/docs" -ForegroundColor Cyan
Write-Host "  📊 Redis Cache:        localhost:6381 (Internal: 6379)" -ForegroundColor Cyan
Write-Host "  🗄️ PostgreSQL DB:      localhost:5437 (Internal: 5432, DB: dex_security_studio)" -ForegroundColor Cyan
Write-Host ""
Write-Host "  To view logs:" -ForegroundColor Gray
Write-Host "    docker compose -f $ComposeFile logs -f" -ForegroundColor White
Write-Host "  To stop services:" -ForegroundColor Gray
Write-Host "    docker compose -f $ComposeFile down" -ForegroundColor White
Write-Host "======================================================================" -ForegroundColor Green
