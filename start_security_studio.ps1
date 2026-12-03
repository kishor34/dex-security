# ==============================================================================
# DeX Standalone Security Studio PowerShell Launcher
# ==============================================================================
$Host.UI.RawUI.WindowTitle = "DeX Standalone Security Studio"
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "      DeX Standalone Security Studio - Launcher" -ForegroundColor White
Write-Host "  Autonomous Pentest, Vulnerability Scan & Auto-Fix" -ForegroundColor Gray
Write-Host "  Port API: 8027 | Port Web: 5178" -ForegroundColor Yellow
Write-Host "========================================================" -ForegroundColor Cyan

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

# 1. Check PostgreSQL
Write-Host "[1/4] Verifying PostgreSQL Service..." -ForegroundColor Gray
try {
    $s = Get-Service *postgres* -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Running') {
        Start-Service $s.Name
        Write-Host "  [OK] Started PostgreSQL service" -ForegroundColor Green
    } elseif ($s) {
        Write-Host "  [OK] PostgreSQL service active" -ForegroundColor Green
    } else {
        Write-Host "  [INFO] PostgreSQL service not registered locally; SQLite fallback will be used." -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "  [WARN] Could not inspect PostgreSQL: $_" -ForegroundColor DarkYellow
}

# 2. Check DeX Backend
Write-Host "[2/4] Verifying DeX Backend on port 8000..." -ForegroundColor Gray
$dexTcp = New-Object System.Net.Sockets.TcpClient
try {
    $dexTcp.Connect('127.0.0.1', 8000)
    Write-Host "  [OK] DeX Backend port 8000 is active" -ForegroundColor Green
} catch {
    Write-Host "  [INFO] DeX Backend port 8000 not listening; standalone database fallback is ready" -ForegroundColor DarkYellow
} finally {
    $dexTcp.Close()
}

# 3. Start Backend API on port 8027
Write-Host "[3/4] Verifying Security Studio API on port 8027..." -ForegroundColor Gray
$apiTcp = New-Object System.Net.Sockets.TcpClient
$apiRunning = $false
try {
    $apiTcp.Connect('127.0.0.1', 8027)
    $apiRunning = $true
    Write-Host "  [OK] Security API port 8027 is already active" -ForegroundColor Green
} catch {
    Write-Host "  [LAUNCH] Spawning Security Studio API on port 8027..." -ForegroundColor Cyan
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$ScriptDir\backend'; python security_studio_api.py"
} finally {
    $apiTcp.Close()
}

# 4. Start Frontend Studio on port 5178
Write-Host "[4/4] Starting Security Studio Frontend on port 5178..." -ForegroundColor Gray
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$ScriptDir\frontend'; npm run dev"

Write-Host ""
Write-Host "========================================================" -ForegroundColor Green
Write-Host " Security Studio is launching!" -ForegroundColor White
Write-Host " Frontend Studio:  http://localhost:5178" -ForegroundColor Cyan
Write-Host " Security API:     http://localhost:8027" -ForegroundColor Cyan
Write-Host " DeX Backend API:  http://localhost:8000" -ForegroundColor Gray
Write-Host "========================================================" -ForegroundColor Green
Write-Host ""
