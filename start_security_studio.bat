@echo off
title DeX Standalone Security Studio
echo ========================================================
echo       DeX Standalone Security Studio - Launcher
echo   Autonomous Pentest, Vulnerability Scan ^& Auto-Fix
echo   Powered by Colakin Security Agent ^& Gemini Real-Time
echo ========================================================

cd /d "%~dp0"

echo [1/4] Verifying PostgreSQL Service...
powershell -Command "try { $s = Get-Service *postgres* -ErrorAction SilentlyContinue; if ($s -and $s.Status -ne 'Running') { Start-Service $s.Name; Write-Host '  [OK] Started PostgreSQL service' } elseif ($s) { Write-Host '  [OK] PostgreSQL service active' } } catch {}"

echo [2/4] Verifying DeX Backend on port 8000...
powershell -Command "$t = New-Object System.Net.Sockets.TcpClient; try { $t.Connect('127.0.0.1', 8000); Write-Host '  [OK] Backend port 8000 active' } catch { Write-Host '  [INFO] DeX Backend not detected on 8000 (Local fallback mode active)' } finally { $t.Close() }"

echo [3/4] Verifying Security Studio API on port 8027...
powershell -Command "$t = New-Object System.Net.Sockets.TcpClient; try { $t.Connect('127.0.0.1', 8027); Write-Host '  [OK] Security API port 8027 active' } catch { Start-Process powershell -ArgumentList '-NoExit', '-Command', 'Set-Location backend; python security_studio_api.py' } finally { $t.Close() }"

cd frontend
echo [4/4] Starting Security Studio Frontend on port 5178...
start "DeX Security Studio Frontend (Port 5178)" cmd /k "npm run dev"

echo.
echo ========================================================
echo  Security Studio is launching!
echo  Frontend Studio:  http://localhost:5178
echo  Security API:     http://localhost:8027
echo  DeX Backend API:  http://localhost:8000
echo ========================================================
echo.
pause
