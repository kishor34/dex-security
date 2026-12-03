# 🛡️ DeX Standalone Security Studio — Enterprise Deployment Guide

This document provides complete, production-grade instructions for deploying the **DeX Standalone Security Studio** as an autonomous, multi-tiered continuous security verification and remediation engine. Designed to run completely self-contained on Linux servers (Ubuntu/Debian), cloud instances (AWS, GCP, Azure, Oracle Cloud), or on-premise infrastructure.

Strictly powered by **Colakin Consensus Engine** and AST-level vulnerability detection with zero manual interventions.

---

## 📑 Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Port & Service Matrix](#2-port--service-matrix)
3. [Prerequisites & System Requirements](#3-prerequisites--system-requirements)
4. [Quickstart Deployment](#4-quickstart-deployment)
5. [Enterprise Production Deployment](#5-enterprise-production-deployment)
6. [Systemd Service Setup (Auto-Boot)](#6-systemd-service-setup-auto-boot)
7. [Production SSL & Domain Configuration (Nginx + Certbot)](#7-production-ssl--domain-configuration-nginx--certbot)
8. [Environment Configuration Reference (.env)](#8-environment-configuration-reference-env)
9. [CI/CD Integration & Headless API Usage](#9-cicd-integration--headless-api-usage)
10. [Operations, Monitoring & Health Verification](#10-operations-monitoring--health-verification)
11. [Backup, Maintenance & Troubleshooting](#11-backup-maintenance--troubleshooting)

---

## 1. Architecture Overview

The Standalone Security Studio provides a self-contained, isolated security analysis and remediation sandbox that ingests user code (DeX projects with build completed gating, ZIP uploads, or Git repositories), executes a 4-stage autonomous verification pipeline, streams real-time logs via Server-Sent Events (SSE), and exports OASIS SARIF v2.1.0 and executive audit reports.

```
                             ┌────────────────────────────────────────────────────────┐
                             │              Client Web Browser / CI-CD               │
                             └──────────────────────────┬─────────────────────────────┘
                                                        │
                                                        ▼
                             ┌────────────────────────────────────────────────────────┐
                             │          Edge Reverse Proxy (Nginx / SSL)              │
                             │  dex-security.colakin.com & dex-security-backend.colakin.com   │
                             └──────────────────────────┬─────────────────────────────┘
                                                        │
                                      ┌──────────────────┴──────────────────┐
                                      │                                     │
                                      ▼ (Static Assets & UI)                ▼ (API Requests & SSE)
                     ┌───────────────────────────────┐     ┌───────────────────────────────────┐
                     │ dex-security-studio-frontend  │     │   dex-security-studio-backend     │
                     │ React 18 + Vite SPA           │     │   FastAPI Engine (Port 8027)      │
                     │ Nginx Alpine (Port 5178)      │     │   Python 3.12 + Node.js           │
                     └───────────────────────────────┘     └─────────────────┬─────────────────┘
                                                                             │
                                              ┌──────────────────────────────┼──────────────────────────────┐
                                              │                              │                              │
                                              ▼                              ▼                              ▼
                               ┌─────────────────────────────┐ ┌───────────────────────────┐ ┌──────────────────────────────┐
                               │       Session Storage       │ │     Session Cache Broker  │ │     Relational Database      │
                               │  Persistent Volume Mount    │ │ dex-security-redis(Port6381) │ dex-security-postgres(Port5437)
                               │  /app/sessions              │ │   Redis 7 Alpine (AOF)    │ │   PostgreSQL 16 Alpine     │
                               └─────────────────────────────┘ └───────────────────────────┘ └──────────────────────────────┘
                                              │
                                              ▼
                               ┌───────────────────────────────────────────────────────────────────────────┐
                               │                    4-Stage Security Sandbox Engine                        │
                               │  Stage 1: Threat Model & Security Specs (Python & JS Harnesses)           │
                               │  Stage 2: AST SAST Vulnerability Scanner (15+ CWEs) & DAST Prober         │
                               │  Stage 3: OASIS SARIF v2.1.0 & OWASP Top 10 Attestation Quality Gate       │
                               │  Stage 4: Surgical Flaw Remediation, Rollback Guard & PoC Replay          │
                               └───────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Port & Service Matrix

| Service | Container Name | Host Port | Internal Port | Protocol | Purpose / Healthcheck |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Frontend** | `dex-security-frontend` | `5175` | `5175` | HTTP | React 18 SPA + Nginx SSE proxy (`GET /`) |
| **Backend** | `dex-security-backend` | `8020` | `8020` | HTTP | FastAPI REST API & SSE engine (`GET /api/health`) |
| **Redis** | `dex-security-redis` | `6381` | `6379` | TCP | Session state & streaming pub/sub (`redis-cli ping`) |
| **PostgreSQL**| `dex-security-postgres`| `5437` | `5432` | TCP | Relational DB `dex_security_studio` (`pg_isready`) |

> [!NOTE]
> All services communicate internally over the dedicated Docker bridge network `dex-security-network`. Port mappings (`5175`, `8020`, `6381`, `5437`) guarantee **100% collision-free coexistence** with both DeX Core App (`5173`/`2302`, `8000`, `5432`) and DeX Standalone QA (`5174`, `8010`, `6380`, `5436`).

---

## 3. Prerequisites & System Requirements

### Hardware Sizing

| Metric | Minimum (Evaluation) | Recommended (Production) | High Concurrency |
| :--- | :--- | :--- | :--- |
| **CPU** | 2 vCPU cores | 4 vCPU cores | 8+ vCPU cores |
| **RAM** | 4 GB | 8 GB | 16 GB |
| **Disk** | 20 GB SSD | 50 GB NVMe SSD | 100+ GB NVMe SSD |
| **OS** | Ubuntu 22.04 / Debian 12 | Ubuntu 24.04 LTS | Ubuntu 24.04 LTS / RHEL 9 |

### Software Prerequisites

```bash
# Verify Docker version (Requires 24.0.0+)
docker --version

# Verify Docker Compose version (Requires 2.20.0+)
docker compose version

# Verify Git & Curl
git --version
curl --version
```

---

## 4. Quickstart Deployment

### Step 1: Navigate to Project Directory
```bash
cd /opt/dex-security-studio
# or on local developer machine:
cd c:\Users\Administrator\Desktop\Dex\Standalone_Security
```

### Step 2: Initialize Environment Variables
```bash
cp .env.example .env
```
Edit `.env` to configure your API keys:
```bash
nano .env
```
Ensure `GEMINI_API_KEY=your_actual_key_here`.

### Step 3: Run Automated Deployment Script

On Linux / macOS:
```bash
chmod +x deploy.sh
./deploy.sh
```

On Windows (PowerShell):
```powershell
.\deploy.ps1
```

Or deploy directly with Docker Compose:
```bash
docker compose up -d --build
```

### Step 4: Verify Deployment

Check container status and health:
```bash
docker compose ps
```

Test backend health endpoint:
```bash
curl -i http://localhost:8027/api/health
```

Access the Web UI:
Open `http://localhost:5178` in your browser.

---

## 5. Enterprise Production Deployment

For enterprise environments requiring resource limits, automated container log rotation, and security sandboxing, deploy using `docker-compose.prod.yml`:

```bash
# Clean existing dangling networks if needed
docker network prune -f

# Build and launch production stack
docker compose -f docker-compose.prod.yml up -d --build
```

### Production Hardening Highlights in `docker-compose.prod.yml`:

1. **Security Sandboxing**:
   - `security_opt: [ "no-new-privileges:true" ]` prevents privilege escalation within test execution containers.
   - Non-root user `secdev` (UID 1000) inside backend container.
2. **Resource Throttling**:
   - Backend: Capped at 4.0 CPU cores, 4096 MB RAM.
   - Frontend: Capped at 2.0 CPU cores, 1024 MB RAM.
   - Redis: Capped at 1.0 CPU core, 512 MB RAM with `volatile-lru` eviction policy.
   - PostgreSQL: Capped at 2.0 CPU cores, 2048 MB RAM.
3. **Log Rotation**:
   - JSON-file logging driver limited to `max-size: 50m` and `max-file: 5` to safeguard host SSDs from test execution overflow.
4. **Persistent Storage**:
   - Docker named volumes `dex-security-sessions-data`, `dex-security-postgres-data`, and `dex-security-redis-data` protect historical security logs, flaw findings, and audit reports across container reboots.

---

## 6. Systemd Service Setup (Auto-Boot)

To guarantee that the DeX Standalone Security Studio restarts automatically on host reboots, crashes, or maintenance events, configure a `systemd` service unit:

### 1. Create Unit File
```bash
sudo nano /etc/systemd/system/dex-security-studio.service
```

Paste the following configuration:

```ini
[Unit]
Description=DeX Standalone Security Studio Enterprise Engine
Requires=docker.service
After=docker.service network.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/opt/dex-security-studio
ExecStart=/usr/bin/docker compose -f docker-compose.prod.yml up -d --remove-orphans
ExecStop=/usr/bin/docker compose -f docker-compose.prod.yml down
ExecReload=/usr/bin/docker compose -f docker-compose.prod.yml restart
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
```

### 2. Enable and Start Service
```bash
sudo systemctl daemon-reload
sudo systemctl enable dex-security-studio.service
sudo systemctl start dex-security-studio.service
sudo systemctl status dex-security-studio.service
```

---

## 7. Production SSL & Domain Configuration (Nginx + Certbot)

Standalone Security Studio is configured with dedicated, production-grade domain endpoints:
- **Frontend Web Studio**: `dex-security.colakin.com` (Port 5178)
- **Backend API & SSE Engine**: `dex-security-backend.colakin.com` (Port 8027)

### Step 1: Install Host Nginx & Certbot
```bash
sudo apt-get update
sudo apt-get install -y nginx certbot python3-certbot-nginx
```

### Step 2: Deploy Host Nginx Virtual Hosts
```bash
sudo cp nginx/standalone-security.conf /etc/nginx/sites-available/dex-security.conf
sudo ln -s /etc/nginx/sites-available/dex-security.conf /etc/nginx/sites-enabled/
```

### Step 3: Obtain SSL Certificates
```bash
sudo certbot --nginx -d dex-security.colakin.com -d dex-security-backend.colakin.com
```

### Step 4: Verify and Reload Nginx
```bash
sudo nginx -t
sudo systemctl reload nginx
```

---

## 8. Environment Configuration Reference (.env)

```ini
PORT=8027
PORT_API=8027
PORT_WEB=5178
PORT_REDIS=6381
PORT_PG=5437

# Redis Cache & Session Broker
REDIS_URL=redis://localhost:6381/0

# Production & Domain URLs (Colakin Cloud)
SECURITY_FRONTEND_DOMAIN=dex-security.colakin.com
SECURITY_BACKEND_DOMAIN=dex-security-backend.colakin.com
SECURITY_FRONTEND_URL=https://dex-security.colakin.com
SECURITY_BACKEND_URL=https://dex-security-backend.colakin.com

# CORS Configuration
CORS_ORIGINS=["http://localhost:5178","http://127.0.0.1:5178","https://dex-security.colakin.com","http://dex-security.colakin.com","https://dex-security-backend.colakin.com","http://dex-security-backend.colakin.com","http://localhost:8027","http://127.0.0.1:8027","http://localhost:8000","http://localhost:2302"]

# Database
DATABASE_URL=postgresql://postgres:postgresql@localhost:5437/dex_security_studio
DEX_DATABASE_URL=postgresql://postgres:postgresql@localhost:5432/dex_db
DEX_SQLITE_PATH=../backend/dex_v2_fallback.db

# Authentication & Tokens
SECRET_KEY=31c15d8d1b0c0d81d885173cb01ef66212a7bde5b49ef42a081755cbe9e1cc74
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=720
REMEMBER_ME_DAYS=7

# Bootstrap Admin Credentials (Optional)
SECURITY_BOOTSTRAP_ADMIN_EMAIL=admin@your-enterprise.com
SECURITY_BOOTSTRAP_ADMIN_BCRYPT=your_generated_bcrypt_hash_here

# Google Gemini AI Model & Engine
GEMINI_API_KEY=your_gemini_api_key_here
GOOGLE_API_KEY=your_gemini_api_key_here
MODEL=gemini-3.8-flash-high
SECURITY_CLI_MODEL=gemini-3.8-flash-high
COLAKIN_CLI_MODEL=gemini-3.8-flash-high
SECURITY_CLI_TIMEOUT=1800
SECURITY_CLI_BATCH_TIMEOUT=3600
SECURITY_CLI_SPEC_TIMEOUT=900

# Frontend Config
VITE_API_BASE_URL=/api/v1
VITE_SECURITY_PORT=5178
VITE_SECURITY_FRONTEND_URL=https://dex-security.colakin.com
VITE_SECURITY_BACKEND_URL=https://dex-security-backend.colakin.com
```

---

## 9. CI/CD Integration & Headless API Usage

You can trigger autonomous security audits and fetch OASIS SARIF v2.1.0 reports directly in your GitHub Actions, GitLab CI, or Jenkins pipelines:

```bash
# 1. Trigger Codebase Scan via API
SESSION_ID=$(curl -s -X POST "http://localhost:8027/api/v1/security/sessions" \
  -H "Authorization: Bearer $TOKEN" \
  -F "project_name=MyProject" \
  -F "file=@codebase.zip" | jq -r '.session_id')

# 2. Poll Quality Gate Status
curl -s "http://localhost:8027/api/v1/security/sessions/$SESSION_ID" | jq '.results.quality_gate'

# 3. Export SARIF v2.1.0 for GitHub Code Scanning
curl -s "http://localhost:8027/api/v1/security/sessions/$SESSION_ID/sarif" > results.sarif
```

---

## 10. Operations, Monitoring & Health Verification

- **Backend Health Check**:
  ```bash
  curl -i http://localhost:8027/api/health
  ```
- **Real-Time Logs**:
  ```bash
  docker compose logs -f security-studio-backend
  ```
- **PostgreSQL Database Shell**:
  ```bash
  docker exec -it dex-security-postgres psql -U postgres -d dex_security_studio
  ```
- **Redis Cache Monitor**:
  ```bash
  docker exec -it dex-security-redis redis-cli monitor
  ```

---

## 11. Backup, Maintenance & Troubleshooting

### Database Backup
```bash
docker exec -t dex-security-postgres pg_dump -U postgres dex_security_studio > dex_security_backup_$(date +%F).sql
```

### Database Restore
```bash
cat dex_security_backup.sql | docker exec -i dex-security-postgres psql -U postgres -d dex_security_studio
```

### Reset All Security Sessions & Caches
```bash
docker compose down -v
docker compose up -d --build
```
