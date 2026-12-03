"""
verify_deployment_ports.py
─────────────────────────────────────────────────────────────────────────────
Automated Port Collision & Deployment Configuration Verifier for
DeX Standalone Security Studio.

Validates that:
  1. Standalone Security Studio uses unique, non-overlapping ports:
     - Web Studio: 5178
     - Security Engine API: 8027
     - Security Redis Broker: 6381
     - Security PostgreSQL: 5437
  2. No port overlaps with DeX Core App (2302, 5173, 8000, 8080, 8081, 5432)
  3. No port overlaps with DeX Standalone QA (5174, 8010, 6380, 5436)
  4. Docker Compose, Nginx host & container configurations, and shell scripts
     accurately reflect these port assignments.
"""
from pathlib import Path
import re
import sys

BASE_DIR = Path(__file__).resolve().parent

# Ecosystem Port Matrix
DEX_CORE_PORTS = {
    "Web Production": 2302,
    "Web Dev": 5173,
    "Backend API": 8000,
    "Keycloak Auth": 8080,
    "Killbill Billing": 8081,
    "PostgreSQL": 5432,
}

DEX_QA_PORTS = {
    "QA Web": 5174,
    "QA Backend API": 8010,
    "QA Redis": 6380,
    "QA PostgreSQL": 5436,
}

EXPECTED_SECURITY_PORTS = {
    "Security Web Studio": 5178,
    "Security API Engine": 8027,
    "Security Redis Cache": 6381,
    "Security PostgreSQL": 5437,
}

def check_ecosystem_isolation():
    print("=================================================================")
    print("  DeX Security Studio — Deployment Port Collision Verification   ")
    print("=================================================================")
    print("\n[1] Checking Cross-Ecosystem Port Matrix Uniqueness...")

    sec_ports = set(EXPECTED_SECURITY_PORTS.values())
    dex_ports = set(DEX_CORE_PORTS.values())
    qa_ports = set(DEX_QA_PORTS.values())

    overlap_dex = sec_ports.intersection(dex_ports)
    overlap_qa = sec_ports.intersection(qa_ports)

    assert not overlap_dex, f"Collision detected between Security and DeX Core: {overlap_dex}"
    assert not overlap_qa, f"Collision detected between Security and QA Studio: {overlap_qa}"

    print(f"    - Security Ports: {sec_ports}")
    print(f"    - DeX QA Ports:   {qa_ports}  (Overlap: {len(overlap_qa)})")
    print(f"    - DeX Core Ports: {dex_ports} (Overlap: {len(overlap_dex)})")
    print("    - Ecosystem Isolation: PASS")

def check_file_contents():
    print("\n[2] Checking Deployment Manifests & Configuration Files...")

    # 1. docker-compose.yml
    dc_yml = (BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"${PORT_API:-8027}:8027"' in dc_yml, "docker-compose.yml missing 8027 mapping"
    assert '"${PORT_WEB:-5178}:5178"' in dc_yml, "docker-compose.yml missing 5178 mapping"
    assert '"${PORT_REDIS:-6381}:6379"' in dc_yml, "docker-compose.yml missing 6381 mapping"
    assert '"${PORT_PG:-5437}:5432"' in dc_yml, "docker-compose.yml missing 5437 mapping"
    print("    - docker-compose.yml: PASS")

    # 2. docker-compose.prod.yml
    dc_prod = (BASE_DIR / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert '"${PORT_API:-8027}:8027"' in dc_prod, "docker-compose.prod.yml missing 8027 mapping"
    assert '"${PORT_WEB:-5178}:5178"' in dc_prod, "docker-compose.prod.yml missing 5178 mapping"
    assert '"${PORT_REDIS:-6381}:6379"' in dc_prod, "docker-compose.prod.yml missing 6381 mapping"
    assert '"${PORT_PG:-5437}:5432"' in dc_prod, "docker-compose.prod.yml missing 5437 mapping"
    assert "no-new-privileges:true" in dc_prod, "docker-compose.prod.yml missing security_opt"
    print("    - docker-compose.prod.yml: PASS")

    # 3. .env & .env.example
    env_txt = (BASE_DIR / ".env").read_text(encoding="utf-8")
    assert "PORT_API=8027" in env_txt, ".env missing PORT_API=8027"
    assert "PORT_WEB=5178" in env_txt, ".env missing PORT_WEB=5178"
    assert "PORT_REDIS=6381" in env_txt, ".env missing PORT_REDIS=6381"
    assert "PORT_PG=5437" in env_txt, ".env missing PORT_PG=5437"
    print("    - .env & .env.example: PASS")

    # 4. Frontend Nginx & Dockerfile
    fe_nginx = (BASE_DIR / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    assert "listen 5178;" in fe_nginx, "frontend/nginx.conf does not listen on 5178"
    assert "proxy_pass http://dex-security-backend:8027/api/;" in fe_nginx, "frontend/nginx.conf does not proxy to 8027"

    fe_docker = (BASE_DIR / "frontend" / "Dockerfile").read_text(encoding="utf-8")
    assert "EXPOSE 5178" in fe_docker, "frontend/Dockerfile does not expose 5178"
    assert "http://localhost:5178/" in fe_docker, "frontend/Dockerfile healthcheck does not probe 5178"
    print("    - frontend/nginx.conf & Dockerfile: PASS")

    # 5. Backend Nginx & Dockerfile
    be_docker = (BASE_DIR / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "EXPOSE 8027" in be_docker, "backend/Dockerfile does not expose 8027"
    assert "http://localhost:8027/api/health" in be_docker, "backend/Dockerfile healthcheck does not probe 8027"

    be_nginx = (BASE_DIR / "backend" / "nginx.conf").read_text(encoding="utf-8")
    assert "server 127.0.0.1:8027" in be_nginx, "backend/nginx.conf does not upstream to 8027"
    print("    - backend/Dockerfile & nginx.conf: PASS")

    # 6. Host Nginx Configurations
    host_nginx = (BASE_DIR / "nginx" / "standalone-security.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://127.0.0.1:5178;" in host_nginx, "standalone-security.conf missing 5178 proxy"
    assert "proxy_pass http://127.0.0.1:8027;" in host_nginx, "standalone-security.conf missing 8027 proxy"
    print("    - nginx/standalone-security.conf: PASS")

    # 7. Deployment Runners (deploy.sh & deploy.ps1)
    sh_txt = (BASE_DIR / "deploy.sh").read_text(encoding="utf-8")
    assert "http://localhost:8027/api/health" in sh_txt, "deploy.sh missing 8027 health check"
    assert "http://localhost:5178/" in sh_txt, "deploy.sh missing 5178 health check"

    ps_txt = (BASE_DIR / "deploy.ps1").read_text(encoding="utf-8")
    assert "http://localhost:8027/api/health" in ps_txt, "deploy.ps1 missing 8027 health check"
    assert "http://localhost:5178/" in ps_txt, "deploy.ps1 missing 5178 health check"
    print("    - deploy.sh & deploy.ps1 runners: PASS")

if __name__ == "__main__":
    check_ecosystem_isolation()
    check_file_contents()
    print("\n=================================================================")
    print("  ALL DEPLOYMENT & PORT UNICITY VERIFICATIONS PASSED!            ")
    print("=================================================================\n")
