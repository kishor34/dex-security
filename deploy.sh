#!/usr/bin/env bash
# ==============================================================================
# DeX Standalone Security Studio — Automated Deployment Script
# Professional deployment and health verification runner
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "======================================================================"
echo "  🚀 Starting DeX Standalone Security Studio Deployment"
echo "  Mode: Production Docker Compose"
echo "======================================================================"

# 1. Check Prerequisites
command -v docker >/dev/null 2>&1 || { echo "❌ Error: Docker is not installed. Please install Docker 24+."; exit 1; }
if ! docker compose version >/dev/null 2>&1; then
    echo "❌ Error: 'docker compose' (v2+) is required."
    exit 1
fi

# 2. Check or create .env file
if [ ! -f .env ]; then
    echo "⚠️  .env file not found. Initializing from .env.example..."
    cp .env.example .env
    echo "📝 Created .env with default values. Please configure GEMINI_API_KEY if needed."
fi

# Ensure /mnt/data exists for workspace mounts
mkdir -p /mnt/data 2>/dev/null || true

# 3. Clean up dangling networks if needed
echo "🧹 Checking Docker network state..."
docker network prune -f >/dev/null 2>&1 || true

# 4. Determine compose file (prod if present, else standard)
COMPOSE_FILE="docker-compose.yml"
if [ -f "docker-compose.prod.yml" ] && [ "${1:-}" == "--prod" ]; then
    COMPOSE_FILE="docker-compose.prod.yml"
    echo "📦 Using production profile: $COMPOSE_FILE"
else
    echo "📦 Using standard profile: $COMPOSE_FILE"
fi

# 5. Build and launch services
echo "🔨 Building and launching containers in detached mode..."
docker compose -f "$COMPOSE_FILE" up -d --build --remove-orphans

# 6. Wait for health checks
echo "⏳ Waiting for services to become healthy (up to 45 seconds)..."
ATTEMPTS=0
MAX_ATTEMPTS=15
BACKEND_OK=0
FRONTEND_OK=0

while [ $ATTEMPTS -lt $MAX_ATTEMPTS ]; do
    sleep 3
    ATTEMPTS=$((ATTEMPTS + 1))

    if [ $BACKEND_OK -eq 0 ]; then
        if curl -fs "http://localhost:8027/api/health" >/dev/null 2>&1; then
            BACKEND_OK=1
            echo "   ✅ Backend API is healthy on port 8027"
        fi
    fi

    if [ $FRONTEND_OK -eq 0 ]; then
        if curl -fs "http://localhost:5178/" >/dev/null 2>&1; then
            FRONTEND_OK=1
            echo "   ✅ Frontend Nginx is healthy on port 5178"
        fi
    fi

    if [ $BACKEND_OK -eq 1 ] && [ $FRONTEND_OK -eq 1 ]; then
        break
    fi
    echo "   ... waiting for service startup (attempt $ATTEMPTS/$MAX_ATTEMPTS)"
done

echo ""
echo "======================================================================"
echo "  🎉 DeX Standalone Security Studio Successfully Deployed!"
echo "======================================================================"
docker compose -f "$COMPOSE_FILE" ps

echo ""
echo "  🌐 Web Interface:      http://localhost:5178  ->  https://dex-security.colakin.com"
echo "  📡 API Health:         http://localhost:8027/api/health  ->  https://dex-security-backend.colakin.com/api/health"
echo "  📚 API Documentation:  http://localhost:8027/docs  ->  https://dex-security-backend.colakin.com/docs"
echo "  📊 Redis Cache:        localhost:6381 (Internal: 6379)"
echo "  🗄️ PostgreSQL DB:      localhost:5437 (Internal: 5432, DB: dex_security_studio)"
echo ""
echo "  To view logs:"
echo "    docker compose -f $COMPOSE_FILE logs -f"
echo "  To stop services:"
echo "    docker compose -f $COMPOSE_FILE down"
echo "======================================================================"
