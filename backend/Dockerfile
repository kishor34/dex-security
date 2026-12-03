# ==============================================================================
# DeX Standalone Security Studio — Backend Dockerfile
# FastAPI + 4-Stage Autonomous Security Engine + AST Scanner + SSE Streaming
# ==============================================================================
FROM python:3.12-slim

# Prevent Python from writing .pyc files, enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SESSIONS_DIR=/app/sessions \
    PORT=8027

WORKDIR /app

# Install system dependencies for PostgreSQL, Git, SSH, and curl
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    git \
    libpq-dev \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Create non-root user and persistent sessions directory with permissive access
RUN useradd -m -u 1000 secdev && \
    mkdir -p /app/sessions /home/secdev/.dex_security/sessions && \
    chmod -R 777 /app/sessions && \
    chown -R secdev:secdev /app /home/secdev

# Copy application source
COPY . .

EXPOSE 8027

HEALTHCHECK --interval=15s --timeout=5s --retries=3 \
    CMD curl -f http://localhost:8027/api/health || exit 1

CMD ["python", "security_studio_api.py"]
