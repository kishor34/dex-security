# 🌐 DeX Standalone Security Studio — Nginx Reverse Proxy Deployment Guide

This guide details how to configure host-level Nginx reverse proxy routing and SSL encryption for the **DeX Standalone Security Studio** on Linux/Ubuntu cloud VMs.

---

## 1. Domain & Port Architecture

| Domain | Target Host Port | Target Protocol | Service |
| :--- | :--- | :--- | :--- |
| `dex-security.colakin.com` | `127.0.0.1:5178` | HTTP/2 / HTTPS | React 18 Web Studio SPA |
| `dex-security-backend.colakin.com` | `127.0.0.1:8027` | HTTP/2 / HTTPS / SSE | FastAPI REST API & SSE Engine |

---

## 2. Installation & Directory Setup

On your Ubuntu/Debian server:

```bash
# 1. Install Nginx & Certbot
sudo apt-get update
sudo apt-get install -y nginx certbot python3-certbot-nginx

# 2. Ensure certbot challenge directory exists
sudo mkdir -p /var/www/certbot
sudo chown -R www-data:www-data /var/www/certbot
```

---

## 3. Deploy Virtual Hosts

Copy either the unified configuration or individual domain blocks:

```bash
# Option A: Unified Configuration (Recommended)
sudo cp nginx/standalone-security.conf /etc/nginx/sites-available/dex-security.conf
sudo ln -s /etc/nginx/sites-available/dex-security.conf /etc/nginx/sites-enabled/

# Option B: Individual Domain Blocks
sudo cp nginx/dex-security.colakin.com.conf /etc/nginx/sites-available/
sudo cp nginx/dex-security-backend.colakin.com.conf /etc/nginx/sites-available/
sudo ln -s /etc/nginx/sites-available/dex-security.colakin.com.conf /etc/nginx/sites-enabled/
sudo ln -s /etc/nginx/sites-available/dex-security-backend.colakin.com.conf /etc/nginx/sites-enabled/
```

---

## 4. Obtain Let's Encrypt SSL Certificates

```bash
# Request SSL certificates for both domains
sudo certbot --nginx -d dex-security.colakin.com -d dex-security-backend.colakin.com
```

---

## 5. Verify and Reload Nginx

```bash
# Test Nginx syntax
sudo nginx -t

# Reload Nginx
sudo systemctl reload nginx
```

---

## 6. Real-Time Verification

Verify that both endpoints respond properly:

```bash
# Verify Web Studio UI
curl -IL https://dex-security.colakin.com

# Verify Security API Health
curl -s https://dex-security-backend.colakin.com/api/health
```
