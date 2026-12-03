# ==============================================================================
# DeX Standalone Security Studio — Frontend Dockerfile
# Multi-stage production build (Node.js 20 Builder -> Nginx Alpine Runner)
# ==============================================================================

# Stage 1: Build the React + Vite application
FROM node:20-alpine AS build-stage

WORKDIR /app

# Cache dependencies
COPY package.json ./
RUN npm install

# Copy application source and compile production assets
ARG VITE_ENABLE_ALE=true
ENV VITE_ENABLE_ALE=$VITE_ENABLE_ALE
COPY . .
RUN npm run build

# Stage 2: Serve compiled static assets via high-performance Nginx
FROM nginx:1.27-alpine AS production-stage

# Copy compiled static assets from builder stage
COPY --from=build-stage /app/dist /usr/share/nginx/html

# Copy custom Nginx configuration with SSE reverse proxy
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 5178

# Health check probe
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
    CMD wget -q --spider http://127.0.0.1:5178/ || exit 1

CMD ["nginx", "-g", "daemon off;"]
