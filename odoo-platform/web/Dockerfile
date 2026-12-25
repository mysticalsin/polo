# syntax=docker/dockerfile:1.7
# Multi-stage production build for Polo 360° React 18 + Vite 6 + Tailwind CSS 4 SPA
ARG NODE_IMAGE=node:22-alpine
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.27-alpine

FROM ${NODE_IMAGE} AS builder
WORKDIR /app

# Layer 1: Dependencies cached in BuildKit npm store (CACHED on 1-line src edits)
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund

# Layer 2: Config, static public assets & application source (src/__tests__ excluded via .dockerignore)
COPY tsconfig.json vite.config.ts index.html ./
COPY public ./public
COPY src ./src

ARG VITE_API_BASE_URL=/api/v1
ARG VITE_ODOO_URL=/odoo
ARG VITE_OFFLINE_PREVIEW=false
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL} \
    VITE_ODOO_URL=${VITE_ODOO_URL} \
    VITE_OFFLINE_PREVIEW=${VITE_OFFLINE_PREVIEW}

RUN npm run build

# Stage 2: Official unprivileged Nginx (UID 101, port 8080, read-only rootfs ready)
FROM ${NGINX_IMAGE} AS runtime

COPY --chown=101:101 security-headers.conf /etc/nginx/security-headers.conf
COPY --chown=101:101 nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder --chown=101:101 /app/dist /usr/share/nginx/html

USER 101
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

CMD ["nginx", "-g", "daemon off;"]
