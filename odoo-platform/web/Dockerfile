# Stage 1: Build static React 18 + Vite 6 + Tailwind CSS 4 bundle
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi

COPY tsconfig.json vite.config.ts index.html ./
COPY src ./src

ARG VITE_API_BASE_URL=/api/v1
ARG VITE_ODOO_URL=/odoo
ARG VITE_OFFLINE_PREVIEW=false
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}
ENV VITE_ODOO_URL=${VITE_ODOO_URL}
ENV VITE_OFFLINE_PREVIEW=${VITE_OFFLINE_PREVIEW}

RUN npm run build

# Stage 2: Unprivileged nginx:1.27-alpine serving static SPA on port 8080
FROM nginx:1.27-alpine AS runtime

RUN rm -f /etc/nginx/conf.d/default.conf && \
    mkdir -p /var/cache/nginx /var/run/nginx /tmp/nginx && \
    sed -i 's|/var/run/nginx.pid|/tmp/nginx/nginx.pid|g' /etc/nginx/nginx.conf && \
    sed -i '/^user /d' /etc/nginx/nginx.conf && \
    chown -R nginx:nginx /var/cache/nginx /var/run/nginx /tmp/nginx /usr/share/nginx/html /etc/nginx/conf.d

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html

USER nginx
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

CMD ["nginx", "-g", "daemon off;"]
