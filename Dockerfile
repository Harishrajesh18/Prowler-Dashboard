# Production Dockerfile for Prowler Hub (Node.js + Python + Prowler CLI pre-installed)
FROM node:22-bookworm-slim AS frontend-builder
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY index.html vite.config.js ./
COPY public ./public
COPY src ./src
RUN npm run build

FROM node:22-bookworm-slim AS runtime
WORKDIR /app

# Install Python 3 + Prowler CLI into a dedicated venv using uv (without committing pip/uv cache)
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-venv python3-pip ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/prowler-venv \
    && /opt/prowler-venv/bin/pip install --no-cache-dir --upgrade pip uv \
    && /opt/prowler-venv/bin/uv pip install --no-cache --python /opt/prowler-venv/bin/python prowler \
    && rm -rf /root/.cache /tmp/*

ENV NODE_ENV=production \
    PORT=4000 \
    PROWLER_BIN=/opt/prowler-venv/bin/prowler \
    PATH="/opt/prowler-venv/bin:${PATH}"

COPY package.json package-lock.json* ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY server ./server
COPY --from=frontend-builder /app/dist ./dist

RUN mkdir -p /app/server/data/reports
VOLUME ["/app/server/data"]

EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
  CMD node -e "fetch('http://127.0.0.1:4000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server/index.js"]
