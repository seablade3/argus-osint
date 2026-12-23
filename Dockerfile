# syntax=docker/dockerfile:1
# ARGUS all-in-one image: Node UI/server + Python OSINT CLIs + PhoneInfoga.
# Default command runs in public mode (per-browser session history, rate limits).

FROM node:22-bookworm-slim AS ui
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-bookworm-slim
ENV NODE_ENV=production \
    ARGUS_PUBLIC=1 \
    ARGUS_HOST=0.0.0.0
WORKDIR /app

# System packages for Python environments, git-based Python installs and PhoneInfoga.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git tar xz-utils python3 python3-venv build-essential \
    && rm -rf /var/lib/apt/lists/* \
    && curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh

COPY package*.json ./
RUN npm ci --omit=dev

COPY server ./server
COPY scripts ./scripts
COPY --from=ui /app/dist ./dist

# Installs Sherlock, Maigret, Holehe, theHarvester, SpiderFoot and PhoneInfoga
# into app-owned environments under /app. No keys are needed for these tools.
RUN bash scripts/install-tools.sh --with-spiderfoot

EXPOSE 8787
CMD ["node", "server/index.mjs"]
