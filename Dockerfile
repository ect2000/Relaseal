# Relaseal container images.
#   docker build --target app    -t relaseal-app .     # web application (Next.js standalone)
#   docker build --target worker -t relaseal-worker .  # background jobs, schedules, migrations
# See docker-compose.yml and docs/DEPLOYMENT.md.

FROM node:22-alpine AS deps
WORKDIR /src
RUN apk add --no-cache libc6-compat
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM deps AS build
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1 NEXT_OUTPUT=standalone
RUN npm run build

# ── Web application ──────────────────────────────────────────────────────────
FROM node:22-alpine AS app
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
RUN addgroup -S relaseal && adduser -S relaseal -G relaseal
COPY --from=build --chown=relaseal:relaseal /src/.next/standalone ./
COPY --from=build --chown=relaseal:relaseal /src/.next/static ./.next/static
COPY --from=build --chown=relaseal:relaseal /src/public ./public
USER relaseal
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD wget -qO- http://127.0.0.1:3000/api/health >/dev/null || exit 1
CMD ["node", "server.js"]

# ── Worker: queue, schedules and database migrations ─────────────────────────
FROM node:22-alpine AS worker
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup -S relaseal && adduser -S relaseal -G relaseal
COPY --from=deps --chown=relaseal:relaseal /src/node_modules ./node_modules
COPY --chown=relaseal:relaseal package.json tsconfig.json ./
COPY --chown=relaseal:relaseal src ./src
COPY --chown=relaseal:relaseal scripts ./scripts
COPY --chown=relaseal:relaseal db ./db
USER relaseal
# Applies pending migrations, then runs the worker loop.
CMD ["sh", "-c", "npx tsx scripts/db-migrate.ts && exec npx tsx --conditions=react-server scripts/worker.ts"]
