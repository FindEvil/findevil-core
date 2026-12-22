# --- deps ---
FROM node:20-bookworm-slim AS deps

WORKDIR /app

# Lockfile + .npmrc before install so dependency layers stay warm.
# Image npm may not honor min-release-age; keep --legacy-peer-deps explicit
# for React 19 vs packages that still declare a React 18 peer (recharts).
COPY package.json package-lock.json .npmrc ./
RUN npm ci --legacy-peer-deps

# --- Core build (excludes enterprise trees) ---
FROM deps AS builder-core

COPY . .
RUN rm -rf enterprise src/enterprise app/enterprise
# Turbopack resolves `@/forensics-ai/*` from tsconfig paths; point at Core stubs after enterprise/ is removed.
RUN node -e "const fs=require('fs');const p='tsconfig.json';const j=JSON.parse(fs.readFileSync(p,'utf8'));const paths=j.compilerOptions.paths;paths['@/forensics-ai']=['./lib/investigation-ai-stubs'];paths['@/forensics-ai/*']=['./lib/investigation-ai-stubs/*'];fs.writeFileSync(p,JSON.stringify(j,null,2)+'\n');"

ARG BACKEND_URL=http://backend:8000
ARG NEXT_PUBLIC_API_URL=
ARG NEXT_PUBLIC_SENTRY_DSN=
ARG NEXT_PUBLIC_SENTRY_ENVIRONMENT=
ARG NEXT_PUBLIC_SENTRY_RELEASE=
ARG NEXT_PUBLIC_SENTRY_TRACES_SAMPLE_RATE=0
ENV BACKEND_URL=${BACKEND_URL}
ENV NEXT_PUBLIC_API_URL=${NEXT_PUBLIC_API_URL}
ENV NEXT_PUBLIC_SENTRY_DSN=${NEXT_PUBLIC_SENTRY_DSN}
ENV NEXT_PUBLIC_SENTRY_ENVIRONMENT=${NEXT_PUBLIC_SENTRY_ENVIRONMENT}
ENV NEXT_PUBLIC_SENTRY_RELEASE=${NEXT_PUBLIC_SENTRY_RELEASE}
ENV NEXT_PUBLIC_SENTRY_TRACES_SAMPLE_RATE=${NEXT_PUBLIC_SENTRY_TRACES_SAMPLE_RATE}
ENV NEXT_PUBLIC_FE_EDITION=core

RUN npm run build

# --- Core production runner ---
FROM node:20-bookworm-slim AS core

WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

RUN addgroup --system --gid 1001 nodejs \
    && adduser --system --uid 1001 nextjs

COPY --from=builder-core /app/public ./public
COPY --from=builder-core --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder-core --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs

EXPOSE 3000

ENV PORT=3000
# Server-side DSN can be injected at runtime; client DSN is baked at build time.
ENV SENTRY_DSN=
ENV SENTRY_ENVIRONMENT=
ENV SENTRY_RELEASE=
ENV SENTRY_TRACES_SAMPLE_RATE=0
ENV HOSTNAME="0.0.0.0"

CMD ["node", "server.js"]

# --- Enterprise build ---
FROM deps AS builder-enterprise

COPY . .

ARG BACKEND_URL=http://backend:8000
ARG NEXT_PUBLIC_API_URL=
ARG NEXT_PUBLIC_SENTRY_DSN=
ARG NEXT_PUBLIC_SENTRY_ENVIRONMENT=
ARG NEXT_PUBLIC_SENTRY_RELEASE=
ARG NEXT_PUBLIC_SENTRY_TRACES_SAMPLE_RATE=0
ENV BACKEND_URL=${BACKEND_URL}
ENV NEXT_PUBLIC_API_URL=${NEXT_PUBLIC_API_URL}
ENV NEXT_PUBLIC_SENTRY_DSN=${NEXT_PUBLIC_SENTRY_DSN}
ENV NEXT_PUBLIC_SENTRY_ENVIRONMENT=${NEXT_PUBLIC_SENTRY_ENVIRONMENT}
ENV NEXT_PUBLIC_SENTRY_RELEASE=${NEXT_PUBLIC_SENTRY_RELEASE}
ENV NEXT_PUBLIC_SENTRY_TRACES_SAMPLE_RATE=${NEXT_PUBLIC_SENTRY_TRACES_SAMPLE_RATE}
ENV NEXT_PUBLIC_FE_EDITION=forensics

RUN npm run build

# --- Enterprise production runner (default final stage) ---
FROM node:20-bookworm-slim AS enterprise

WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

RUN addgroup --system --gid 1001 nodejs \
    && adduser --system --uid 1001 nextjs

COPY --from=builder-enterprise /app/public ./public
COPY --from=builder-enterprise --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder-enterprise --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs

EXPOSE 3000

ENV PORT=3000
# Server-side DSN can be injected at runtime; client DSN is baked at build time.
ENV SENTRY_DSN=
ENV SENTRY_ENVIRONMENT=
ENV SENTRY_RELEASE=
ENV SENTRY_TRACES_SAMPLE_RATE=0
ENV HOSTNAME="0.0.0.0"

CMD ["node", "server.js"]
