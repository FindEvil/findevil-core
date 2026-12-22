# Find Evil Analyzer Frontend

This is the Next.js analyst UI for Find Evil. It talks to the Django API under
`/api/*`, renders organization and system workflows, and provides dashboards,
timelines, search, comments, integrations, and acquisition controls.

## Stack

- Next.js App Router with React 19 and TypeScript.
- Tailwind CSS with shadcn/Radix UI components in `components/ui/`.
- **Martian Mono** for all monospace / code UI (`font-mono`; loaded in `app/layout.tsx`).
- Elastic Search UI for search views.
- React Flow and Recharts for graph and chart-heavy investigation views.
- JWT-based API calls through `lib/api-client.ts`.

## Local Development

Prefer the repository-level Docker Compose workflow so the UI, Django, Redis,
Elasticsearch, Celery worker, and Celery beat run together:

```bash
COMPOSE_PROFILES=dev docker compose -f docker-compose.yml -f docker-compose.dev-host-ports.yml up --build
```

Frontend URL:

```text
http://localhost:3000
```

Django API URL:

```text
http://localhost:8000
```

You can also run this package directly when Django is already running:

```bash
npm ci
NEXT_PUBLIC_API_URL=http://localhost:8000 npm run dev
```

## Scripts

| Command | Purpose |
|---------|---------|
| `npm run dev` | Start the local Next.js dev server |
| `npm run build` | Build the standalone production bundle |
| `npm run start` | Serve a previously built bundle |
| `npm run lint` | Run Next.js ESLint (blocking gate via `./scripts/verify.sh` and CI) |
| `npm run test` | Run Vitest unit tests |

`next.config.js` sets `eslint.ignoreDuringBuilds = true` because lint is enforced explicitly by `npm run lint` in the SDD gate. Production builds still run TypeScript checking.

## API Routing

The app has two API paths:

- Server-side rewrites in `next.config.js` proxy `/api/*` and `/media/*` to
  Django using `BACKEND_URL` or `NEXT_PUBLIC_BACKEND_URL`.
- Browser-side `apiFetch()` can call Django directly when `NEXT_PUBLIC_API_URL`
  is set. Docker dev sets this to `http://localhost:8000` so large multipart
  evidence uploads do not pass through the Next.js proxy buffer.

Use `apiFetch()` for authenticated Django API calls from client components. It
adds the bearer token, refreshes once on `401`, clears auth on refresh failure,
and redirects users back to `/login`.

Token endpoints are exempt from bearer injection:

```text
/api/token/
/api/token/refresh/
```

## Authentication

Login stores access and refresh tokens in `sessionStorage`. It also sets the
short-lived `fa_logged_in=1` cookie so `proxy.ts` can redirect anonymous
visitors before rendering protected routes.

Middleware excludes API, Next static/image assets, favicon, and common image
files. The login page redirects back to `/` when the cookie indicates an active
session.

## Route Conventions

New routes should use the organization vocabulary:

```text
/organizations
/organizations/new
/organization/[id]
/organization/[id]/settings
/organization/[id]/system/[systemId]
```

Legacy case routes still redirect or proxy for compatibility:

```text
/cases -> /organizations
/case/:id -> /organization/:id
/case/:id/:path* -> /organization/:id/:path*
```

When adding API calls, prefer `/api/organizations/...` over `/api/cases/...`.

## Important Areas

| Path | Notes |
|------|-------|
| `app/` | App Router pages and layout |
| `components/` | Analyst UI, dialogs, dashboards, sidebars, and shadcn components |
| `components/org-setup/` | Guided organization setup for name, integrations, storage, and review |
| `contexts/OrganizationContext.tsx` | Current organization context used by app chrome |
| `lib/api-client.ts` | Authenticated API helper and direct Django URL resolution |
| `lib/integration-catalog.ts` | Integration cards and endpoint builders |
| `lib/storage-catalog.ts` | Storage provider cards and endpoint builders |
| `types/` | Shared frontend API shapes |

## Integration And Acquisition UI

CrowdStrike Falcon setup is exposed from the guided organization setup and
organization settings. The UI requires a successful **Test connection** before
enabling save for changed credentials.

`components/FalconAcquireDialog.tsx` starts system-scoped RTR acquisition,
polls task status every 2.5 seconds, shows Celery phases, and surfaces
non-blocking cloud upload warnings. Backend behavior and operational notes are
documented in [`../../docs/falcon-integration.md`](../../docs/falcon-integration.md).

## Common Pitfalls

- If browser API calls unexpectedly hit the Next.js proxy, confirm
  `NEXT_PUBLIC_API_URL` is set in the environment used to start the dev server.
- If protected pages redirect to `/login` after a successful API token refresh,
  check that login/logout code is updating the `fa_logged_in` cookie.
- If new organization pages are added, update both sidebar navigation and any
  legacy `/case` redirects that should continue working.
- If acquisition polling reports a stale Celery task error, restart the backend
  worker so it loads the current task registry.
