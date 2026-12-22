# Signed-in end-to-end tests

Plain-language guide for humans and agents.

## What these tests are for

They sign in through the real login form, walk the important analyst workflows (create an organization, search Contoso evidence, open a detection finding, run mocked AI triage, and so on), and also crawl routes looking for page crashes and HTTP 5xx responses.

They use **synthetic** Contoso / Fabrikam data only. Never put real customer names, hostnames, or SIDs in fixtures or screenshots.

## How to run locally

1. Start the stack (API on `:8000`, Next on `:3000`, Postgres, Redis, Elasticsearch). See `docs/docker.md` for the usual Compose profile, or run services the way you already do in development.
2. Seed data and create a throwaway login (password stays on your machine — do not commit it):

```bash
cd backend
PASS="$(openssl rand -hex 12)"
python manage.py migrate --noinput
python manage.py seed_smoke_data --username smoke --password "$PASS"
```

3. Run Playwright from the frontend app:

```bash
cd frontend/findevilanalyzer
export E2E_USERNAME=smoke E2E_PASSWORD="$PASS"
export PLAYWRIGHT_BASE_URL=http://127.0.0.1:3000
npx playwright install chromium   # once
npm run test:e2e                  # crawl + workflow specs
# or separately:
npm run test:e2e:smoke
npm run test:e2e:workflows
npm run test:e2e:visual           # screenshots only
```

## How CI uses the secret

The **`e2e`** job in `.github/workflows/frontend-e2e.yml` looks for repository secrets:

- `E2E_USERNAME`
- `E2E_PASSWORD`

If either password secret is missing (common on forks), CI generates a random throwaway password for that run, seeds with it, and never prints it in logs beyond the env handoff GitHub Actions already uses.

Optional: set both secrets in the Find Evil Core repo for a stable CI account.

## How to add a test

1. Prefer one file per workflow under `frontend/findevilanalyzer/e2e/workflows/`.
2. Reuse `e2e/helpers/auth.ts` (`signIn` / `signOut`) and `e2e/helpers/org.ts`.
3. Assert **outcomes on screen** (heading text, finding title, report body), not only that a URL loaded.
4. Keep tests deterministic: use Contoso seed data, `expect.poll` instead of long sleeps, and mock the AI model provider (`e2e/helpers/triage-mock.ts`) when the workflow needs triage.
5. No live client data. Use Contoso, Fabrikam, WS-01, alice, bob.
6. Run `npm run test:e2e:workflows` locally before marking a front-end PR ready.

## Related CI checks

| Check name | Blocks merge? | What it does |
|---|---|---|
| **`e2e`** | Yes — make this required in branch protection | Crawl + workflow specs (skips via in-workflow path filter on docs-only PRs) |
| `e2e-visual` | No (informational) | Screenshot diffs vs baseline |
| `validate` | Yes (existing) | `scripts/verify.sh` (waits on ruff / frontend-lint / unit); runs on draft pushes |
| `ruff` / `frontend-lint` / `unit` | Fail-fast for image builds | Style + vitest before Docker image jobs (SDD Validation only — not duplicated in Frontend e2e) |
| `Build backend/frontend/nginx image` | Yes when required | Non-draft, non-docs PRs only (`ready_for_review` re-runs them) |
| `Parser testbed host smoke` | Yes when required | Same gate as image builds |

Local pre-push: `make check` (see [`AGENTS.md`](../../AGENTS.md)).

**Branch protection:** require the check named exactly `e2e` (job name in `Frontend e2e`). Do not remove required `validate` or `Build * image` names. Skipped checks from draft/docs gates still report under those names so merges are not left pending.

See also the draft / docs / ready matrix in [`CONTRIBUTING.md`](../../CONTRIBUTING.md#ci).
