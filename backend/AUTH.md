# Phase 1 authentication (local users)

## Backend

- **Users** are standard Django users (`django.contrib.auth.models.User`). Passwords are stored hashed in the database.
- **API access** requires a JWT: set `Authorization: Bearer <access>` on requests to `/api/...` (except the token endpoints).
- **Obtain tokens**
  - `POST /api/token/` with JSON body: `{"username": "<user>", "password": "<password>"}` → returns `access` and `refresh`.
  - `POST /api/token/refresh/` with `{"refresh": "<refresh>"}` → returns a new `access` token.

## Creating users

1. **Superuser (admin):** from the project root, with the backend virtualenv active:

   ```bash
   cd backend && python manage.py createsuperuser
   ```

2. **Django admin:** open `http://localhost:8000/admin/` (or your deployed host), sign in with the superuser, and add users under **Authentication and Authorization → Users**.

3. **Optional bootstrap (dev):** you can add a guarded management command later that creates a user only when `User.objects.count() == 0`; that was not added in Phase 1.

## Frontend

- Sign in at `/login`. Tokens are stored in `sessionStorage`; a short-lived cookie `fa_logged_in=1` is set so Next.js `proxy.ts` can redirect unauthenticated visitors. SSO callback and no-access pages stay reachable while signed out.
- **Logout** clears tokens and the cookie (e.g. from the organization dropdown in the navbar).

## WebSockets

- Progress WebSocket: connect to `ws://<django-host>/ws/progress/?token=<access>` (access JWT). Unauthenticated connections are rejected.

## Public demo (HTTPS)

- Set `CSRF_TRUSTED_ORIGINS` and `CORS_ALLOWED_ORIGINS` to your demo URL (see `.env.example` and `docs/cloudflare-access.md`).
- Behind nginx + Cloudflare, use a strong `DJANGO_SECRET_KEY` and `DEBUG=False`.
- Optional: set `DJANGO_ADMIN_URL` to a non-default path (e.g. `secret-admin`) and add an extra Cloudflare Access rule for that path.
