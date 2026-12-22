"""Read-only scopes authorized in client domain-wide delegation (#835)."""

from __future__ import annotations

GOOGLE_BEC_SCOPES: tuple[str, ...] = (
    "https://www.googleapis.com/auth/admin.reports.audit.readonly",
    "https://www.googleapis.com/auth/gmail.settings.basic",
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.user.security",
    "https://www.googleapis.com/auth/apps.alerts",
)

GOOGLE_ADMIN_CONSOLE_DWD_URL = "https://admin.google.com/ac/owl/domainwidedelegation"
