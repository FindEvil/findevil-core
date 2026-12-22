"""Staff-only deliberate error endpoint for verifying Sentry / GlitchTip wiring."""

from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.tenant_permissions import is_staff_user


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def sentry_test_error(request):
    """POST /api/ops/sentry-test-error — raise a deliberate exception (staff only).

    Use after setting ``SENTRY_DSN`` to confirm the event appears in Sentry or
    GlitchTip. Non-staff callers receive 403. When no DSN is configured the
    exception still raises (500) but nothing is sent off-box.
    """
    if not is_staff_user(request.user):
        return Response(
            {
                "error": "forbidden",
                "detail": "Staff access required to trigger a test error.",
            },
            status=status.HTTP_403_FORBIDDEN,
        )
    raise RuntimeError("Deliberate Sentry test error (staff-triggered)")
