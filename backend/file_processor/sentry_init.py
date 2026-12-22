"""Optional Sentry / GlitchTip initialization for Django and Celery.

Completely off unless ``SENTRY_DSN`` is set. No network calls when unset.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)


def _traces_sample_rate() -> float:
    raw = os.environ.get("SENTRY_TRACES_SAMPLE_RATE", "0").strip() or "0"
    try:
        rate = float(raw)
    except ValueError:
        return 0.0
    return max(0.0, min(rate, 1.0))


def _release() -> str | None:
    for key in ("SENTRY_RELEASE", "GIT_SHA", "SOURCE_COMMIT", "COMMIT_SHA"):
        value = os.environ.get(key, "").strip()
        if value:
            return value
    return None


def init_sentry() -> bool:
    """Initialize sentry-sdk when ``SENTRY_DSN`` is non-empty.

    Returns True if the SDK was initialized, False if tracking stays off.
    """
    dsn = os.environ.get("SENTRY_DSN", "").strip()
    if not dsn:
        return False

    import sentry_sdk
    from sentry_sdk.integrations.celery import CeleryIntegration
    from sentry_sdk.integrations.django import DjangoIntegration

    from processor.sentry_privacy import before_send

    environment = (
        os.environ.get("SENTRY_ENVIRONMENT", "").strip()
        or os.environ.get("ENVIRONMENT", "").strip()
        or (
            "development"
            if os.environ.get("DEBUG", "True").lower() in {"1", "true", "yes", "on"}
            else "production"
        )
    )

    # SDK 3.x uses data_collection (send_default_pii is deprecated). Setting
    # every category off is the privacy equivalent of send_default_pii=False
    # plus stronger defaults for AI / DB / queue payloads.
    sentry_sdk.init(
        dsn=dsn,
        environment=environment,
        release=_release(),
        traces_sample_rate=_traces_sample_rate(),
        data_collection={
            "user_info": False,
            "cookies": {"mode": "off"},
            "http_headers": {"request": {"mode": "off"}},
            "http_bodies": [],
            "url_query_params": {"mode": "off"},
            "graphql": {"document": False, "variables": False},
            "gen_ai": {"inputs": False, "outputs": False},
            "mcp": {"inputs": False, "outputs": False},
            "database_query_data": False,
            "queues": False,
            "stack_frame_variables": False,
        },
        before_send=before_send,
        integrations=[
            DjangoIntegration(middleware_spans=False, signals_spans=False),
            CeleryIntegration(monitor_beat_tasks=False, propagate_traces=False),
        ],
        # Avoid noisy SDK debug logs for self-hosters.
        debug=False,
    )
    logger.info(
        "Sentry error tracking enabled (environment=%s, traces_sample_rate=%s)",
        environment,
        _traces_sample_rate(),
    )
    return True
