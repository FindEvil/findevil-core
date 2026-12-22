"""Rate limits for Velociraptor test/save/recheck endpoints (AC 11 + ticket B)."""

from __future__ import annotations

from rest_framework.settings import api_settings
from rest_framework.throttling import UserRateThrottle


class VelociraptorTestThrottle(UserRateThrottle):
    scope = "velociraptor_test"

    def get_rate(self):
        # Read live settings so override_settings / env changes apply.
        return (api_settings.DEFAULT_THROTTLE_RATES or {})[self.scope]


class VelociraptorSaveThrottle(UserRateThrottle):
    scope = "velociraptor_save"

    def get_rate(self):
        return (api_settings.DEFAULT_THROTTLE_RATES or {})[self.scope]


class VelociraptorPermissionRecheckThrottle(UserRateThrottle):
    """Any org member may re-check start_collections at most once per minute."""

    scope = "velociraptor_permission_recheck"

    def get_rate(self):
        return (api_settings.DEFAULT_THROTTLE_RATES or {})[self.scope]
