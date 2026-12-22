"""JWT authentication with per-user token versioning (#668)."""

from __future__ import annotations

import time

from django.conf import settings
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.exceptions import AuthenticationFailed
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from rest_framework_simplejwt.tokens import RefreshToken

from .auth_audit import client_ip, record_auth_event
from .login_throttle import assert_login_allowed, register_failed_login, register_successful_login
from .models import UserSecurity
from .user_security import get_or_create_security


class VersionedTokenObtainPairSerializer(TokenObtainPairSerializer):
    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)
        sec = get_or_create_security(user)
        token["tv"] = sec.token_version
        return token

    def validate(self, attrs):
        request = self.context.get("request")
        username = (attrs.get("username") or "").strip()
        ip = client_ip(request)
        assert_login_allowed(username=username, ip_address=ip)
        try:
            data = super().validate(attrs)
        except Exception:
            register_failed_login(username=username, ip_address=ip)
            record_auth_event(
                event_type="login_failed",
                target_user_id=None,
                ip_address=ip,
                metadata={"username": username},
            )
            raise
        user = self.user
        mode = (getattr(settings, "AUTH_PASSWORD_LOGIN_MODE", "all") or "all").strip().lower()
        if mode == "admins_only" and not (user.is_staff or user.is_superuser):
            register_failed_login(username=username, ip_address=ip)
            raise AuthenticationFailed(
                "Password sign-in is only available for administrators.",
                code="password_login_disabled",
            )
        if not user.is_active:
            register_failed_login(username=username, ip_address=ip)
            raise AuthenticationFailed("User account is disabled.", code="user_disabled")
        sec = get_or_create_security(user)
        if sec.must_reset_password:
            raise AuthenticationFailed(
                "Password reset required before sign-in.", code="password_reset_required"
            )
        refresh = RefreshToken.for_user(user)
        refresh["tv"] = sec.token_version
        data["refresh"] = str(refresh)
        data["access"] = str(refresh.access_token)
        register_successful_login(username=username, ip_address=ip)
        record_auth_event(
            event_type="login_success",
            actor_user_id=user.pk,
            target_user_id=user.pk,
            ip_address=ip,
        )
        return data


class VersionedJWTAuthentication(JWTAuthentication):
    def get_user(self, validated_token):
        user = super().get_user(validated_token)
        if not user.is_active:
            raise AuthenticationFailed("User account is disabled.", code="user_disabled")
        token_version = validated_token.get("tv")
        if token_version is None:
            return user
        try:
            sec = UserSecurity.objects.get(user=user)
        except UserSecurity.DoesNotExist:
            return user
        if int(token_version) != int(sec.token_version):
            raise AuthenticationFailed("Token has been revoked.", code="token_revoked")
        if sec.must_reset_password:
            raise AuthenticationFailed(
                "Password reset required before sign-in.", code="password_reset_required"
            )
        reauth_before = validated_token.get("sso_reauth_before")
        if reauth_before is not None and int(time.time()) > int(reauth_before):
            raise AuthenticationFailed(
                "SSO session expired; sign in again.", code="sso_session_expired"
            )
        return user
