"""
URL configuration for file_processor project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/5.0/topics/http/urls/
"""

import os

from django.contrib import admin
from django.urls import include, path
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

from processor.jwt_auth import VersionedTokenObtainPairSerializer
from processor.views_auth import set_password_with_token


class VersionedTokenObtainPairView(TokenObtainPairView):
    serializer_class = VersionedTokenObtainPairSerializer


_admin = os.environ.get("DJANGO_ADMIN_URL", "admin").strip().strip("/") or "admin"

_urlpatterns = [
    path(f"{_admin}/", admin.site.urls),
    # No-trailing-slash variants: Next (or clients) may POST to /api/token without a final slash; APPEND_SLASH is False.
    path("api/token", VersionedTokenObtainPairView.as_view(), name="token_obtain_pair_no_slash"),
    path("api/token/refresh", TokenRefreshView.as_view(), name="token_refresh_no_slash"),
    path("api/token/", VersionedTokenObtainPairView.as_view(), name="token_obtain_pair"),
    path("api/token/refresh/", TokenRefreshView.as_view(), name="token_refresh"),
    path("api/auth/set-password/", set_password_with_token, name="auth_set_password"),
    path("", include("processor.urls")),
    path("api/", include("processor.urls")),  # This line includes the processor urls under /api/
]

urlpatterns = list(_urlpatterns)
if os.environ.get("FE_EDITION", "").strip().lower() != "core" and os.path.isdir(
    os.path.join(os.path.dirname(__file__), "..", "enterprise")
):
    urlpatterns.append(path("api/enterprise/", include("enterprise.urls")))
    urlpatterns.append(path("", include("enterprise.investigation_ai.urls")))
