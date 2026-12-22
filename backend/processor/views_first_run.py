"""Unauthenticated first-run setup. Refuses every call after the first account exists."""

from __future__ import annotations

from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers, status
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from processor.first_run import FirstRunClosed, create_first_admin, first_run_is_available


class FirstRunSerializer(serializers.Serializer):
    username = serializers.CharField(max_length=150, trim_whitespace=True)
    password = serializers.CharField(max_length=256, trim_whitespace=False, write_only=True)
    organization_name = serializers.CharField(max_length=200, trim_whitespace=True)

    def validate_username(self, value: str) -> str:
        try:
            UnicodeUsernameValidator()(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(list(exc.messages)) from exc
        return value

    def validate_password(self, value: str) -> str:
        try:
            validate_password(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(list(exc.messages)) from exc
        return value

    def validate_organization_name(self, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise serializers.ValidationError("Enter an organization name.")
        return cleaned


def _closed() -> Response:
    return Response({"available": False}, status=status.HTTP_404_NOT_FOUND)


@api_view(["GET", "POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def first_run(request):
    """GET/POST /api/first-run/ — no session auth, so a browser can post without CSRF.

    Available only when zero users exist. After a success, or if any user already
    exists, both methods return 404 and stay closed even if every user is later deleted.
    """
    if not first_run_is_available():
        return _closed()
    if request.method == "GET":
        return Response({"available": True})

    serializer = FirstRunSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    try:
        user, org = create_first_admin(
            username=serializer.validated_data["username"],
            password=serializer.validated_data["password"],
            organization_name=serializer.validated_data["organization_name"],
        )
    except FirstRunClosed:
        return _closed()
    return Response(
        {
            "username": user.username,
            "organization": {"id": org.id, "name": org.name},
        },
        status=status.HTTP_201_CREATED,
    )
