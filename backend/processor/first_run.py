"""First-run admin setup. Open only while zero users exist, then closed forever."""

from __future__ import annotations

import re
import time

from django.contrib.auth.models import User
from django.db import IntegrityError, OperationalError, connection, transaction

from processor.models import FirstRunGate, Organization, UserProfile


class FirstRunClosed(Exception):
    """Setup already happened. The endpoint must not create another admin."""


def first_run_is_available() -> bool:
    """True only when no account exists and the gate has not been consumed.

    If any user already exists, the gate is marked consumed so deleting those
    users later cannot reopen setup.
    """
    if FirstRunGate.objects.filter(pk=1, consumed=True).exists():
        return False
    if User.objects.exists():
        with transaction.atomic():
            FirstRunGate.objects.update_or_create(pk=1, defaults={"consumed": True})
        return False
    return True


def _folder_path(name: str) -> str:
    cleaned = re.sub(r"[^\w\s-]", "", name).strip().replace(" ", "_").strip("-_")
    base = cleaned or "organization"
    candidate = base
    suffix = 2
    while Organization.objects.filter(folder_path=candidate).exists():
        candidate = f"{base}_{suffix}"
        suffix += 1
    return candidate[:255]


def _sqlite_wait_for_lock() -> None:
    """Ask SQLite to wait instead of failing the second overlapping setup."""
    if connection.vendor != "sqlite":
        return
    connection.transaction_mode = "IMMEDIATE"
    with connection.cursor() as cursor:
        cursor.execute("PRAGMA busy_timeout=8000")


def create_first_admin(
    *, username: str, password: str, organization_name: str
) -> tuple[User, Organization]:
    """Create the first superuser and organization, or raise FirstRunClosed.

    The consumed flag flips in the same transaction as the user insert. A second
    caller blocks on that row and then sees the gate already consumed. SQLite
    can still report "database is locked" for two writers; that attempt is
    rolled back and retried.
    """
    last_locked: OperationalError | None = None
    for attempt in range(6):
        try:
            return _create_first_admin_once(
                username=username,
                password=password,
                organization_name=organization_name,
            )
        except OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt == 5:
                raise
            last_locked = exc
            time.sleep(0.05 * (attempt + 1))
    if last_locked is not None:
        raise last_locked
    raise FirstRunClosed()


def _create_first_admin_once(
    *, username: str, password: str, organization_name: str
) -> tuple[User, Organization]:
    _sqlite_wait_for_lock()
    user: User | None = None
    org: Organization | None = None
    with transaction.atomic():
        try:
            FirstRunGate.objects.get_or_create(pk=1, defaults={"consumed": False})
        except IntegrityError:
            pass
        already_closed = (
            User.objects.exists() or FirstRunGate.objects.filter(pk=1, consumed=True).exists()
        )
        if already_closed:
            FirstRunGate.objects.filter(pk=1).update(consumed=True)
            closed = True
        else:
            claimed = FirstRunGate.objects.filter(pk=1, consumed=False).update(consumed=True)
            if claimed != 1:
                closed = True
            else:
                closed = False
                user = User.objects.create_superuser(
                    username=username,
                    email="",
                    password=password,
                )
                org = Organization.objects.create(
                    name=organization_name,
                    folder_path=_folder_path(organization_name),
                )
                profile, _created = UserProfile.objects.get_or_create(user=user)
                profile.organization = org
                profile.save(update_fields=["organization"])
    if closed or user is None or org is None:
        raise FirstRunClosed()
    return user, org
