from django.contrib.auth.models import User
from django.db.models.signals import post_save, pre_save
from django.dispatch import receiver

from .edition import (
    CORE_ORGANIZATION_LIMIT_CODE,
    CORE_TEAMMATE_LIMIT_CODE,
    CoreLimitExceeded,
    check_can_add_teammate,
    check_can_create_organization,
    is_core_edition,
)
from .models import Organization, UserProfile


@receiver(pre_save, sender=Organization)
def enforce_core_organization_limit(sender, instance, **kwargs):
    """Enforce single-organization limit in Find Evil Core."""
    if kwargs.get("raw") or not is_core_edition():
        return
    if instance.pk is not None and Organization.objects.filter(pk=instance.pk).exists():
        return
    allowed, message = check_can_create_organization()
    if not allowed and message:
        raise CoreLimitExceeded(message, code=CORE_ORGANIZATION_LIMIT_CODE)


@receiver(pre_save, sender=User)
def enforce_core_teammate_limit(sender, instance, **kwargs):
    """Enforce the 3-active-teammate cap in Find Evil Core."""
    if kwargs.get("raw") or not instance.is_active or not is_core_edition():
        return
    if instance.pk is not None:
        update_fields = kwargs.get("update_fields")
        if update_fields is not None and "is_active" not in update_fields:
            return
        if User.objects.filter(pk=instance.pk, is_active=True).exists():
            return
    allowed, message = check_can_add_teammate(exclude_user_id=instance.pk)
    if not allowed and message:
        raise CoreLimitExceeded(message, code=CORE_TEAMMATE_LIMIT_CODE)


@receiver(post_save, sender=User)
def ensure_user_profile(sender, instance, **kwargs):
    UserProfile.get_or_create_for_user(instance)
