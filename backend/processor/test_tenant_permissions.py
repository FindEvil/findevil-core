"""Unit tests for tenant permission helpers."""

from django.contrib.auth.models import User
from django.test import TestCase

from processor.models import Organization, System, UserProfile
from processor.tenant_permissions import (
    get_user_organization_id,
    user_can_access_organization,
    user_can_access_system,
)


def make_tenant(username: str, org: Organization) -> User:
    user = User.objects.create_user(username=username, password="pass")
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


class TenantPermissionHelperTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(name="Org A", folder_path="Org_A")
        self.org_b = Organization.objects.create(name="Org B", folder_path="Org_B")
        self.user_a = make_tenant("user_a", self.org_a)
        self.user_b = make_tenant("user_b", self.org_b)
        self.staff = User.objects.create_user(username="staff", password="pass", is_staff=True)
        self.unassigned = User.objects.create_user(username="lonely", password="pass")
        self.system_b = System.objects.create(
            organization=self.org_b, name="host-b", folder_path="host_b"
        )

    def test_staff_can_access_any_organization(self):
        self.assertTrue(user_can_access_organization(self.staff, self.org_a.id))
        self.assertTrue(user_can_access_organization(self.staff, self.org_b.id))
        self.assertIsNone(get_user_organization_id(self.staff))

    def test_tenant_can_access_own_organization_only(self):
        self.assertTrue(user_can_access_organization(self.user_a, self.org_a.id))
        self.assertFalse(user_can_access_organization(self.user_a, self.org_b.id))
        self.assertEqual(get_user_organization_id(self.user_a), self.org_a.id)

    def test_unassigned_user_cannot_access_organization(self):
        self.assertIsNone(get_user_organization_id(self.unassigned))
        self.assertFalse(user_can_access_organization(self.unassigned, self.org_a.id))

    def test_system_access_delegates_to_organization(self):
        self.assertTrue(user_can_access_system(self.user_b, self.system_b.id))
        self.assertFalse(user_can_access_system(self.user_a, self.system_b.id))
        self.assertTrue(user_can_access_system(self.staff, self.system_b.id))
