from django.contrib.auth import get_user_model
from django.db.models import Exists, OuterRef, Prefetch
from rest_framework import serializers

from .identity_artifacts import get_case_name_for_es, get_system_name_for_es, has_high_privilege
from .integration_crypto import mask_client_id
from .models import (
    CompressedFile,
    DiskImageFileListing,
    FileScanner,
    IntakePull,
    Organization,
    OrganizationCloudBucket,
    OrganizationFalconIntegration,
    OrganizationGoogleWorkspaceBecIntegration,
    OrganizationIdentity,
    OrganizationIntakeBucket,
    OrganizationMicrosoft365BecIntegration,
    OrganizationOsintIntegration,
    OrganizationSentinelOneIntegration,
    OrganizationStorageBackend,
    OrganizationVelociraptorIntegration,
    OrganizationVirusTotalIntegration,
    RecordComment,
    System,
    UserProfile,
)
from .system_display import (
    derive_agent_status,
    derive_agent_status_label_for_system,
    derive_last_seen_at,
    derive_pipeline_status,
    derive_pipeline_status_label,
)
from .tenant_permissions import is_staff_user


class CurrentUserSerializer(serializers.ModelSerializer):
    avatar_url = serializers.SerializerMethodField()
    is_staff = serializers.SerializerMethodField()

    class Meta:
        model = get_user_model()
        fields = [
            "id",
            "username",
            "email",
            "first_name",
            "last_name",
            "avatar_url",
            "is_staff",
        ]
        read_only_fields = ["id", "username", "avatar_url", "is_staff"]

    def get_avatar_url(self, obj):
        profile = UserProfile.objects.filter(user=obj).first()
        if not profile or not profile.avatar:
            return None
        # Relative URL (/media/...) works behind Next.js rewrites to Django
        return profile.avatar.url

    def get_is_staff(self, obj):
        return is_staff_user(obj)


class OrganizationIdentitySerializer(serializers.ModelSerializer):
    """Identity list/detail serializer (OpenAPI OrganizationIdentity)."""

    username = serializers.CharField(source="display_name", read_only=True)
    group_count = serializers.SerializerMethodField()
    privilege_count = serializers.SerializerMethodField()
    high_privilege = serializers.SerializerMethodField()

    class Meta:
        model = OrganizationIdentity
        fields = [
            "id",
            "sid",
            "display_name",
            "username",  # legacy alias = display_name
            "account_type",
            "is_machine_account",
            "username_variants",
            "profile_paths",
            "system_names",
            "artifact_sources",
            "first_seen",
            "last_seen",
            "observed_groups",
            "observed_privileges",
            "rdp_destinations",
            "group_count",
            "privilege_count",
            "high_privilege",
        ]

    def get_group_count(self, obj):
        return len(obj.observed_groups or [])

    def get_privilege_count(self, obj):
        return len(obj.observed_privileges or [])

    def get_high_privilege(self, obj):
        return has_high_privilege(obj.observed_privileges)


# Legacy alias during Users → Identity transition.
OrganizationUserSerializer = OrganizationIdentitySerializer


class OrganizationFalconIntegrationReadSerializer(serializers.ModelSerializer):
    client_id_masked = serializers.SerializerMethodField()

    class Meta:
        model = OrganizationFalconIntegration
        fields = [
            "api_region",
            "api_base_url",
            "client_id_masked",
            "connected_at",
            "last_sync_at",
            "last_error",
            "updated_at",
        ]

    def get_client_id_masked(self, obj):
        return mask_client_id(obj.client_id)


class OrganizationFalconIntegrationWriteSerializer(serializers.Serializer):
    api_region = serializers.CharField(max_length=32, required=False, allow_blank=True)
    api_base_url = serializers.CharField(max_length=512, required=False, allow_blank=True)
    client_id = serializers.CharField(max_length=255, required=False, allow_blank=True)
    client_secret = serializers.CharField(max_length=4096, required=False, allow_blank=True)


class OrganizationMicrosoft365BecIntegrationReadSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrganizationMicrosoft365BecIntegration
        fields = [
            "cloud_region",
            "tenant_id",
            "consent_status",
            "consent_at",
            "connection_status",
            "source_gaps",
            "connected_at",
            "last_connection_test_at",
            "last_collection_at",
            "scheduled_collection_enabled",
            "last_error",
            "updated_at",
        ]


class OrganizationMicrosoft365BecIntegrationWriteSerializer(serializers.Serializer):
    cloud_region = serializers.CharField(max_length=32, required=False, allow_blank=True)
    custom_login_url = serializers.CharField(max_length=512, required=False, allow_blank=True)
    custom_graph_url = serializers.CharField(max_length=512, required=False, allow_blank=True)
    custom_manage_url = serializers.CharField(max_length=512, required=False, allow_blank=True)
    tenant_id = serializers.CharField(max_length=64, required=False, allow_blank=True)
    scheduled_collection_enabled = serializers.BooleanField(required=False)


class OrganizationGoogleWorkspaceBecIntegrationReadSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrganizationGoogleWorkspaceBecIntegration
        fields = [
            "primary_domain",
            "customer_id",
            "impersonate_admin",
            "service_account_client_id",
            "authorization_status",
            "connection_status",
            "source_gaps",
            "connected_at",
            "last_connection_test_at",
            "last_collection_at",
            "scheduled_collection_enabled",
            "last_error",
            "updated_at",
        ]


class OrganizationGoogleWorkspaceBecIntegrationWriteSerializer(serializers.Serializer):
    primary_domain = serializers.CharField(max_length=255, required=False, allow_blank=True)
    customer_id = serializers.CharField(max_length=64, required=False, allow_blank=True)
    impersonate_admin = serializers.EmailField(required=False, allow_blank=True)
    scheduled_collection_enabled = serializers.BooleanField(required=False)


class OrganizationSentinelOneIntegrationReadSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrganizationSentinelOneIntegration
        fields = [
            "selection",
            "console_url",
            "site_id",
            "site_name",
            "token_created_at",
            "token_expires_at",
            "connected_at",
            "last_sync_at",
            "last_error",
            "updated_at",
        ]


class OrganizationSentinelOneIntegrationWriteSerializer(serializers.Serializer):
    selection = serializers.CharField(max_length=32, required=False, allow_blank=True)
    console_url = serializers.CharField(max_length=512, required=False, allow_blank=True)
    site_id = serializers.CharField(max_length=64, required=False, allow_blank=True)
    site_name = serializers.CharField(max_length=255, required=False, allow_blank=True)
    api_token = serializers.CharField(max_length=8192, required=False, allow_blank=True)


class OrganizationVelociraptorIntegrationReadSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrganizationVelociraptorIntegration
        fields = [
            "server_address",
            "api_port",
            "velociraptor_org_id",
            "api_client_name",
            "client_cert_not_after",
            "max_file_bytes",
            "max_collection_bytes",
            "connected_at",
            "last_sync_at",
            "last_alerts_sync_at",
            "alerts_high_water_mark",
            "last_error",
            "retries_paused",
            "updated_at",
        ]


class OrganizationVelociraptorIntegrationWriteSerializer(serializers.Serializer):
    server_address = serializers.CharField(max_length=255, required=False, allow_blank=True)
    api_port = serializers.IntegerField(required=False, min_value=1, max_value=65535)
    velociraptor_org_id = serializers.CharField(max_length=64, required=False, allow_blank=True)
    # Full api_client.yaml text. Never echoed back by read serializers.
    # UTF-8 byte limit (64 KiB) is enforced in views_velociraptor._connection_write_payload
    # with YAML_TOO_LARGE_MESSAGE; max_length is a character soft cap for ASCII-sized payloads.
    api_client_yaml = serializers.CharField(max_length=65536, required=False, allow_blank=True)


class OrganizationVelociraptorLimitsWriteSerializer(serializers.Serializer):
    max_file_gib = serializers.IntegerField(min_value=1)
    max_collection_gib = serializers.IntegerField(min_value=1)


class OrganizationVirusTotalIntegrationReadSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrganizationVirusTotalIntegration
        fields = [
            "api_base_url",
            "connected_at",
            "verified_at",
            "last_error",
            "updated_at",
            "enabled",
            "auto_enrich",
            "quota_remaining",
            "quota_reset_at",
            "rate_limited_until",
        ]


class OrganizationVirusTotalIntegrationWriteSerializer(serializers.Serializer):
    api_base_url = serializers.CharField(max_length=512, required=False, allow_blank=True)
    api_key = serializers.CharField(max_length=4096, required=False, allow_blank=True)
    enabled = serializers.BooleanField(required=False)
    auto_enrich = serializers.BooleanField(required=False)


class OrganizationOsintIntegrationReadSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrganizationOsintIntegration
        fields = [
            "provider_id",
            "api_base_url",
            "enabled",
            "auto_enrich",
            "connected_at",
            "verified_at",
            "last_test_at",
            "last_error",
            "quota_remaining",
            "quota_reset_at",
            "rate_limited_until",
            "updated_at",
        ]


class OrganizationOsintIntegrationWriteSerializer(serializers.Serializer):
    api_base_url = serializers.CharField(max_length=512, required=False, allow_blank=True)
    api_key = serializers.CharField(max_length=4096, required=False, allow_blank=True)
    enabled = serializers.BooleanField(required=False)
    auto_enrich = serializers.BooleanField(required=False)
    community_auto_enrich_override = serializers.BooleanField(required=False)


class OrganizationOsintEnrichSerializer(serializers.Serializer):
    ioc_type = serializers.CharField(max_length=16, required=False)
    value = serializers.CharField(max_length=2048, required=False)
    items = serializers.ListField(
        child=serializers.DictField(),
        required=False,
        allow_empty=False,
    )
    provider_ids = serializers.ListField(
        child=serializers.CharField(max_length=64),
        required=False,
        allow_empty=False,
    )

    def validate(self, attrs):
        items = attrs.get("items")
        if items:
            for item in items:
                if not item.get("ioc_type") or not item.get("value"):
                    raise serializers.ValidationError("Each item must include ioc_type and value.")
            return attrs
        if not attrs.get("ioc_type") or not attrs.get("value"):
            raise serializers.ValidationError(
                "Provide ioc_type and value, or a non-empty items list."
            )
        return attrs


class OrganizationStorageBackendReadSerializer(serializers.ModelSerializer):
    provider_display = serializers.CharField(source="get_provider_display", read_only=True)

    class Meta:
        model = OrganizationStorageBackend
        fields = [
            "provider",
            "provider_display",
            "config",
            "verified_at",
            "last_test_at",
            "last_error",
            "updated_at",
        ]


class OrganizationStorageBackendWriteSerializer(serializers.Serializer):
    provider = serializers.ChoiceField(
        choices=OrganizationStorageBackend.PROVIDER_CHOICES,
        required=False,
    )
    config = serializers.DictField(required=False)
    credentials = serializers.DictField(required=False, child=serializers.CharField())


class IntakeBucketReadSerializer(serializers.ModelSerializer):
    provider_display = serializers.CharField(source="get_provider_display", read_only=True)

    class Meta:
        model = OrganizationIntakeBucket
        fields = [
            "id",
            "name",
            "provider",
            "provider_display",
            "config",
            "verified_at",
            "last_test_at",
            "last_error",
            "created_at",
            "updated_at",
        ]


class IntakeBucketWriteSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=128, required=False, allow_blank=True)
    provider = serializers.ChoiceField(
        choices=OrganizationIntakeBucket.PROVIDER_CHOICES,
        required=False,
    )
    config = serializers.DictField(required=False)
    credentials = serializers.DictField(required=False, child=serializers.CharField())


class CloudBucketReadSerializer(serializers.ModelSerializer):
    provider_display = serializers.CharField(source="get_provider_display", read_only=True)

    class Meta:
        model = OrganizationCloudBucket
        fields = [
            "id",
            "name",
            "provider",
            "provider_display",
            "config",
            "allow_storage",
            "allow_intake",
            "is_active_storage",
            "verified_at",
            "last_test_at",
            "last_error",
            "created_at",
            "updated_at",
        ]


class CloudBucketWriteSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=128, required=False, allow_blank=True)
    provider = serializers.ChoiceField(
        choices=OrganizationCloudBucket.PROVIDER_CHOICES,
        required=False,
    )
    config = serializers.DictField(required=False)
    credentials = serializers.DictField(required=False, child=serializers.CharField())
    allow_storage = serializers.BooleanField(required=False)
    allow_intake = serializers.BooleanField(required=False)
    is_active_storage = serializers.BooleanField(required=False)


class IntakePullReadSerializer(serializers.ModelSerializer):
    system_id = serializers.IntegerField(source="system.id", read_only=True)
    intake_bucket_id = serializers.IntegerField(source="cloud_bucket.id", read_only=True)

    class Meta:
        model = IntakePull
        fields = [
            "id",
            "status",
            "system_id",
            "intake_bucket_id",
            "manifest_sha256",
            "object_sha256",
            "defer_parsing",
            "celery_task_id",
            "summary",
            "error",
            "created_at",
            "started_at",
            "completed_at",
        ]


class IntakePullWriteSerializer(serializers.Serializer):
    system_id = serializers.IntegerField()
    intake_bucket_id = serializers.IntegerField()
    object_key = serializers.CharField(max_length=1024, required=False, allow_blank=True)
    defer_parsing = serializers.BooleanField(required=False)


class OrganizationSetupSerializer(serializers.Serializer):
    integrations_skipped = serializers.BooleanField(required=False)
    storage_skipped = serializers.BooleanField(required=False)
    storage_provider = serializers.CharField(required=False, allow_blank=True, allow_null=True)
    connected_integrations = serializers.ListField(child=serializers.CharField(), required=False)
    complete = serializers.BooleanField(required=False)


SYSTEM_LIST_DEFERRED_FIELDS = (
    "discovered_network_entities",
    "network_interfaces",
    "network_profiles",
    "vpn_config",
    "domain_info",
)

SYSTEM_LIST_METADATA_KEYS = (
    "edr_platform",
    "edr_vendor",
    "edr_system_id",
    "edr_online_state",
    "edr_status",
    "edr_sensor_status",
    "last_edr_sync",
    "edr_last_seen",
)

# Omitted from nested system rows in org list/detail (full SystemSerializer on GET /api/systems/<id>/).
SYSTEM_LIST_OMIT_SERIALIZER_FIELDS = ("veeam_backup_provenance",)


def annotate_systems_for_list(qs):
    """Defer heavy JSON blobs and annotate has_file_listing for list endpoints."""
    return qs.defer(*SYSTEM_LIST_DEFERRED_FIELDS).annotate(
        has_file_listing=Exists(DiskImageFileListing.objects.filter(system_id=OuterRef("pk")))
    )


def organization_queryset_with_prefetches(qs):
    """Select related 1:1 integrations/storage and prefetch visible slim systems."""
    visible_systems_qs = annotate_systems_for_list(
        System.objects.exclude(status__in=["Awaiting Confirmation", "Extracting"])
    )
    return qs.select_related(
        "falcon_integration",
        "sentinelone_integration",
        "storage_backend",
    ).prefetch_related(Prefetch("systems", queryset=visible_systems_qs, to_attr="_visible_systems"))


class SystemSerializer(serializers.ModelSerializer):
    organization_id = serializers.IntegerField(read_only=True)
    agent_status = serializers.SerializerMethodField()
    agent_status_label = serializers.SerializerMethodField()
    last_seen_at = serializers.SerializerMethodField()
    pipeline_status = serializers.SerializerMethodField()
    pipeline_status_label = serializers.SerializerMethodField()
    ingest_progress = serializers.SerializerMethodField()
    has_file_listing = serializers.SerializerMethodField()
    veeam_backup_provenance = serializers.SerializerMethodField()
    system_name_for_es = serializers.SerializerMethodField()

    class Meta:
        model = System
        fields = [
            "id",
            "organization_id",
            "name",
            "folder_path",
            "es_system_name",
            "system_name_for_es",
            "os",
            "ip_address",  # Legacy field for backward compatibility
            "ip_addresses",  # New field for multiple IPs
            "network_interfaces",  # Network interface details
            "hostname",
            "hostname_history",
            "os_version",
            "os_display_name",
            "domain",
            "domain_info",
            "assigned_analyst",
            "status",
            "processing_progress",
            "ingest_progress",
            "agent_status",
            "agent_status_label",
            "last_seen_at",
            "pipeline_status",
            "pipeline_status_label",
            "system_info_extracted",
            "system_info_source",
            "system_metadata",
            "vpn_config",
            "network_profiles",
            "discovered_network_entities",  # Network entity discovery
            "is_domain_controller",
            "system_type",
            "has_file_listing",
            "veeam_backup_provenance",
        ]
        read_only_fields = [
            "folder_path",
            "es_system_name",
            "system_name_for_es",
            "status",
            "processing_progress",
            "ingest_progress",
            "system_info_extracted",
            "system_info_source",
            "system_metadata",
            "vpn_config",
            "network_profiles",
            "discovered_network_entities",
            "is_domain_controller",
            "hostname_history",
            "system_type",
            "has_file_listing",
            "veeam_backup_provenance",
        ]

    def get_veeam_backup_provenance(self, obj: System) -> dict | None:
        from processor.models import DiskImageProvenance, VeeamBackupProvenance

        try:
            vbk = obj.veeam_backup_provenance
        except VeeamBackupProvenance.DoesNotExist:
            return None
        mft_rows = (
            DiskImageProvenance.objects.filter(
                processed_file__system=obj,
            )
            .exclude(veeam_inner_path="")
            .order_by("partition_index")
        )
        return {
            "file_name": vbk.file_name,
            "size_bytes": vbk.size_bytes,
            "sha256": vbk.sha256,
            "format_version": vbk.format_version,
            "metadata_checksum_verified": vbk.metadata_checksum_verified,
            "machine_name": vbk.machine_name,
            "mft_sources": [
                {
                    "partition_index": row.partition_index,
                    "partition_offset": row.partition_offset,
                    "inner_path": row.veeam_inner_path,
                    "disk_stream_sha256": row.veeam_disk_stream_sha256,
                }
                for row in mft_rows
            ],
        }

    def get_system_name_for_es(self, obj: System) -> str:
        return get_system_name_for_es(obj)

    def get_agent_status(self, obj: System) -> str:
        return derive_agent_status(obj)

    def get_agent_status_label(self, obj: System) -> str:
        return derive_agent_status_label_for_system(obj)

    def get_last_seen_at(self, obj: System) -> str | None:
        return derive_last_seen_at(obj)

    def get_pipeline_status(self, obj: System) -> str:
        return derive_pipeline_status(obj.status or "")

    def get_pipeline_status_label(self, obj: System) -> str:
        pipeline = derive_pipeline_status(obj.status or "")
        return derive_pipeline_status_label(obj.status or "", pipeline)

    def get_has_file_listing(self, obj: System) -> bool:
        annotated = getattr(obj, "has_file_listing", None)
        if annotated is not None:
            return bool(annotated)
        from processor.disk_images.store import system_has_file_listing

        return system_has_file_listing(obj.id)

    def get_ingest_progress(self, obj: System) -> dict:
        raw = obj.ingest_progress if isinstance(obj.ingest_progress, dict) else {}
        phase = str(raw.get("phase") or "")
        if not phase:
            if obj.status == "Awaiting Confirmation":
                phase = "ready"
            elif obj.status == "Extraction Failed":
                phase = "failed"
            elif obj.status == "Extracting":
                phase = "queued"
        result: dict = {
            "phase": phase,
            "bytes_done": int(raw.get("bytes_done") or 0),
            "bytes_total": int(raw.get("bytes_total") or 0),
        }
        if raw.get("error_code"):
            result["error_code"] = str(raw["error_code"])
        if raw.get("error_message"):
            result["error_message"] = str(raw["error_message"])
        return result


class SystemListSerializer(SystemSerializer):
    """Slim system payload for organization/system list views."""

    system_metadata = serializers.SerializerMethodField()

    class Meta(SystemSerializer.Meta):
        fields = [
            f
            for f in SystemSerializer.Meta.fields
            if f not in SYSTEM_LIST_DEFERRED_FIELDS and f not in SYSTEM_LIST_OMIT_SERIALIZER_FIELDS
        ]

    def get_system_metadata(self, obj: System) -> dict:
        raw = obj.system_metadata
        if not isinstance(raw, dict):
            return {}
        return {k: raw[k] for k in SYSTEM_LIST_METADATA_KEYS if k in raw}


class RecordCommentSerializer(serializers.ModelSerializer):
    """List/read shape for timeline record comments."""

    username = serializers.CharField(source="author.username", read_only=True)
    first_name = serializers.CharField(source="author.first_name", read_only=True)
    last_name = serializers.CharField(source="author.last_name", read_only=True)
    avatar_url = serializers.SerializerMethodField()

    class Meta:
        model = RecordComment
        fields = [
            "id",
            "body",
            "created_at",
            "username",
            "first_name",
            "last_name",
            "avatar_url",
        ]

    def get_avatar_url(self, obj):
        profile = UserProfile.objects.filter(user=obj.author).first()
        if not profile or not profile.avatar:
            return None
        return profile.avatar.url


class OrganizationSerializer(serializers.ModelSerializer):
    systems = serializers.SerializerMethodField()
    organization_name_for_es = serializers.SerializerMethodField()
    falcon_configured = serializers.SerializerMethodField()
    sentinelone_configured = serializers.SerializerMethodField()
    storage_configured = serializers.SerializerMethodField()
    storage_provider = serializers.SerializerMethodField()
    storage_used_percent = serializers.SerializerMethodField()

    class Meta:
        model = Organization
        fields = [
            "id",
            "name",
            "description",
            "created_at",
            "last_updated",
            "setup_completed_at",
            "setup_state",
            "systems",
            "organization_name_for_es",
            "falcon_configured",
            "sentinelone_configured",
            "storage_configured",
            "storage_provider",
            "storage_limit_bytes",
            "storage_used_bytes",
            "storage_used_percent",
            "storage_backend_mode",
        ]

    def get_organization_name_for_es(self, obj: Organization) -> str:
        return get_case_name_for_es(obj)

    def get_systems(self, obj: Organization):
        """Exclude wizard staging systems until the analyst confirms offline evidence."""
        visible = getattr(obj, "_visible_systems", None)
        if visible is None:
            visible = annotate_systems_for_list(
                obj.systems.exclude(status__in=["Awaiting Confirmation", "Extracting"])
            )
        return SystemListSerializer(visible, many=True).data

    def get_falcon_configured(self, obj: Organization) -> bool:
        try:
            return obj.falcon_integration is not None
        except OrganizationFalconIntegration.DoesNotExist:
            return False

    def get_sentinelone_configured(self, obj: Organization) -> bool:
        try:
            return obj.sentinelone_integration is not None
        except OrganizationSentinelOneIntegration.DoesNotExist:
            return False

    def _get_storage_backend(self, obj: Organization):
        try:
            return obj.storage_backend
        except OrganizationStorageBackend.DoesNotExist:
            return None

    def get_storage_configured(self, obj: Organization) -> bool:
        return self._get_storage_backend(obj) is not None

    def get_storage_provider(self, obj: Organization) -> str | None:
        backend = self._get_storage_backend(obj)
        return backend.provider if backend else None

    def get_storage_used_percent(self, obj: Organization) -> float:
        return obj.storage_used_percent


class CompressedFileSerializer(serializers.ModelSerializer):
    class Meta:
        model = CompressedFile
        fields = [
            "id",
            "file",
            "uploaded_at",
            "status",
            "extracted_file_count",
            "cloud_object_key",
            "size_bytes",
            "sha256",
            "storage_provider",
        ]


class FileScannerSerializer(serializers.ModelSerializer):
    class Meta:
        model = FileScanner
        fields = [
            "id",
            "name",
            "description",
            "scan_type",
            "pattern",
            "file_type",
            "parser",
            "created_at",
            "updated_at",
        ]
