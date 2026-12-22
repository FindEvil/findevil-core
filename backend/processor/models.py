import os

from django.conf import settings
from django.contrib.auth.models import User
from django.db import models
from django.db.models import Q
from django.db.models.functions import Lower

from .bec_connectors.m365.regions import M365_CLOUD_CHOICES, M365_CLOUD_COMMERCIAL
from .falcon_regions import FALCON_REGION_CHOICES, FALCON_REGION_US_1
from .sentinelone_hosts import (
    SENTINELONE_SELECTION_CHOICES,
    SENTINELONE_SELECTION_CONSOLE_URL,
)

# Create your models here.


class Organization(models.Model):
    STORAGE_BACKEND_PLATFORM = "platform"
    STORAGE_BACKEND_CUSTOMER = "customer"
    STORAGE_BACKEND_MODE_CHOICES = [
        (STORAGE_BACKEND_PLATFORM, "Platform"),
        (STORAGE_BACKEND_CUSTOMER, "Customer"),
    ]

    PILOT_STORAGE_LIMIT_BYTES = 53_687_091_200  # 50 GiB

    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_updated = models.DateTimeField(auto_now=True)
    folder_path = models.CharField(max_length=255, blank=True)
    setup_completed_at = models.DateTimeField(null=True, blank=True)
    setup_state = models.JSONField(default=dict, blank=True)
    storage_limit_bytes = models.BigIntegerField(default=PILOT_STORAGE_LIMIT_BYTES)
    storage_used_bytes = models.BigIntegerField(default=0)
    storage_backend_mode = models.CharField(
        max_length=16,
        choices=STORAGE_BACKEND_MODE_CHOICES,
        default=STORAGE_BACKEND_PLATFORM,
    )

    FILEVAULT_SCAN_IDLE = "idle"
    FILEVAULT_SCAN_SCANNING = "scanning"
    FILEVAULT_SCAN_COMPLETED = "completed"
    FILEVAULT_SCAN_PARTIAL = "partial"
    FILEVAULT_SCAN_FAILED = "failed"
    FILEVAULT_SCAN_STATUS_CHOICES = [
        (FILEVAULT_SCAN_IDLE, "Idle"),
        (FILEVAULT_SCAN_SCANNING, "Scanning"),
        (FILEVAULT_SCAN_COMPLETED, "Completed"),
        (FILEVAULT_SCAN_PARTIAL, "Partial"),
        (FILEVAULT_SCAN_FAILED, "Failed"),
    ]

    filevault_enabled = models.BooleanField(default=False)
    filevault_last_scan_at = models.DateTimeField(null=True, blank=True)
    filevault_scan_status = models.CharField(
        max_length=16,
        choices=FILEVAULT_SCAN_STATUS_CHOICES,
        default=FILEVAULT_SCAN_IDLE,
    )
    filevault_scan_progress = models.JSONField(null=True, blank=True)
    investigation_ai_enabled = models.BooleanField(default=False)
    investigation_malware_analysis_enabled = models.BooleanField(default=False)
    ai_artifact_collection_enabled = models.BooleanField(default=False)

    def __str__(self):
        return self.name

    def get_organization_folder(self):
        return os.path.join(settings.MEDIA_ROOT, self.folder_path)

    @property
    def system_count(self):
        return self.systems.count()

    @property
    def storage_used_percent(self) -> float:
        if not self.storage_limit_bytes:
            return 0.0
        return round((self.storage_used_bytes / self.storage_limit_bytes) * 100.0, 2)


class CaseElasticsearchArchive(models.Model):
    """Recorded Elasticsearch case archive (copy-out + S3 snapshot) for restore (#667)."""

    STATUS_PLANNED = "planned"
    STATUS_COPYING = "copying"
    STATUS_SNAPSHOTTING = "snapshotting"
    STATUS_LIVE_DELETE = "live_delete"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = [
        (STATUS_PLANNED, "Planned"),
        (STATUS_COPYING, "Copying"),
        (STATUS_SNAPSHOTTING, "Snapshotting"),
        (STATUS_LIVE_DELETE, "Live delete"),
        (STATUS_COMPLETED, "Completed"),
        (STATUS_FAILED, "Failed"),
    ]

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="elasticsearch_archives",
    )
    case_name = models.CharField(max_length=255, db_index=True)
    snapshot_name = models.CharField(max_length=255)
    snapshot_repo = models.CharField(max_length=128, default="fe_s3_snapshots")
    status = models.CharField(
        max_length=32,
        choices=STATUS_CHOICES,
        default=STATUS_PLANNED,
    )
    index_stats = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True)
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-started_at"]
        verbose_name = "Case Elasticsearch archive"
        verbose_name_plural = "Case Elasticsearch archives"

    def __str__(self) -> str:
        return f"ES archive org={self.organization_id} snap={self.snapshot_name}"


class OrganizationFalconIntegration(models.Model):
    """CrowdStrike Falcon API client credentials scoped to a single Organization."""

    organization = models.OneToOneField(
        Organization,
        on_delete=models.CASCADE,
        related_name="falcon_integration",
    )
    api_region = models.CharField(
        max_length=32,
        choices=FALCON_REGION_CHOICES,
        default=FALCON_REGION_US_1,
        help_text="Falcon cloud region code (us-1, us-2, eu-1, us-gov-1, us-gov-2, custom).",
    )
    api_base_url = models.URLField(max_length=512)
    client_id = models.CharField(max_length=255)
    client_secret_encrypted = models.TextField()
    connected_at = models.DateTimeField(null=True, blank=True)
    last_sync_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True)
    capabilities_snapshot = models.JSONField(null=True, blank=True)
    capabilities_probed_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Organization Falcon integration"
        verbose_name_plural = "Organization Falcon integrations"

    def __str__(self):
        return f"Falcon integration for organization {self.organization_id}"


class OrganizationSentinelOneIntegration(models.Model):
    """SentinelOne console API token scoped to one Organization and one site."""

    organization = models.OneToOneField(
        Organization,
        on_delete=models.CASCADE,
        related_name="sentinelone_integration",
    )
    selection = models.CharField(
        max_length=32,
        choices=SENTINELONE_SELECTION_CHOICES,
        default=SENTINELONE_SELECTION_CONSOLE_URL,
        help_text="console_url (recognized host) or custom (advanced).",
    )
    console_url = models.URLField(
        max_length=512,
        help_text="Normalized https origin for the SentinelOne console.",
    )
    site_id = models.CharField(max_length=64)
    site_name = models.CharField(max_length=255, blank=True)
    api_token_encrypted = models.TextField()
    token_created_at = models.DateTimeField(null=True, blank=True)
    token_expires_at = models.DateTimeField(null=True, blank=True)
    connected_at = models.DateTimeField(null=True, blank=True)
    last_sync_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True)
    capabilities_snapshot = models.JSONField(null=True, blank=True)
    capabilities_probed_at = models.DateTimeField(null=True, blank=True)
    activities_high_water_mark = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Max activity createdAt imported; next Activities sync uses createdAt__gte from this.",
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Organization SentinelOne integration"
        verbose_name_plural = "Organization SentinelOne integrations"

    def __str__(self):
        return f"SentinelOne integration for organization {self.organization_id}"


# Default Velociraptor size caps (AC 31a). Values are whole GiB at the API.
VELOCIRAPTOR_GIB = 1024**3
VELOCIRAPTOR_DEFAULT_MAX_FILE_BYTES = 4 * VELOCIRAPTOR_GIB
VELOCIRAPTOR_DEFAULT_MAX_COLLECTION_BYTES = 20 * VELOCIRAPTOR_GIB
VELOCIRAPTOR_MAX_COLLECTION_GIB = 1024

DELETE_KEEPS_EVIDENCE_MESSAGE = (
    "Deleting this connection removes only the Velociraptor credentials and "
    "settings. Evidence is kept: imported agents, alerts, collections, files, "
    "and parse results stay with the case and remain viewable and downloadable."
)


class OrganizationVelociraptorIntegration(models.Model):
    """Velociraptor API client config (encrypted YAML) scoped to one Organization."""

    organization = models.OneToOneField(
        Organization,
        on_delete=models.CASCADE,
        related_name="velociraptor_integration",
    )
    server_address = models.CharField(
        max_length=255,
        help_text="Host or IP dialed for the Velociraptor API (form value, not YAML).",
    )
    api_port = models.PositiveIntegerField(
        default=8001,
        help_text="API port dialed for the Velociraptor API (form value, not YAML).",
    )
    velociraptor_org_id = models.CharField(
        max_length=64,
        blank=True,
        default="",
        help_text="Optional Velociraptor org id; blank means the default org.",
    )
    api_client_name = models.CharField(max_length=255, blank=True, default="")
    api_client_yaml_encrypted = models.TextField(
        help_text="Fernet ciphertext of the full api_client.yaml (never returned)."
    )
    client_cert_not_after = models.DateTimeField(null=True, blank=True)
    max_file_bytes = models.BigIntegerField(default=VELOCIRAPTOR_DEFAULT_MAX_FILE_BYTES)
    max_collection_bytes = models.BigIntegerField(default=VELOCIRAPTOR_DEFAULT_MAX_COLLECTION_BYTES)
    connected_at = models.DateTimeField(null=True, blank=True)
    last_sync_at = models.DateTimeField(null=True, blank=True)
    last_alerts_sync_at = models.DateTimeField(null=True, blank=True)
    alerts_high_water_mark = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Newest alert timestamp successfully imported; incremental pulls overlap before this.",
    )
    last_error = models.TextField(blank=True)
    retries_paused = models.BooleanField(
        default=False,
        help_text=(
            "True after permanent failures (expired cert, permission denied) "
            "until the user fixes credentials or verifies successfully."
        ),
    )
    capabilities_snapshot = models.JSONField(null=True, blank=True)
    capabilities_probed_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Organization Velociraptor integration"
        verbose_name_plural = "Organization Velociraptor integrations"

    def __str__(self):
        return f"Velociraptor integration for organization {self.organization_id}"


class VelociraptorIntegrationAudit(models.Model):
    """Audit row for Velociraptor connect/replace/delete/limits/sync/import (AC 13)."""

    ACTION_CONNECT = "connect"
    ACTION_REPLACE = "replace"
    ACTION_DELETE = "delete"
    ACTION_LIMIT_CHANGE = "limit_change"
    ACTION_MANUAL_SYNC = "manual_sync"
    ACTION_ALERT_IMPORT = "alert_import"
    ACTION_COLLECTION_IMPORT = "collection_import"
    ACTION_CHOICES = [
        (ACTION_CONNECT, "Connect"),
        (ACTION_REPLACE, "Replace"),
        (ACTION_DELETE, "Delete"),
        (ACTION_LIMIT_CHANGE, "Limit change"),
        (ACTION_MANUAL_SYNC, "Manual sync"),
        (ACTION_ALERT_IMPORT, "Alert import"),
        (ACTION_COLLECTION_IMPORT, "Collection import"),
    ]

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="velociraptor_integration_audits",
    )
    actor = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="velociraptor_integration_audits",
    )
    action = models.CharField(max_length=32, choices=ACTION_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)
    client_id = models.CharField(max_length=128, blank=True, default="")
    flow_id = models.CharField(max_length=128, blank=True, default="")
    # Non-secret details only (old/new limits, server address, etc.).
    details = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Velociraptor integration audit"
        verbose_name_plural = "Velociraptor integration audits"

    def __str__(self):
        return f"VelociraptorAudit({self.action}, org={self.organization_id})"


class VelociraptorAlert(models.Model):
    """Imported Velociraptor alert row (ticket E / ACs 26–27). Kept after connection delete."""

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="velociraptor_alerts",
    )
    system = models.ForeignKey(
        "System",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="velociraptor_alerts",
    )
    client_id = models.CharField(max_length=128, blank=True, default="")
    name = models.CharField(max_length=512)
    alert_timestamp = models.DateTimeField(db_index=True)
    artifact = models.CharField(max_length=512, blank=True, default="")
    flow_id = models.CharField(max_length=128, blank=True, default="")
    event_data = models.JSONField(default=dict, blank=True)
    event_data_truncated = models.BooleanField(default=False)
    actioned = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-alert_timestamp", "-id"]
        verbose_name = "Velociraptor alert"
        verbose_name_plural = "Velociraptor alerts"
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "client_id", "name", "alert_timestamp", "flow_id"],
                name="uniq_velociraptor_alert_dedupe",
            )
        ]

    def __str__(self):
        return f"VelociraptorAlert({self.name}, org={self.organization_id})"


class OrganizationStorageBackend(models.Model):
    """Cloud object storage for forensic collections, scoped to one organization."""

    PROVIDER_AWS_S3 = "aws_s3"
    PROVIDER_AZURE_BLOB = "azure_blob"
    PROVIDER_GCP_GCS = "gcp_gcs"
    PROVIDER_ORACLE_OSS = "oracle_oss"

    PROVIDER_CHOICES = [
        (PROVIDER_AWS_S3, "AWS S3"),
        (PROVIDER_AZURE_BLOB, "Azure Blob Storage"),
        (PROVIDER_GCP_GCS, "Google Cloud Storage"),
        (PROVIDER_ORACLE_OSS, "Oracle Object Storage"),
    ]

    organization = models.OneToOneField(
        Organization,
        on_delete=models.CASCADE,
        related_name="storage_backend",
    )
    provider = models.CharField(max_length=32, choices=PROVIDER_CHOICES)
    config = models.JSONField(default=dict, blank=True)
    credentials_encrypted = models.TextField()
    verified_at = models.DateTimeField(null=True, blank=True)
    last_test_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Organization storage backend"
        verbose_name_plural = "Organization storage backends"

    def __str__(self):
        return f"Storage ({self.provider}) for organization {self.organization_id}"


class OrganizationIntakeBucket(models.Model):
    """Read-only client cloud bucket for collection intake (issue #481)."""

    PROVIDER_AWS_S3 = OrganizationStorageBackend.PROVIDER_AWS_S3
    PROVIDER_AZURE_BLOB = OrganizationStorageBackend.PROVIDER_AZURE_BLOB
    PROVIDER_GCP_GCS = OrganizationStorageBackend.PROVIDER_GCP_GCS
    PROVIDER_ORACLE_OSS = OrganizationStorageBackend.PROVIDER_ORACLE_OSS

    PROVIDER_CHOICES = [
        (PROVIDER_AWS_S3, "AWS S3"),
        (PROVIDER_AZURE_BLOB, "Azure Blob Storage"),
        (PROVIDER_GCP_GCS, "Google Cloud Storage"),
        (PROVIDER_ORACLE_OSS, "Oracle Object Storage"),
    ]

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="intake_buckets",
    )
    name = models.CharField(max_length=128, blank=True)
    provider = models.CharField(max_length=32, choices=PROVIDER_CHOICES)
    config = models.JSONField(default=dict, blank=True)
    credentials_encrypted = models.TextField()
    verified_at = models.DateTimeField(null=True, blank=True)
    last_test_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at", "-id"]
        verbose_name = "Organization intake bucket"
        verbose_name_plural = "Organization intake buckets"

    def __str__(self):
        return f"IntakeBucket({self.id}, org={self.organization_id}, provider={self.provider})"


class OrganizationCloudBucket(models.Model):
    """Unified org cloud bucket for evidence storage, intake import, or both."""

    PROVIDER_AWS_S3 = OrganizationStorageBackend.PROVIDER_AWS_S3
    PROVIDER_AZURE_BLOB = OrganizationStorageBackend.PROVIDER_AZURE_BLOB
    PROVIDER_GCP_GCS = OrganizationStorageBackend.PROVIDER_GCP_GCS
    PROVIDER_ORACLE_OSS = OrganizationStorageBackend.PROVIDER_ORACLE_OSS

    PROVIDER_CHOICES = OrganizationStorageBackend.PROVIDER_CHOICES

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="cloud_buckets",
    )
    name = models.CharField(max_length=128, blank=True)
    provider = models.CharField(max_length=32, choices=PROVIDER_CHOICES)
    config = models.JSONField(default=dict, blank=True)
    credentials_encrypted = models.TextField()
    allow_storage = models.BooleanField(
        default=False,
        help_text="When true, collections may be written to this bucket (verified write credentials).",
    )
    allow_intake = models.BooleanField(
        default=False,
        help_text="When true, Acquire may import from this bucket (read-only code path).",
    )
    is_active_storage = models.BooleanField(
        default=False,
        help_text="When true among storage-capable buckets, new collections use this destination.",
    )
    verified_at = models.DateTimeField(null=True, blank=True)
    last_test_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at", "-id"]
        verbose_name = "Organization cloud bucket"
        verbose_name_plural = "Organization cloud buckets"
        constraints = [
            models.CheckConstraint(
                check=Q(allow_storage=True) | Q(allow_intake=True),
                name="cloud_bucket_has_role",
            ),
            models.UniqueConstraint(
                fields=["organization"],
                condition=Q(is_active_storage=True),
                name="uniq_active_storage_cloud_bucket_per_org",
            ),
        ]

    def __str__(self):
        return (
            f"CloudBucket({self.id}, org={self.organization_id}, "
            f"provider={self.provider}, storage={self.allow_storage}, intake={self.allow_intake})"
        )


class IntakePull(models.Model):
    """One cloud-bucket intake pull into a single System (issue #481)."""

    STATUS_QUEUED = "queued"
    STATUS_RUNNING = "running"
    STATUS_COMPLETE = "complete"
    STATUS_FAILED = "failed"
    STATUS_IDEMPOTENT = "idempotent"
    STATUS_CHOICES = [
        (STATUS_QUEUED, "Queued"),
        (STATUS_RUNNING, "Running"),
        (STATUS_COMPLETE, "Complete"),
        (STATUS_FAILED, "Failed"),
        (STATUS_IDEMPOTENT, "Idempotent"),
    ]

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="intake_pulls",
    )
    system = models.ForeignKey(
        "System",
        on_delete=models.CASCADE,
        related_name="intake_pulls",
    )
    cloud_bucket = models.ForeignKey(
        OrganizationCloudBucket,
        on_delete=models.CASCADE,
        related_name="pulls",
    )
    initiated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="intake_pulls",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_QUEUED)
    manifest_sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    object_key = models.CharField(max_length=1024, blank=True, db_index=True)
    object_etag = models.CharField(max_length=128, blank=True)
    object_sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    defer_parsing = models.BooleanField(default=False)
    celery_task_id = models.CharField(max_length=255, blank=True)
    summary = models.JSONField(default=dict, blank=True)
    error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["cloud_bucket", "object_key", "status"],
                name="idx_intake_pull_bucket_key",
            ),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["system", "cloud_bucket", "manifest_sha256"],
                condition=~Q(manifest_sha256=""),
                name="uniq_intake_pull_manifest_per_system_bucket",
            )
        ]

    def __str__(self):
        return f"IntakePull({self.id}, system={self.system_id}, status={self.status})"


BEC_CONNECTION_STATUS_CHOICES = [
    ("not_connected", "Not connected"),
    ("awaiting_admin", "Awaiting admin"),
    ("connected", "Connected"),
    ("partially_connected", "Partially connected"),
    ("revoked", "Revoked by client"),
    ("disconnected", "Disconnected"),
]


class OrganizationMicrosoft365BecIntegration(models.Model):
    """Read-only Microsoft 365 BEC evidence connector for one organization."""

    organization = models.OneToOneField(
        Organization,
        on_delete=models.CASCADE,
        related_name="microsoft365_bec_integration",
    )
    cloud_region = models.CharField(
        max_length=32,
        choices=M365_CLOUD_CHOICES,
        default=M365_CLOUD_COMMERCIAL,
    )
    custom_login_url = models.URLField(max_length=512, blank=True, default="")
    custom_graph_url = models.URLField(max_length=512, blank=True, default="")
    custom_manage_url = models.URLField(max_length=512, blank=True, default="")
    tenant_id = models.CharField(max_length=64, blank=True, db_index=True)
    consent_status = models.CharField(max_length=32, default="not_connected")
    consent_at = models.DateTimeField(null=True, blank=True)
    admin_consent_state = models.CharField(max_length=128, blank=True)
    connection_status = models.CharField(
        max_length=32,
        choices=BEC_CONNECTION_STATUS_CHOICES,
        default="not_connected",
    )
    source_gaps = models.JSONField(default=dict, blank=True)
    collection_cursors = models.JSONField(default=dict, blank=True)
    connected_at = models.DateTimeField(null=True, blank=True)
    last_connection_test_at = models.DateTimeField(null=True, blank=True)
    last_collection_at = models.DateTimeField(null=True, blank=True)
    scheduled_collection_enabled = models.BooleanField(default=True)
    last_error = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Organization Microsoft 365 BEC integration"
        verbose_name_plural = "Organization Microsoft 365 BEC integrations"


class OrganizationGoogleWorkspaceBecIntegration(models.Model):
    """Read-only Google Workspace BEC evidence connector for one organization."""

    organization = models.OneToOneField(
        Organization,
        on_delete=models.CASCADE,
        related_name="google_workspace_bec_integration",
    )
    primary_domain = models.CharField(max_length=255, blank=True)
    customer_id = models.CharField(max_length=64, blank=True)
    impersonate_admin = models.EmailField(blank=True)
    service_account_client_id = models.CharField(
        max_length=64,
        blank=True,
        help_text="Find Evil service account numeric client ID shown to client admins.",
    )
    authorization_status = models.CharField(max_length=32, default="not_connected")
    connection_status = models.CharField(
        max_length=32,
        choices=BEC_CONNECTION_STATUS_CHOICES,
        default="not_connected",
    )
    source_gaps = models.JSONField(default=dict, blank=True)
    collection_cursors = models.JSONField(default=dict, blank=True)
    connected_at = models.DateTimeField(null=True, blank=True)
    last_connection_test_at = models.DateTimeField(null=True, blank=True)
    last_collection_at = models.DateTimeField(null=True, blank=True)
    scheduled_collection_enabled = models.BooleanField(default=True)
    last_error = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Organization Google Workspace BEC integration"
        verbose_name_plural = "Organization Google Workspace BEC integrations"


class BecEvidenceBatch(models.Model):
    """Immutable preserved batch of raw BEC API records for one organization."""

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="bec_evidence_batches",
    )
    provider = models.CharField(max_length=32, db_index=True)
    source_id = models.CharField(max_length=64, db_index=True)
    window_start = models.DateTimeField(null=True, blank=True)
    window_end = models.DateTimeField(null=True, blank=True)
    collected_at = models.DateTimeField(db_index=True)
    payload_sha256 = models.CharField(max_length=64, db_index=True)
    record_count = models.PositiveIntegerField(default=0)
    payload = models.JSONField()
    api_endpoint = models.CharField(max_length=512, blank=True)
    tenant_or_customer_id = models.CharField(max_length=128, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-collected_at"]
        indexes = [
            models.Index(fields=["organization", "provider", "source_id"]),
        ]


class OrganizationVirusTotalIntegration(models.Model):
    """VirusTotal OSINT API key scoped to a single Organization."""

    organization = models.OneToOneField(
        Organization,
        on_delete=models.CASCADE,
        related_name="virustotal_integration",
    )
    api_base_url = models.URLField(max_length=512, default="https://www.virustotal.com/api/v3")
    api_key_encrypted = models.TextField()
    connected_at = models.DateTimeField(null=True, blank=True)
    verified_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True)
    enabled = models.BooleanField(
        default=False,
        help_text="When False, unified OSINT enrichment will not call VirusTotal.",
    )
    auto_enrich = models.BooleanField(
        default=False,
        help_text="When True, background flows may enrich without an explicit request.",
    )
    rate_limited_until = models.DateTimeField(null=True, blank=True)
    quota_remaining = models.IntegerField(null=True, blank=True)
    quota_reset_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Organization VirusTotal integration"
        verbose_name_plural = "Organization VirusTotal integrations"

    def __str__(self):
        return f"VirusTotal integration for organization {self.organization_id}"


class OrganizationOsintIntegration(models.Model):
    """Generic BYO-key OSINT provider credentials (one row per org per provider_id)."""

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="osint_integrations",
    )
    provider_id = models.CharField(max_length=64, db_index=True)
    api_base_url = models.URLField(max_length=512, blank=True, default="")
    api_key_encrypted = models.TextField()
    enabled = models.BooleanField(default=False)
    auto_enrich = models.BooleanField(default=False)
    connected_at = models.DateTimeField(null=True, blank=True)
    verified_at = models.DateTimeField(null=True, blank=True)
    last_test_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True)
    quota_remaining = models.IntegerField(null=True, blank=True)
    quota_reset_at = models.DateTimeField(null=True, blank=True)
    rate_limited_until = models.DateTimeField(null=True, blank=True)
    provider_settings = models.JSONField(
        default=dict,
        blank=True,
        help_text="Provider-specific non-secret state (e.g. GreyNoise API tier).",
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Organization OSINT integration"
        verbose_name_plural = "Organization OSINT integrations"
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "provider_id"],
                name="uniq_org_osint_provider",
            )
        ]

    def __str__(self):
        return f"OSINT {self.provider_id} for organization {self.organization_id}"


class OsintEnrichmentCache(models.Model):
    """Org-scoped IOC enrichment cache (negative results included)."""

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="osint_enrichment_cache",
    )
    provider_id = models.CharField(max_length=64, db_index=True)
    ioc_type = models.CharField(max_length=16, db_index=True)
    normalized_value = models.CharField(max_length=2048)
    tags = models.JSONField(default=list, blank=True)
    summary = models.TextField(blank=True)
    payload = models.JSONField(default=dict, blank=True)
    raw_status = models.CharField(max_length=32, default="ok")
    fetched_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True, db_index=True)
    in_flight_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "OSINT enrichment cache entry"
        verbose_name_plural = "OSINT enrichment cache entries"
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "provider_id", "ioc_type", "normalized_value"],
                name="uniq_osint_cache_key",
            )
        ]
        indexes = [
            models.Index(
                fields=["organization", "provider_id", "ioc_type", "normalized_value"],
                name="osint_cache_lookup_idx",
            ),
        ]

    def __str__(self):
        return (
            f"OSINT cache org={self.organization_id} {self.provider_id} "
            f"{self.ioc_type}={self.normalized_value[:32]}"
        )


class OsintIpinfoLiteMmdb(models.Model):
    """Platform metadata for the deployed IPinfo Lite MMDB snapshot (singleton row)."""

    SOURCE_BUNDLED = "bundled"
    SOURCE_UPLOAD = "upload"
    SOURCE_MIRROR = "mirror"
    SOURCE_IPINFO = "ipinfo"

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    file_path = models.CharField(max_length=1024, blank=True, default="")
    sha256_hex = models.CharField(max_length=64, blank=True, default="")
    dataset_date = models.DateField(null=True, blank=True)
    source = models.CharField(max_length=32, blank=True, default="")
    installed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "IPinfo Lite MMDB deployment"
        verbose_name_plural = "IPinfo Lite MMDB deployments"

    def __str__(self):
        return f"IPinfo Lite MMDB ({self.source or 'unknown'})"


class OrganizationIdentity(models.Model):
    """Evidence-derived Windows identity roster row (SID-first) per organization."""

    ACCOUNT_TYPE_LOCAL = "local"
    ACCOUNT_TYPE_DOMAIN = "domain"
    ACCOUNT_TYPE_MACHINE = "machine"
    ACCOUNT_TYPE_UNKNOWN = "unknown"
    ACCOUNT_TYPE_CHOICES = [
        (ACCOUNT_TYPE_LOCAL, "Local"),
        (ACCOUNT_TYPE_DOMAIN, "Domain"),
        (ACCOUNT_TYPE_MACHINE, "Machine"),
        (ACCOUNT_TYPE_UNKNOWN, "Unknown"),
    ]

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="organization_identities"
    )
    display_name = models.CharField(max_length=255)
    sid = models.CharField(max_length=255, null=True, blank=True, db_index=True)
    account_type = models.CharField(
        max_length=16,
        choices=ACCOUNT_TYPE_CHOICES,
        default=ACCOUNT_TYPE_UNKNOWN,
    )
    first_seen = models.DateTimeField(null=True, blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    system_names = models.JSONField(default=list, blank=True)  # list of system_name values
    artifact_sources = models.JSONField(
        default=list, blank=True
    )  # e.g. ["evtx", "registry_profilelist", "ual"]
    username_variants = models.JSONField(
        default=list,
        blank=True,
        help_text="Raw actor.user.name / UsernameHint values merged into this identity.",
    )
    profile_paths = models.JSONField(default=list, blank=True)
    observed_groups = models.JSONField(default=list, blank=True)
    observed_privileges = models.JSONField(default=list, blank=True)
    rdp_destinations = models.JSONField(default=list, blank=True)
    is_machine_account = models.BooleanField(
        default=False,
        help_text="True when display_name ends with $ (Windows/AD computer account).",
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "display_name"],
                name="unique_organization_display_name",
            ),
            models.UniqueConstraint(
                fields=["organization", "sid"],
                name="unique_organization_sid",
                condition=models.Q(sid__isnull=False),
            ),
        ]

    def __str__(self):
        return f"{self.display_name} (organization: {self.organization.name})"


# Temporary alias during Users → Identity transition.
OrganizationUser = OrganizationIdentity


class System(models.Model):
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="systems")
    name = models.CharField(max_length=200)
    os = models.CharField(
        max_length=100,
        choices=[("Windows", "Windows"), ("Linux", "Linux"), ("macOS", "macOS")],
        default="Windows",
    )
    ip_address = models.GenericIPAddressField(
        null=True, blank=True
    )  # Keep for backward compatibility
    assigned_analyst = models.CharField(max_length=200, blank=True)
    status = models.CharField(max_length=50, default="Pending")
    processing_progress = models.IntegerField(default=0)
    ingest_progress = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    folder_path = models.CharField(max_length=255, blank=True)
    es_system_name = models.CharField(
        max_length=255,
        blank=True,
        default="",
        help_text="Canonical Elasticsearch system_name locked when parsing begins.",
    )

    # NEW FIELDS for system information enrichment
    ip_addresses = models.JSONField(default=list, blank=True)  # Array of IP addresses
    network_interfaces = models.JSONField(
        default=list, blank=True
    )  # Array of network interface objects
    os_version = models.CharField(max_length=100, blank=True)  # e.g., "10.0.19045.3803"
    os_display_name = models.CharField(max_length=200, blank=True)  # e.g., "Windows 10 Pro"
    hostname = models.CharField(max_length=255, blank=True)  # Current hostname from system
    hostname_history = models.JSONField(
        default=list, blank=True
    )  # [{"hostname": "OLD-NAME", "date": "2024-01-15", "source": "registry"}]
    domain = models.CharField(
        max_length=255, blank=True
    )  # Primary domain for backward compatibility
    domain_info = models.JSONField(default=dict, blank=True)  # Comprehensive domain information
    system_info_extracted = models.BooleanField(default=False)  # Track if info was parsed
    system_info_source = models.CharField(
        max_length=50, blank=True
    )  # 'registry', 'edr_api', 'manual'
    system_metadata = models.JSONField(
        default=dict, blank=True
    )  # Flexible storage for additional info
    vpn_config = models.JSONField(
        default=dict, blank=True
    )  # RasMan Parameters (logging, medias, etc.)
    network_profiles = models.JSONField(
        default=list, blank=True
    )  # NetworkList Profiles (VPN, wired, wireless)

    # Network entity discovery fields
    discovered_network_entities = models.JSONField(
        default=list, blank=True
    )  # Array of discovered network entities
    is_domain_controller = models.BooleanField(default=False)  # Fast query field for DCs
    system_type = models.CharField(
        max_length=20,
        choices=[
            ("workstation", "Workstation"),
            ("server", "Server"),
            ("domain_controller", "Domain Controller"),
            ("unknown", "Unknown"),
        ],
        default="unknown",
    )

    def __str__(self):
        return f"{self.name} - {self.organization.name}"

    def get_system_folder(self):
        return os.path.join(self.organization.get_organization_folder(), self.folder_path)


class AcquisitionJob(models.Model):
    """One acquisition wizard run on a single system."""

    SOURCE_EDR = "edr"
    SOURCE_OFFLINE = "offline"
    SOURCE_CLOUD_INTAKE = "cloud_intake"
    SOURCE_CHOICES = [
        (SOURCE_EDR, "EDR"),
        (SOURCE_OFFLINE, "Offline"),
        (SOURCE_CLOUD_INTAKE, "Cloud intake"),
    ]

    STATUS_QUEUED = "queued"
    STATUS_RUNNING = "running"
    STATUS_COMPLETE = "complete"
    STATUS_PARTIAL = "partial"
    STATUS_FAILED = "failed"
    STATUS_CANCELLED = "cancelled"
    STATUS_CHOICES = [
        (STATUS_QUEUED, "Queued"),
        (STATUS_RUNNING, "Running"),
        (STATUS_COMPLETE, "Complete"),
        (STATUS_PARTIAL, "Partial"),
        (STATUS_FAILED, "Failed"),
        (STATUS_CANCELLED, "Cancelled"),
    ]

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="acquisition_jobs"
    )
    system = models.ForeignKey(System, on_delete=models.CASCADE, related_name="acquisition_jobs")
    initiated_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="acquisition_jobs"
    )
    PROVIDER_FALCON = "falcon"
    PROVIDER_VELOCIRAPTOR = "velociraptor"
    PROVIDER_SENTINELONE = "sentinelone"
    PROVIDER_FORTIEDR = "fortiedr"
    PROVIDER_OFFLINE = "offline"
    PROVIDER_CHOICES = [
        (PROVIDER_FALCON, "Falcon"),
        (PROVIDER_VELOCIRAPTOR, "Velociraptor"),
        (PROVIDER_SENTINELONE, "SentinelOne"),
        (PROVIDER_FORTIEDR, "FortiEDR"),
        (PROVIDER_OFFLINE, "Offline"),
    ]

    TRIGGER_MANUAL = "manual"
    TRIGGER_AUTO = "auto"
    TRIGGER_AGENT_APPROVED = "agent_approved"
    TRIGGER_CHOICES = [
        (TRIGGER_MANUAL, "Manual"),
        (TRIGGER_AUTO, "Auto"),
        (TRIGGER_AGENT_APPROVED, "Agent approved"),
    ]

    source = models.CharField(max_length=16, choices=SOURCE_CHOICES, default=SOURCE_EDR)
    provider = models.CharField(
        max_length=32,
        choices=PROVIDER_CHOICES,
        blank=True,
        default="",
        help_text="Acquisition source provider (falcon, velociraptor, …).",
    )
    provenance_server = models.CharField(max_length=255, blank=True, default="")
    provenance_client_id = models.CharField(max_length=128, blank=True, default="")
    provenance_flow_id = models.CharField(max_length=128, blank=True, default="")
    provenance_artifacts = models.JSONField(default=list, blank=True)
    provenance_collected_at = models.DateTimeField(null=True, blank=True)
    profile_id = models.CharField(max_length=64, blank=True)
    trigger = models.CharField(
        max_length=32,
        choices=TRIGGER_CHOICES,
        default=TRIGGER_MANUAL,
        help_text="How this collection was started (manual, auto-collect, or agent-approved).",
    )
    plan = models.JSONField(
        default=dict,
        blank=True,
        help_text="Sanitized collection plan snapshot (no secrets).",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_QUEUED)
    celery_task_id = models.CharField(max_length=255, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    summary = models.JSONField(default=dict, blank=True)
    error = models.TextField(blank=True)
    storage_folder = models.CharField(
        max_length=255,
        blank=True,
        help_text="Subfolder under acquisitions/{edr}/ in org cloud storage for this job run.",
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"AcquisitionJob({self.id}, system={self.system_id}, status={self.status})"


class CollectionAuditEvent(models.Model):
    """EDR-agnostic audit trail for collection actions (secrets stripped before persist)."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="collection_audit_events"
    )
    system = models.ForeignKey(
        System,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="collection_audit_events",
    )
    acquisition_job = models.ForeignKey(
        AcquisitionJob,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_events",
    )
    event_type = models.CharField(max_length=64)
    provider = models.CharField(max_length=32, blank=True, default="")
    actor_user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="collection_audit_events",
    )
    actor_label = models.CharField(max_length=64, blank=True, default="")
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["organization", "created_at"]),
            models.Index(fields=["system", "created_at"]),
        ]

    def __str__(self):
        return f"CollectionAuditEvent({self.event_type}, org={self.organization_id})"


class CollectionProfile(models.Model):
    """Organization-scoped custom acquisition profile (built-ins stay in YAML)."""

    OS_WINDOWS = "windows"
    OS_MACOS = "macos"
    OS_CHOICES = [
        (OS_WINDOWS, "Windows"),
        (OS_MACOS, "macOS"),
    ]

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="collection_profiles"
    )
    name = models.CharField(max_length=128)
    description = models.TextField(blank=True, default="")
    os = models.CharField(max_length=16, choices=OS_CHOICES)
    artifact_ids = models.JSONField(default=list, blank=True)
    custom_paths = models.JSONField(default=list, blank=True)
    archived = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="collection_profiles_created",
    )
    updated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="collection_profiles_updated",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "id"]
        indexes = [
            models.Index(fields=["organization", "os", "archived"]),
        ]
        constraints = [
            models.UniqueConstraint(
                "organization",
                "os",
                Lower("name"),
                condition=models.Q(archived=False),
                name="uniq_active_collection_profile_name_ci",
            ),
        ]

    def __str__(self) -> str:
        return f"CollectionProfile({self.id}, org={self.organization_id}, name={self.name!r})"

    @property
    def public_id(self) -> str:
        return f"custom:{self.id}"


class AcquisitionArtifact(models.Model):
    """One artifact within an acquisition job (profile path or manual path)."""

    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"
    STATUS_SKIPPED = "skipped"
    STATUS_CHOICES = [
        (STATUS_PENDING, "Pending"),
        (STATUS_RUNNING, "Running"),
        (STATUS_SUCCESS, "Success"),
        (STATUS_FAILED, "Failed"),
        (STATUS_SKIPPED, "Skipped"),
    ]

    job = models.ForeignKey(AcquisitionJob, on_delete=models.CASCADE, related_name="artifacts")
    label = models.CharField(max_length=255)
    remote_path = models.CharField(max_length=1024)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING)
    error = models.TextField(blank=True)
    system_acquisition = models.OneToOneField(
        "SystemAcquisition",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="artifact",
    )
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["id"]

    def __str__(self):
        return f"{self.label} ({self.status})"


class SystemAcquisition(models.Model):
    """Falcon RTR / Velociraptor acquisition metadata and optional cloud object location."""

    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = [
        (STATUS_SUCCESS, "Success"),
        (STATUS_FAILED, "Failed"),
    ]

    STORAGE_PROVIDER_PLATFORM = "platform"
    STORAGE_PROVIDER_CUSTOMER = "customer"
    STORAGE_PROVIDER_CHOICES = [
        (STORAGE_PROVIDER_PLATFORM, "Platform"),
        (STORAGE_PROVIDER_CUSTOMER, "Customer"),
    ]

    system = models.ForeignKey(System, on_delete=models.CASCADE, related_name="acquisitions")
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)
    job = models.ForeignKey(
        AcquisitionJob,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="acquisitions",
    )
    initiated_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="system_acquisitions"
    )
    remote_path = models.CharField(max_length=1024)
    local_filename = models.CharField(max_length=255, blank=True)
    local_path = models.CharField(max_length=1024, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    size_bytes = models.BigIntegerField(default=0)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_SUCCESS)
    error = models.TextField(blank=True)
    cloud_object_key = models.CharField(max_length=1024, blank=True)
    cloud_uploaded_at = models.DateTimeField(null=True, blank=True)
    cloud_upload_error = models.TextField(blank=True)
    storage_provider = models.CharField(
        max_length=16,
        choices=STORAGE_PROVIDER_CHOICES,
        blank=True,
        default="",
        help_text="Recorded bucket kind at upload time (platform or customer).",
    )
    storage_bucket = models.CharField(
        max_length=255,
        blank=True,
        default="",
        help_text="Recorded bucket name at upload time; later downloads use this, not today's resolver.",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.local_filename} ({self.system_id})"

    @property
    def cloud_uploaded(self) -> bool:
        return bool(self.cloud_object_key and self.cloud_uploaded_at)


class VelociraptorImportedFile(models.Model):
    """Idempotency row for a Velociraptor collection upload (org, client, flow, path).

    Not tied to OrganizationVelociraptorIntegration: deleting the connection
    must keep imported evidence (AC 14, 33).
    """

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="velociraptor_imported_files",
    )
    client_id = models.CharField(max_length=128)
    flow_id = models.CharField(max_length=128)
    normalized_path = models.CharField(max_length=1024)
    sha256 = models.CharField(max_length=64, blank=True, default="")
    size_bytes = models.BigIntegerField(default=0)
    uploaded = models.BooleanField(default=False)
    part_path = models.CharField(max_length=1024, blank=True, default="")
    system_acquisition = models.ForeignKey(
        "SystemAcquisition",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="velociraptor_imports",
    )
    job = models.ForeignKey(
        AcquisitionJob,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="velociraptor_imported_files",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=("organization", "client_id", "flow_id", "normalized_path"),
                name="uniq_velociraptor_imported_file",
            )
        ]
        verbose_name = "Velociraptor imported file"
        verbose_name_plural = "Velociraptor imported files"

    def __str__(self):
        return f"VRImport({self.flow_id}, {self.normalized_path})"


class CompressedFile(models.Model):
    STORAGE_PROVIDER_PLATFORM = "platform"
    STORAGE_PROVIDER_CUSTOMER = "customer"
    STORAGE_PROVIDER_CHOICES = [
        (STORAGE_PROVIDER_PLATFORM, "Platform"),
        (STORAGE_PROVIDER_CUSTOMER, "Customer"),
    ]

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="files")
    system = models.ForeignKey(
        System, on_delete=models.SET_NULL, null=True, blank=True, related_name="files"
    )
    uploaded_at = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=20, default="Pending")
    extracted_file_count = models.IntegerField(default=0)
    cloud_object_key = models.CharField(max_length=1024, blank=True)
    size_bytes = models.BigIntegerField(default=0)
    md5 = models.CharField(max_length=32, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    storage_provider = models.CharField(
        max_length=16,
        choices=STORAGE_PROVIDER_CHOICES,
        blank=True,
    )

    def get_upload_path(self, filename):
        # Use the same folder structure as the system
        return os.path.join(
            self.system.organization.folder_path,
            self.system.folder_path,
            "compressed_files",
            filename,
        )

    file = models.FileField(upload_to=get_upload_path, blank=True)

    def get_extraction_path(self):
        # Use the same folder structure as the system
        return os.path.join(
            settings.MEDIA_ROOT,
            self.system.organization.folder_path,
            self.system.folder_path,
            "raw",
        )

    def get_filename(self):
        return os.path.basename(self.file.name)

    def __str__(self):
        return f"{self.file.name} - {self.status}"


import zipfile


def extract_files(compressed_file):
    extraction_path = compressed_file.get_extraction_path()
    os.makedirs(extraction_path, exist_ok=True)

    with zipfile.ZipFile(compressed_file.file.path, "r") as zip_ref:
        zip_ref.extractall(extraction_path)

    # Update the extracted file count
    compressed_file.extracted_file_count = sum(
        [len(files) for r, d, files in os.walk(extraction_path)]
    )
    compressed_file.status = "Extracted"
    compressed_file.save()

    return extraction_path


class FileScanner(models.Model):
    SCAN_TYPE_CHOICES = [
        ("NAME", "File Name"),
        ("HEX", "Hex Signature"),
        ("REGEX", "Regular Expression"),
    ]

    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    scan_type = models.CharField(max_length=5, choices=SCAN_TYPE_CHOICES)
    pattern = models.CharField(max_length=255)
    file_type = models.CharField(max_length=100)
    parser = models.CharField(
        max_length=255,
        blank=True,
        help_text="Path to the parser module (e.g., 'processor.parsers.mft_parser')",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name


class ProcessedFile(models.Model):
    STATUS_CHOICES = [
        ("PENDING", "Pending"),
        ("PARSING", "Parsing"),
        ("COMPLETED", "Completed"),  # parsed
        ("PARTIAL", "Partial"),
        ("FAILED", "Failed"),
        ("UNSUPPORTED", "Unsupported"),
    ]

    system = models.ForeignKey(System, on_delete=models.CASCADE, related_name="processed_files")
    acquisition_job = models.ForeignKey(
        "AcquisitionJob",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="processed_files",
    )
    file_name = models.CharField(max_length=255)
    file_path = models.CharField(max_length=1024)
    file_type = models.CharField(max_length=50)  # mft, registry, evtx, etc.
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="PENDING")
    records_processed = models.IntegerField(default=0)
    error_message = models.TextField(null=True, blank=True)
    error_class = models.CharField(
        max_length=32,
        blank=True,
        default="",
        help_text="Stable class: transient, parse, unsupported, timeout, io, unknown.",
    )
    quarantined = models.BooleanField(
        default=False,
        help_text="Deterministic failures are set aside with a reason (not retried).",
    )
    quarantine_reason = models.TextField(blank=True, default="")
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    parser_name = models.CharField(max_length=100)
    failed_records = models.IntegerField(default=0)
    size_bytes = models.BigIntegerField(null=True, blank=True)
    duration_ms = models.BigIntegerField(null=True, blank=True)
    heartbeat_at = models.DateTimeField(null=True, blank=True)
    parse_generation = models.PositiveIntegerField(default=0)
    parse_attempts = models.PositiveIntegerField(default=0)
    # Signature-first routing metadata (chosen parser, method, confidence, conflicts).
    routing_method = models.CharField(
        max_length=20,
        blank=True,
        default="",
        help_text="How the parser was chosen: signature, name, extension, or none.",
    )
    routing_confidence = models.FloatField(null=True, blank=True)
    detected_type = models.CharField(
        max_length=64,
        blank=True,
        default="",
        help_text="File type from magic bytes when known (regf, evtx, mft, …).",
    )
    routing_decision = models.JSONField(
        null=True,
        blank=True,
        help_text="Full routing decision: parser, method, confidence, conflicts.",
    )

    class Meta:
        ordering = ["-started_at"]

    def __str__(self):
        return f"{self.file_name} ({self.status})"


class DiskImageProvenance(models.Model):
    """Provenance for a ``$MFT`` extracted from a disk image (#512 / Spec v3.1).

    One relation per ``ProcessedFile``. Image-level size/hash fields are
    **interim** until #542 stores the shared container-metadata record owned by
    #533; this row should then link to that record instead of duplicating facts.
    """

    processed_file = models.OneToOneField(
        ProcessedFile,
        on_delete=models.CASCADE,
        related_name="disk_image_provenance",
    )
    image_name = models.CharField(max_length=255)
    # Interim until #542 / #533 container metadata absorbs these facts.
    image_size_bytes = models.BigIntegerField(default=0)
    image_sha256 = models.CharField(
        max_length=64,
        blank=True,
        default="",
        help_text="SHA-256 over piece hashes in order (interim until #542).",
    )
    piece_sha256s = models.JSONField(
        default=list,
        blank=True,
        help_text="SHA-256 of each uploaded piece in order.",
    )
    ewf_stored_hashes = models.JSONField(null=True, blank=True)
    ewf_hashes_verified = models.BooleanField(null=True, blank=True)
    partition_index = models.IntegerField()
    partition_offset = models.BigIntegerField()
    veeam_inner_path = models.CharField(max_length=512, blank=True, default="")
    veeam_disk_stream_sha256 = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name_plural = "disk image provenance"

    def __str__(self):
        return f"{self.image_name} p{self.partition_index} → ProcessedFile {self.processed_file_id}"


class VeeamBackupProvenance(models.Model):
    """Veeam full-backup container provenance for a System (#525 / #506)."""

    system = models.OneToOneField(
        System,
        on_delete=models.CASCADE,
        related_name="veeam_backup_provenance",
    )
    file_name = models.CharField(max_length=255)
    size_bytes = models.BigIntegerField(default=0)
    sha256 = models.CharField(max_length=64)
    format_version = models.IntegerField()
    metadata_checksum_verified = models.BooleanField(default=False)
    machine_name = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name_plural = "Veeam backup provenance"

    def __str__(self):
        return f"Veeam {self.file_name} → System {self.system_id}"


class DiskImageFileListing(models.Model):
    """One disk-image file-listing row (#513 / Spec v3.1).

    Postgres (not Elasticsearch): one row per MFT entry+sequence per partition,
    scoped by Organization and System FKs for tenant isolation and SQL filters.
    Separate from OCSF MFT search documents (one record per timestamp).
    """

    TYPE_FILE = "file"
    TYPE_FOLDER = "folder"
    TYPE_CHOICES = [
        (TYPE_FILE, "File"),
        (TYPE_FOLDER, "Folder"),
    ]

    SOURCE_MFT = "mft"
    SOURCE_DIRECTORY_WALK = "directory_walk"
    SOURCE_CHOICES = [
        (SOURCE_MFT, "MFT"),
        (SOURCE_DIRECTORY_WALK, "Directory walk"),
    ]

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="disk_image_file_listings",
    )
    system = models.ForeignKey(
        System,
        on_delete=models.CASCADE,
        related_name="disk_image_file_listings",
    )
    image_id = models.CharField(max_length=128)
    partition_index = models.IntegerField()
    entry_number = models.BigIntegerField()
    sequence = models.IntegerField()
    full_path = models.CharField(max_length=2048)
    name = models.CharField(max_length=512)
    type = models.CharField(max_length=16, choices=TYPE_CHOICES)
    size = models.BigIntegerField(default=0)
    is_deleted = models.BooleanField(default=False)
    created = models.DateTimeField(null=True, blank=True)
    modified = models.DateTimeField(null=True, blank=True)
    accessed = models.DateTimeField(null=True, blank=True)
    mft_modified = models.DateTimeField(null=True, blank=True)
    source = models.CharField(max_length=32, choices=SOURCE_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "disk image file listing"
        verbose_name_plural = "disk image file listings"
        constraints = [
            models.UniqueConstraint(
                fields=[
                    "system",
                    "image_id",
                    "partition_index",
                    "entry_number",
                    "sequence",
                ],
                name="uniq_disk_image_listing_entry",
            ),
        ]
        indexes = [
            models.Index(
                fields=["system", "partition_index"],
                name="di_listing_sys_part_idx",
            ),
            models.Index(
                fields=["system", "is_deleted"],
                name="di_listing_sys_del_idx",
            ),
            models.Index(
                fields=["system", "full_path"],
                name="di_listing_sys_path_idx",
            ),
            models.Index(
                fields=["system", "name"],
                name="di_listing_sys_name_idx",
            ),
            models.Index(
                fields=["organization", "system"],
                name="di_listing_org_sys_idx",
            ),
        ]

    def __str__(self):
        return f"{self.full_path} (sys={self.system_id} p{self.partition_index})"


class Detection(models.Model):
    RULE_TYPES = [
        ("yara", "YARA"),
        ("sigma", "Sigma"),
        ("suricata", "Suricata"),
    ]

    name = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    type = models.CharField(max_length=10, choices=RULE_TYPES, default="sigma")
    content = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    source_repo = models.URLField(blank=True, null=True)
    source_path = models.CharField(max_length=512, blank=True, null=True)
    is_enabled = models.BooleanField(default=True)
    category = models.CharField(max_length=100, blank=True, null=True)

    def stable_rule_id(self) -> str:
        """Stable rule id from Sigma YAML id or Django pk."""
        from processor.parsers.detection.import_rules import parse_sigma_yaml_id

        parsed = parse_sigma_yaml_id(self.content or "")
        return parsed or str(self.pk)

    def __str__(self):
        return f"{self.name} ({self.type})"


class DetectionGroup(models.Model):
    name = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    detections = models.ManyToManyField(Detection, related_name="groups")
    organization = models.ForeignKey(
        "Organization",
        on_delete=models.CASCADE,
        related_name="detection_groups",
        null=True,
        blank=True,
    )
    autorun_enabled = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)

    def __str__(self):
        return self.name


class DetectionRun(models.Model):
    STATUS_CHOICES = [
        ("queued", "Queued"),
        ("running", "Running"),
        ("completed", "Completed"),
        ("partial", "Partial"),
        ("failed", "Failed"),
        ("skipped", "Skipped"),
    ]

    organization = models.ForeignKey(
        "Organization",
        on_delete=models.CASCADE,
        related_name="detection_runs",
    )
    system = models.ForeignKey(
        "System",
        on_delete=models.CASCADE,
        related_name="detection_runs",
    )
    processed_file = models.ForeignKey(
        "ProcessedFile",
        on_delete=models.CASCADE,
        related_name="detection_runs",
        null=True,
        blank=True,
    )
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="queued")
    rules_total = models.PositiveIntegerField(default=0)
    rules_completed = models.PositiveIntegerField(default=0)
    findings_emitted = models.PositiveIntegerField(default=0)
    error = models.TextField(blank=True, default="")
    idempotency_key = models.CharField(max_length=64, unique=True, db_index=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["organization", "system", "status"]),
        ]

    def __str__(self):
        return f"DetectionRun {self.id} ({self.status})"


class DetectionAutorunLease(models.Model):
    """Serialize system-scoped detection autoruns and coalesce trailing reruns."""

    AUTORUN_KIND_EVTX = "evtx_post_parse"
    AUTORUN_KIND_NON_EVTX = "non_evtx_post_parse"

    organization = models.ForeignKey(
        "Organization",
        on_delete=models.CASCADE,
        related_name="detection_autorun_leases",
    )
    system = models.ForeignKey(
        "System",
        on_delete=models.CASCADE,
        related_name="detection_autorun_leases",
    )
    active_run = models.ForeignKey(
        DetectionRun,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    needs_rerun = models.BooleanField(default=False)
    include_sysmon = models.BooleanField(default=False)
    latest_processed_file = models.ForeignKey(
        "ProcessedFile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    generation = models.PositiveIntegerField(default=0)
    autorun_kind = models.CharField(max_length=32, default=AUTORUN_KIND_EVTX)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "system", "autorun_kind"],
                name="uniq_detection_autorun_lease_org_system_kind",
            )
        ]

    def __str__(self):
        return f"DetectionAutorunLease org={self.organization_id} system={self.system_id}"


class DetectionRepository(models.Model):
    REPO_TYPES = [
        ("sigma", "SigmaHQ"),
        ("yara", "YARA"),
        ("suricata", "Suricata"),
    ]

    LIBRARY_TYPES = [
        ("core", "Core"),
        ("core_plus", "Core Plus"),
        ("core_plus_plus", "Core ++"),
        ("emerging_threats", "Emerging Threats"),
    ]

    name = models.CharField(max_length=255)
    repo_type = models.CharField(max_length=10, choices=REPO_TYPES)
    library_type = models.CharField(max_length=20, choices=LIBRARY_TYPES, null=True, blank=True)
    url = models.URLField()
    current_version = models.CharField(max_length=50)
    latest_version = models.CharField(max_length=50)
    last_checked = models.DateTimeField(auto_now=True)
    last_updated = models.DateTimeField(null=True, blank=True)
    auto_update = models.BooleanField(default=False)
    description = models.TextField(blank=True)
    rules_count = models.IntegerField(default=0)

    class Meta:
        verbose_name_plural = "Detection Repositories"

    def __str__(self):
        return f"{self.name} ({self.current_version})"

    def needs_update(self):
        return self.current_version != self.latest_version


class VaultFile(models.Model):
    STATUS_CHOICES = [
        ("available", "Available"),
        ("processing", "Processing"),
        ("failed", "Failed"),
    ]

    SOURCE_CHOICES = [
        ("edr", "EDR Collection"),
        ("mft", "MFT Recovery"),
        ("evtx", "Event Log Extraction"),
        ("manual", "Manual Upload"),
    ]

    system = models.ForeignKey(System, on_delete=models.CASCADE, related_name="vault_files")
    filename = models.CharField(max_length=255)
    file_type = models.CharField(max_length=50)
    size = models.BigIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)
    source = models.CharField(max_length=50, choices=SOURCE_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="processing")
    path = models.CharField(max_length=1024)
    hash_md5 = models.CharField(max_length=32, blank=True, null=True)
    hash_sha1 = models.CharField(max_length=40, blank=True, null=True)
    hash_sha256 = models.CharField(max_length=64, blank=True, null=True)
    metadata = models.JSONField(default=dict, blank=True)

    def get_file_path(self):
        return os.path.join(
            settings.MEDIA_ROOT,
            self.system.organization.folder_path,
            self.system.folder_path,
            "vault",
            self.path,
        )

    def __str__(self):
        return f"{self.filename} ({self.source})"

    class Meta:
        ordering = ["-created_at"]


class FileVaultFile(models.Model):
    SOURCE_CHOICES = [
        ("mft", "MFT Resident Data"),
        ("edr", "EDR Collection"),
        ("sentinelone", "SentinelOne Threat File"),
        ("4104", "PowerShell Script Block"),
        ("registry", "Registry Value"),
    ]

    STATUS_AVAILABLE = "available"
    STATUS_PROCESSING = "processing"
    STATUS_FAILED = "failed"
    STATUS_QUOTA_REJECTED = "quota_rejected"
    STATUS_CHOICES = [
        (STATUS_AVAILABLE, "Available"),
        (STATUS_PROCESSING, "Processing"),
        (STATUS_FAILED, "Failed"),
        (STATUS_QUOTA_REJECTED, "Quota Rejected"),
    ]

    STORAGE_PROVIDER_PLATFORM = "platform"
    STORAGE_PROVIDER_CUSTOMER = "customer"
    STORAGE_PROVIDER_CHOICES = [
        (STORAGE_PROVIDER_PLATFORM, "Platform"),
        (STORAGE_PROVIDER_CUSTOMER, "Customer"),
    ]

    system = models.ForeignKey(System, on_delete=models.CASCADE, related_name="filevault_files")
    filename = models.CharField(max_length=255)
    original_path = models.CharField(max_length=1024, blank=True, null=True)
    size = models.BigIntegerField()
    source = models.CharField(max_length=50, choices=SOURCE_CHOICES)
    path = models.CharField(max_length=1024, blank=True, default="")
    hash_md5 = models.CharField(max_length=32, blank=True, null=True)
    hash_sha256 = models.CharField(max_length=64, blank=True, null=True)
    cloud_object_key = models.CharField(max_length=1024, blank=True, default="")
    storage_provider = models.CharField(
        max_length=16,
        choices=STORAGE_PROVIDER_CHOICES,
        blank=True,
        default="",
    )
    collected_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default=STATUS_PROCESSING,
    )
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def get_file_path(self):
        """Legacy local path; new FileVault rows use cloud_object_key."""
        return os.path.join(
            settings.MEDIA_ROOT,
            self.system.organization.folder_path,
            self.system.folder_path,
            "filevault",
            self.source,
            self.path,
        )

    def __str__(self):
        return f"{self.filename} ({self.source})"

    class Meta:
        ordering = ["-collected_at", "-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["system", "hash_sha256"],
                condition=Q(hash_sha256__isnull=False) & ~Q(hash_sha256=""),
                name="uniq_filevault_system_sha256",
            ),
        ]


class UserProfile(models.Model):
    """Optional profile data for Django auth users (avatar, etc.)."""

    AUTH_PROVIDER_LOCAL = "local"
    AUTH_PROVIDER_GOOGLE = "google"

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="profile")
    auth_provider = models.CharField(max_length=20, default=AUTH_PROVIDER_LOCAL)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="user_profiles",
    )
    avatar = models.ImageField(upload_to="avatars/", blank=True, null=True)

    @classmethod
    def get_or_create_for_user(cls, user: User) -> tuple["UserProfile", bool]:
        return cls.objects.get_or_create(
            user=user,
            defaults={"auth_provider": cls.AUTH_PROVIDER_LOCAL},
        )

    def __str__(self):
        return f"Profile({self.user.username})"


class UserSecurity(models.Model):
    """Per-user auth hardening (token versioning, forced password reset)."""

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="security")
    token_version = models.PositiveIntegerField(default=1)
    must_reset_password = models.BooleanField(default=False)

    def bump_token_version(self) -> None:
        self.token_version += 1
        self.save(update_fields=["token_version"])

    def __str__(self) -> str:
        return f"UserSecurity(user={self.user_id}, v={self.token_version})"


class PasswordSetupToken(models.Model):
    """Single-use invite / password-reset tokens (24h validity)."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="password_setup_tokens")
    token_digest = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="password_tokens_created",
    )

    class Meta:
        indexes = [
            models.Index(fields=["user", "-created_at"], name="pwsetup_user_created"),
        ]


class AuthAuditEvent(models.Model):
    """Structured security audit trail (no secrets)."""

    event_type = models.CharField(max_length=64, db_index=True)
    actor_user_id = models.IntegerField(null=True, blank=True, db_index=True)
    target_user_id = models.IntegerField(null=True, blank=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["event_type", "-created_at"], name="authaudit_type_created"),
        ]

    def __str__(self) -> str:
        return f"AuthAuditEvent({self.event_type}, {self.created_at})"


class FirstRunGate(models.Model):
    """Singleton row. Once consumed, first-run setup never opens again."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    consumed = models.BooleanField(default=False)

    class Meta:
        verbose_name = "First-run gate"

    def __str__(self):
        state = "consumed" if self.consumed else "open"
        return f"FirstRunGate({state})"


class RecordComment(models.Model):
    """Analyst notes on an Elasticsearch document (per organization), keyed by index + document id."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="record_comments"
    )
    es_index = models.CharField(max_length=256, db_index=True)
    es_doc_id = models.CharField(max_length=512, db_index=True)
    author = models.ForeignKey(User, on_delete=models.CASCADE, related_name="record_comments")
    body = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["organization", "es_index", "es_doc_id"], name="recordcomment_org_es_lookup"
            ),
        ]

    def __str__(self):
        return (
            f"RecordComment(organization={self.organization_id}, {self.es_index}/{self.es_doc_id})"
        )


class RecordTag(models.Model):
    """Analyst triage tag (m/s/g) on an Elasticsearch document, stored in Postgres."""

    TAG_MALICIOUS = "m"
    TAG_SUSPICIOUS = "s"
    TAG_GOOD = "g"
    TAG_CHOICES = [
        (TAG_MALICIOUS, "Malicious"),
        (TAG_SUSPICIOUS, "Suspicious"),
        (TAG_GOOD, "Good"),
    ]
    VALID_TAGS = frozenset({TAG_MALICIOUS, TAG_SUSPICIOUS, TAG_GOOD})

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="record_tags"
    )
    es_index = models.CharField(max_length=256, db_index=True)
    es_doc_id = models.CharField(max_length=512, db_index=True)
    tag = models.CharField(max_length=16, choices=TAG_CHOICES, db_index=True)
    event_timestamp = models.DateTimeField(null=True, blank=True, db_index=True)
    system_name = models.CharField(max_length=255, blank=True, default="", db_index=True)
    updated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="record_tags",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "es_index", "es_doc_id"],
                name="recordtag_org_es_unique",
            )
        ]
        indexes = [
            models.Index(
                fields=["organization", "tag", "event_timestamp"],
                name="recordtag_org_tag_ts",
            ),
            models.Index(
                fields=["organization", "es_index", "es_doc_id"],
                name="recordtag_org_es_lookup",
            ),
        ]

    def __str__(self):
        return f"RecordTag(organization={self.organization_id}, {self.es_index}/{self.es_doc_id}={self.tag})"


class IncidentTimelineMilestone(models.Model):
    """Analyst-authored non-artifact milestone on an org's Incident Timeline and Attack Graph."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="timeline_milestones"
    )
    timestamp = models.DateTimeField(db_index=True)
    title = models.CharField(max_length=240)
    description = models.TextField(blank=True, default="")
    tactic = models.CharField(max_length=32, default="activity")
    source_label = models.CharField(max_length=120, blank=True, default="Analyst Milestone")
    host_name = models.CharField(max_length=255, blank=True, default="")
    target_host = models.CharField(max_length=255, blank=True, default="")
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="timeline_milestones",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["timestamp", "id"]
        indexes = [
            models.Index(
                fields=["organization", "timestamp"],
                name="inc_milestone_org_ts",
            ),
        ]

    def __str__(self):
        return f"IncidentTimelineMilestone(org={self.organization_id}, {self.title!r})"


class IncidentGraphState(models.Model):
    """Persisted Attack Graph layout, node role badges, custom edges, and collection checklist."""

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="incident_graph_state"
    )
    node_positions = models.JSONField(default=dict, blank=True)
    node_annotations = models.JSONField(default=dict, blank=True)
    custom_edges = models.JSONField(default=list, blank=True)
    collection_checklist = models.JSONField(default=list, blank=True)
    updated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="incident_graph_states",
    )
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"IncidentGraphState(org={self.organization_id})"


class InvestigationLead(models.Model):
    """Org-scoped investigation lead / hypothesis (Phase 2). Postgres only — never ES findings."""

    STATUS_PROPOSED = "proposed"
    STATUS_ACCEPTED = "accepted"
    STATUS_DISMISSED = "dismissed"
    STATUS_CHOICES = [
        (STATUS_PROPOSED, "Proposed"),
        (STATUS_ACCEPTED, "Accepted"),
        (STATUS_DISMISSED, "Dismissed"),
    ]

    SOURCE_AI_PROPOSED = "ai_proposed"
    SOURCE_HUMAN_CREATED = "human_created"
    SOURCE_CHOICES = [
        (SOURCE_AI_PROPOSED, "AI proposed"),
        (SOURCE_HUMAN_CREATED, "Human created"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="investigation_leads",
    )
    title = models.CharField(max_length=200)
    summary = models.TextField()
    status = models.CharField(max_length=16, choices=STATUS_CHOICES)
    source = models.CharField(max_length=32, choices=SOURCE_CHOICES)
    citations = models.JSONField(default=list, blank=True)
    search_pivot = models.JSONField(null=True, blank=True)
    conversation = models.ForeignKey(
        "InvestigationConversation",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="proposed_leads",
    )
    created_by = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="investigation_leads_created",
    )
    accepted_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_leads_accepted",
    )
    accepted_at = models.DateTimeField(null=True, blank=True)
    dismissed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_leads_dismissed",
    )
    dismissed_at = models.DateTimeField(null=True, blank=True)
    dismiss_reason = models.CharField(max_length=500, blank=True, null=True)
    severity_hint = models.CharField(max_length=32, blank=True, null=True)
    source_triage_job = models.ForeignKey(
        "InvestigationTriageJob",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="proposed_leads",
    )
    proof_refs = models.JSONField(default=list, blank=True)
    CONFIDENCE_LOW = "low"
    CONFIDENCE_MED = "med"
    CONFIDENCE_HIGH = "high"
    CONFIDENCE_CHOICES = [
        (CONFIDENCE_LOW, "Low"),
        (CONFIDENCE_MED, "Medium"),
        (CONFIDENCE_HIGH, "High"),
    ]
    confidence = models.CharField(max_length=8, blank=True, null=True, choices=CONFIDENCE_CHOICES)
    confidence_reason = models.TextField(blank=True, null=True)
    hunt_step_id = models.CharField(max_length=64, blank=True, null=True)
    evidence_not_checked = models.JSONField(default=list, blank=True)
    observed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        indexes = [
            models.Index(
                fields=["organization", "status", "-updated_at"],
                name="invlead_org_status_updated",
            ),
        ]

    def __str__(self):
        return f"InvestigationLead({self.id}, org={self.organization_id}, {self.status})"


class InvestigationConversation(models.Model):
    """Org-scoped Investigation AI copilot conversation (Phase 1)."""

    STATUS_ACTIVE = "active"
    STATUS_ARCHIVED = "archived"
    STATUS_CHOICES = [
        (STATUS_ACTIVE, "Active"),
        (STATUS_ARCHIVED, "Archived"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="investigation_conversations",
    )
    created_by = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="investigation_conversations",
    )
    title = models.CharField(max_length=200, blank=True, null=True)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_ACTIVE)
    context = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        indexes = [
            models.Index(
                fields=["organization", "created_by", "-updated_at"],
                name="invconv_org_user_updated",
            ),
        ]

    def __str__(self):
        return f"InvestigationConversation({self.id}, org={self.organization_id})"


class InvestigationMessage(models.Model):
    ROLE_USER = "user"
    ROLE_ASSISTANT = "assistant"
    ROLE_SYSTEM = "system"
    ROLE_CHOICES = [
        (ROLE_USER, "User"),
        (ROLE_ASSISTANT, "Assistant"),
        (ROLE_SYSTEM, "System"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    conversation = models.ForeignKey(
        InvestigationConversation,
        on_delete=models.CASCADE,
        related_name="messages",
    )
    role = models.CharField(max_length=16, choices=ROLE_CHOICES)
    content = models.TextField()
    citations = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
        indexes = [
            models.Index(fields=["conversation", "created_at"], name="invmsg_conv_created"),
        ]

    def __str__(self):
        return f"InvestigationMessage({self.id}, {self.role})"


class InvestigationTraceEvent(models.Model):
    KIND_MODEL_TURN = "model_turn"
    KIND_TOOL_CALL = "tool_call"
    KIND_TOOL_RESULT = "tool_result"
    KIND_POLICY_REJECT = "policy_reject"
    KIND_ERROR = "error"
    KIND_CHOICES = [
        (KIND_MODEL_TURN, "Model turn"),
        (KIND_TOOL_CALL, "Tool call"),
        (KIND_TOOL_RESULT, "Tool result"),
        (KIND_POLICY_REJECT, "Policy reject"),
        (KIND_ERROR, "Error"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    conversation = models.ForeignKey(
        InvestigationConversation,
        on_delete=models.CASCADE,
        related_name="trace_events",
    )
    kind = models.CharField(max_length=32, choices=KIND_CHOICES)
    tool_name = models.CharField(max_length=128, blank=True, default="")
    arguments = models.JSONField(default=dict, blank=True)
    result_meta = models.JSONField(default=dict, blank=True)
    model_role = models.CharField(max_length=32, blank=True, default="")
    content_preview = models.CharField(max_length=500, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
        indexes = [
            models.Index(fields=["conversation", "created_at"], name="invtrace_conv_created"),
        ]

    def __str__(self):
        return f"InvestigationTraceEvent({self.id}, {self.kind})"


class InvestigationIdempotencyRecord(models.Model):
    """24h idempotency for POST message turns."""

    conversation = models.ForeignKey(
        InvestigationConversation,
        on_delete=models.CASCADE,
        related_name="idempotency_records",
    )
    key = models.CharField(max_length=128)
    response_body = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["conversation", "key"],
                name="uniq_inv_idempotency_conv_key",
            ),
        ]
        indexes = [
            models.Index(fields=["created_at"], name="inv_idem_created"),
        ]

    def __str__(self):
        return f"InvestigationIdempotencyRecord({self.conversation_id}, {self.key})"


class InvestigationAiTokenUsage(models.Model):
    """Telemetry for LLM token usage (cost estimation / local+prod tracking)."""

    id = models.CharField(max_length=36, primary_key=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    phase = models.CharField(max_length=64, default="investigation_copilot", db_index=True)
    prompt_tokens = models.PositiveIntegerField(default=0)
    completion_tokens = models.PositiveIntegerField(default=0)
    total_tokens = models.PositiveIntegerField(default=0)
    model = models.CharField(max_length=128, blank=True, default="")
    provider = models.CharField(max_length=64, blank=True, default="")
    environment = models.CharField(max_length=32, blank=True, default="")
    organization_id = models.IntegerField(null=True, blank=True, db_index=True)
    conversation_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    host_or_endpoint = models.CharField(max_length=256, blank=True, default="")
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["organization_id", "-created_at"], name="invtok_org_created"),
        ]

    def __str__(self):
        return f"InvestigationAiTokenUsage({self.id}, tokens={self.total_tokens})"


class InvestigationTriageJob(models.Model):
    """Phase 3 Investigation Run / triage job. Postgres only — never ES findings."""

    STATUS_QUEUED = "queued"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"
    STATUS_CANCELLED = "cancelled"
    STATUS_CHOICES = [
        (STATUS_QUEUED, "Queued"),
        (STATUS_RUNNING, "Running"),
        (STATUS_COMPLETED, "Completed"),
        (STATUS_FAILED, "Failed"),
        (STATUS_CANCELLED, "Cancelled"),
    ]
    ACTIVE_STATUSES = (STATUS_QUEUED, STATUS_RUNNING)

    TRIGGER_MANUAL = "manual"
    TRIGGER_AFTER_DETECTIONS = "after_detections"
    TRIGGER_CHOICES = [
        (TRIGGER_MANUAL, "Manual"),
        (TRIGGER_AFTER_DETECTIONS, "After detections"),
    ]

    # Root DFIR triage vs spawned sandboxed decode pass (separate audit trail).
    KIND_TRIAGE = "triage"
    KIND_MALWARE_DECODE = "malware_decode"
    KIND_CHOICES = [
        (KIND_TRIAGE, "Triage"),
        (KIND_MALWARE_DECODE, "Malware decode"),
    ]

    STOP_COMPLETED = "completed"
    STOP_BUDGET_STEPS = "budget_steps"
    STOP_BUDGET_TIME = "budget_time"
    STOP_BUDGET_TOKENS = "budget_tokens"
    STOP_BUDGET_DOCS = "budget_docs"
    STOP_BUDGET_LEADS = "budget_leads"
    STOP_CANCELLED = "cancelled"
    STOP_INFERENCE_ERROR = "inference_error"
    STOP_INTERNAL_ERROR = "internal_error"
    STOP_PLAYBOOK_INVALID = "playbook_invalid"
    STOP_POLICY_REVOKED_MID_RUN = "policy_revoked_mid_run"
    STOP_REASON_CHOICES = [
        (STOP_COMPLETED, "Completed"),
        (STOP_BUDGET_STEPS, "Budget steps"),
        (STOP_BUDGET_TIME, "Budget time"),
        (STOP_BUDGET_TOKENS, "Budget tokens"),
        (STOP_BUDGET_DOCS, "Budget docs"),
        (STOP_BUDGET_LEADS, "Budget leads"),
        (STOP_CANCELLED, "Cancelled"),
        (STOP_INFERENCE_ERROR, "Inference error"),
        (STOP_INTERNAL_ERROR, "Internal error"),
        (STOP_PLAYBOOK_INVALID, "Playbook invalid"),
        (STOP_POLICY_REVOKED_MID_RUN, "Policy revoked mid run"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="investigation_triage_jobs",
    )
    created_by = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="investigation_triage_jobs_created",
        null=True,
        blank=True,
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_QUEUED)
    trigger = models.CharField(max_length=32, choices=TRIGGER_CHOICES, default=TRIGGER_MANUAL)
    job_kind = models.CharField(max_length=32, choices=KIND_CHOICES, default=KIND_TRIAGE)
    parent_job = models.ForeignKey(
        "self",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="child_jobs",
    )
    idempotency_key = models.CharField(max_length=128)
    playbook_id = models.CharField(max_length=64, blank=True, null=True)
    playbook_version = models.CharField(max_length=64, blank=True, null=True)
    trigger_context = models.JSONField(default=dict, blank=True)
    context = models.JSONField(default=dict, blank=True)
    budgets = models.JSONField(default=dict, blank=True)
    usage = models.JSONField(default=dict, blank=True)
    progress = models.JSONField(default=dict, blank=True)
    stop_reason = models.CharField(
        max_length=32, choices=STOP_REASON_CHOICES, blank=True, null=True
    )
    proposed_lead_ids = models.JSONField(default=list, blank=True)
    report = models.JSONField(null=True, blank=True)
    error = models.CharField(max_length=2000, blank=True, null=True)
    cancel_requested = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "idempotency_key"],
                name="uniq_inv_triage_org_idempotency",
            ),
        ]
        indexes = [
            models.Index(
                fields=["organization", "status"],
                name="invtriage_org_status",
            ),
            models.Index(
                fields=["organization", "-created_at"],
                name="invtriage_org_created",
            ),
        ]

    def __str__(self):
        return f"InvestigationTriageJob({self.id}, org={self.organization_id}, {self.status})"


class InvestigationTriageTraceEvent(models.Model):
    """Audit trail for a triage job tool/model loop."""

    EVENT_MODEL_TURN = "model_turn"
    EVENT_TOOL_CALL = "tool_call"
    EVENT_TOOL_RESULT = "tool_result"
    EVENT_STATUS_CHANGE = "status_change"
    EVENT_ERROR = "error"
    EVENT_TYPE_CHOICES = [
        (EVENT_MODEL_TURN, "Model turn"),
        (EVENT_TOOL_CALL, "Tool call"),
        (EVENT_TOOL_RESULT, "Tool result"),
        (EVENT_STATUS_CHANGE, "Status change"),
        (EVENT_ERROR, "Error"),
    ]

    STATUS_OK = "ok"
    STATUS_ERROR = "error"
    STATUS_REJECTED = "rejected"
    STATUS_TRUNCATED = "truncated"
    STATUS_CHOICES = [
        (STATUS_OK, "Ok"),
        (STATUS_ERROR, "Error"),
        (STATUS_REJECTED, "Rejected"),
        (STATUS_TRUNCATED, "Truncated"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    job = models.ForeignKey(
        InvestigationTriageJob,
        on_delete=models.CASCADE,
        related_name="trace_events",
    )
    seq = models.PositiveIntegerField()
    event_type = models.CharField(max_length=32, choices=EVENT_TYPE_CHOICES)
    tool_name = models.CharField(max_length=128, blank=True, default="")
    args_summary = models.JSONField(default=dict, blank=True)
    result_bytes = models.PositiveIntegerField(null=True, blank=True)
    latency_ms = models.PositiveIntegerField(null=True, blank=True)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, blank=True, null=True)
    message = models.CharField(max_length=2000, blank=True, default="")
    returned_doc_ids = models.JSONField(default=list, blank=True)
    result_digest = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["seq", "created_at"]
        indexes = [
            models.Index(fields=["job", "seq"], name="invtriace_job_seq"),
        ]

    def __str__(self):
        return f"InvestigationTriageTraceEvent({self.id}, {self.event_type})"


class InvestigationTriageModelCall(models.Model):
    """Full prompt and tool results for one model call, so a job can be replayed.

    Purged with the triage job (90 days). Does not store API keys.
    """

    id = models.CharField(max_length=64, primary_key=True)
    job = models.ForeignKey(
        InvestigationTriageJob,
        on_delete=models.CASCADE,
        related_name="model_calls",
    )
    call_index = models.PositiveIntegerField()
    messages = models.JSONField(default=list)
    response_content = models.TextField(blank=True, default="")
    response_tool_calls = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["call_index", "created_at"]
        indexes = [
            models.Index(fields=["job", "call_index"], name="invtrimodel_job_idx"),
        ]

    def __str__(self):
        return f"InvestigationTriageModelCall({self.id}, job={self.job_id}, {self.call_index})"


class InvestigationAutoTriageSettings(models.Model):
    """Phase 5 org auto-triage policy (1:1 with Organization)."""

    organization = models.OneToOneField(
        Organization,
        on_delete=models.CASCADE,
        related_name="auto_triage_settings",
    )
    ai_auto_triage_enabled = models.BooleanField(default=False)
    auto_case_on_high_severity = models.BooleanField(default=False)
    auto_notes_enabled = models.BooleanField(default=False)
    auto_disposition_labels_enabled = models.BooleanField(default=False)
    org_playbook_id = models.CharField(max_length=64, blank=True, null=True)
    org_playbook_version = models.CharField(max_length=64, blank=True, null=True)
    org_playbook_set_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="auto_triage_playbook_overrides_set",
    )
    org_playbook_set_at = models.DateTimeField(null=True, blank=True)
    last_auto_triage_job_id = models.CharField(max_length=64, blank=True, null=True)
    last_auto_triage_at = models.DateTimeField(null=True, blank=True)
    last_skip_reason = models.CharField(max_length=64, blank=True, null=True)
    last_skip_at = models.DateTimeField(null=True, blank=True)
    updated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="auto_triage_settings_updated",
    )
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"InvestigationAutoTriageSettings(org={self.organization_id})"


class InvestigationAutoTriagePolicyAudit(models.Model):
    """Audit row for auto-triage settings PATCH."""

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="auto_triage_policy_audits",
    )
    changed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    changed_at = models.DateTimeField(auto_now_add=True)
    field = models.CharField(max_length=64)
    old_value = models.JSONField(null=True, blank=True)
    new_value = models.JSONField(null=True, blank=True)

    class Meta:
        ordering = ["-changed_at"]


class InvestigationAutoTriageSkip(models.Model):
    """Skip audit when auto-triage hook declines to enqueue."""

    SKIP_POLICY_OFF = "policy_off"
    SKIP_FLAGS_DISABLED = "flags_disabled"
    SKIP_QUOTA_EXCEEDED = "quota_exceeded"
    SKIP_CONCURRENCY_ACTIVE = "concurrency_active"
    SKIP_INFERENCE_UNAVAILABLE = "inference_unavailable"
    SKIP_PLAYBOOK_INVALID = "playbook_invalid"
    SKIP_DEBOUNCE_COALESCED = "debounce_coalesced"
    SKIP_IDEMPOTENT_REPLAY = "idempotent_replay"
    SKIP_INTERNAL_ERROR = "internal_error"
    SKIP_REASON_CHOICES = [
        (SKIP_POLICY_OFF, "Policy off"),
        (SKIP_FLAGS_DISABLED, "Flags disabled"),
        (SKIP_QUOTA_EXCEEDED, "Quota exceeded"),
        (SKIP_CONCURRENCY_ACTIVE, "Concurrency active"),
        (SKIP_INFERENCE_UNAVAILABLE, "Inference unavailable"),
        (SKIP_PLAYBOOK_INVALID, "Playbook invalid"),
        (SKIP_DEBOUNCE_COALESCED, "Debounce coalesced"),
        (SKIP_IDEMPOTENT_REPLAY, "Idempotent replay"),
        (SKIP_INTERNAL_ERROR, "Internal error"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="auto_triage_skips",
    )
    skip_reason = models.CharField(max_length=64, choices=SKIP_REASON_CHOICES)
    skipped_at = models.DateTimeField(auto_now_add=True)
    detection_run_id = models.CharField(max_length=64, blank=True, null=True)
    debounce_batch_id = models.CharField(max_length=128, blank=True, null=True)
    idempotency_key = models.CharField(max_length=128, blank=True, null=True)
    detail = models.CharField(max_length=2000, blank=True, null=True)

    class Meta:
        ordering = ["-skipped_at"]
        indexes = [
            models.Index(fields=["organization", "-skipped_at"], name="autoskip_org_skipped"),
        ]


class InvestigationAutoTriageDebounceWindow(models.Model):
    """One auto-triage evaluation window per org (300s) for burst coalescing."""

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="auto_triage_debounce_windows",
    )
    window_start_epoch = models.BigIntegerField()
    debounce_batch_id = models.CharField(max_length=128)
    handled = models.BooleanField(default=False)
    enqueued_job_id = models.CharField(max_length=64, blank=True, null=True)
    detection_run_ids = models.JSONField(default=list, blank=True)
    evidence_fingerprint = models.CharField(max_length=128, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "window_start_epoch"],
                name="uniq_auto_triage_debounce_org_window",
            ),
        ]


class InvestigationCase(models.Model):
    """Org-scoped Investigation Case (Phase 4). Postgres only — never ES findings.

    Security: SEC-AI-011 (no ES indexing), SEC-AI-012 (cited malware/IOC only).
    Distinct from Organization and ES case_name (DEC-AI-016).
    """

    STATUS_OPEN = "open"
    STATUS_MERGED = "merged"
    STATUS_CLOSED = "closed"
    STATUS_CHOICES = [
        (STATUS_OPEN, "Open"),
        (STATUS_MERGED, "Merged"),
        (STATUS_CLOSED, "Closed"),
    ]

    SEVERITY_LOW = "low"
    SEVERITY_MEDIUM = "medium"
    SEVERITY_HIGH = "high"
    SEVERITY_CRITICAL = "critical"
    SEVERITY_CHOICES = [
        (SEVERITY_LOW, "Low"),
        (SEVERITY_MEDIUM, "Medium"),
        (SEVERITY_HIGH, "High"),
        (SEVERITY_CRITICAL, "Critical"),
    ]

    SOURCE_AI_CREATED = "ai_created"
    SOURCE_HUMAN_CREATED = "human_created"
    SOURCE_CHOICES = [
        (SOURCE_AI_CREATED, "AI created"),
        (SOURCE_HUMAN_CREATED, "Human created"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="investigation_cases",
    )
    title = models.CharField(max_length=200)
    summary = models.TextField()
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_OPEN)
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES)
    source = models.CharField(max_length=32, choices=SOURCE_CHOICES)
    merged_into = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="merged_from_cases",
    )
    closed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_cases_closed",
    )
    closed_at = models.DateTimeField(null=True, blank=True)
    close_reason = models.CharField(max_length=500, blank=True, null=True)
    conversation_id = models.CharField(max_length=64, blank=True, null=True)
    triage_job_id = models.CharField(max_length=64, blank=True, null=True)
    evidence_citations = models.JSONField(default=list, blank=True)
    identity_refs = models.JSONField(default=list, blank=True)
    iocs = models.JSONField(default=list, blank=True)
    malware_families = models.JSONField(default=list, blank=True)
    linked_lead_ids = models.JSONField(default=list, blank=True)
    linked_triage_job_ids = models.JSONField(default=list, blank=True)
    created_by = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="investigation_cases_created",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        indexes = [
            models.Index(
                fields=["organization", "status", "-updated_at"],
                name="invcase_org_status_updated",
            ),
            models.Index(
                fields=["organization", "-updated_at"],
                name="invcase_org_updated",
            ),
        ]

    def __str__(self):
        return f"InvestigationCase({self.id}, org={self.organization_id}, {self.status})"


class InvestigationCaseHistoryEntry(models.Model):
    """Summarized case history — narrative + trace pointers only (DEC-AI-020)."""

    ENTRY_HYPOTHESIS = "hypothesis"
    ENTRY_PIVOT = "pivot"
    ENTRY_FINDING_REVIEW = "finding_review"
    ENTRY_TOOL_SUMMARY = "tool_summary"
    ENTRY_CONCLUSION = "conclusion"
    ENTRY_MERGE_NOTE = "merge_note"
    ENTRY_HUMAN_NOTE = "human_note"
    ENTRY_TYPE_CHOICES = [
        (ENTRY_HYPOTHESIS, "Hypothesis"),
        (ENTRY_PIVOT, "Pivot"),
        (ENTRY_FINDING_REVIEW, "Finding review"),
        (ENTRY_TOOL_SUMMARY, "Tool summary"),
        (ENTRY_CONCLUSION, "Conclusion"),
        (ENTRY_MERGE_NOTE, "Merge note"),
        (ENTRY_HUMAN_NOTE, "Human note"),
    ]

    ACTOR_AGENT = "agent"
    ACTOR_HUMAN = "human"
    ACTOR_CHOICES = [
        (ACTOR_AGENT, "Agent"),
        (ACTOR_HUMAN, "Human"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    case = models.ForeignKey(
        InvestigationCase,
        on_delete=models.CASCADE,
        related_name="history_entries",
    )
    sequence = models.PositiveIntegerField()
    entry_type = models.CharField(max_length=32, choices=ENTRY_TYPE_CHOICES)
    summary = models.TextField()
    actor = models.CharField(max_length=16, choices=ACTOR_CHOICES)
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_case_history_created",
    )
    conversation_id = models.CharField(max_length=64, blank=True, null=True)
    triage_job_id = models.CharField(max_length=64, blank=True, null=True)
    trace_pointer = models.JSONField(null=True, blank=True)
    citations = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["sequence", "created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["case", "sequence"],
                name="uniq_invcase_history_seq",
            ),
        ]
        indexes = [
            models.Index(fields=["case", "sequence"], name="invcasehist_case_seq"),
        ]

    def __str__(self):
        return f"InvestigationCaseHistoryEntry({self.id}, seq={self.sequence})"


class InvestigationCaseMergeProposal(models.Model):
    """Merge proposal — human MUST confirm; no auto-merge (DEC-AI-021)."""

    STATUS_PROPOSED = "proposed"
    STATUS_CONFIRMED = "confirmed"
    STATUS_DISMISSED = "dismissed"
    STATUS_CHOICES = [
        (STATUS_PROPOSED, "Proposed"),
        (STATUS_CONFIRMED, "Confirmed"),
        (STATUS_DISMISSED, "Dismissed"),
    ]

    PROPOSED_BY_AGENT = "agent"
    PROPOSED_BY_HUMAN = "human"
    PROPOSED_BY_CHOICES = [
        (PROPOSED_BY_AGENT, "Agent"),
        (PROPOSED_BY_HUMAN, "Human"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="investigation_case_merge_proposals",
    )
    survivor_case_id = models.CharField(max_length=64)
    merged_case_ids = models.JSONField(default=list)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PROPOSED)
    rationale = models.TextField(blank=True, default="")
    overlap_summary = models.JSONField(null=True, blank=True)
    proposed_by = models.CharField(max_length=16, choices=PROPOSED_BY_CHOICES)
    proposed_by_user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_case_merges_proposed",
    )
    conversation_id = models.CharField(max_length=64, blank=True, null=True)
    triage_job_id = models.CharField(max_length=64, blank=True, null=True)
    confirmed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_case_merges_confirmed",
    )
    confirmed_at = models.DateTimeField(null=True, blank=True)
    dismissed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_case_merges_dismissed",
    )
    dismissed_at = models.DateTimeField(null=True, blank=True)
    dismiss_reason = models.CharField(max_length=500, blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["organization", "status", "-created_at"],
                name="invcasemerge_org_status",
            ),
        ]

    def __str__(self):
        return f"InvestigationCaseMergeProposal({self.id}, {self.status})"


class InvestigationMcpToolCall(models.Model):
    """Audit log for MCP read tool calls (90-day retention; SEC-MCP-*)."""

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="investigation_mcp_tool_calls",
    )
    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_mcp_tool_calls",
    )
    tool_name = models.CharField(max_length=128)
    status = models.CharField(max_length=32, blank=True, default="")
    latency_ms = models.PositiveIntegerField(null=True, blank=True)
    result_bytes = models.PositiveIntegerField(null=True, blank=True)
    result_hash = models.CharField(max_length=64, blank=True, default="")
    error_code = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["organization", "-created_at"],
                name="invmcp_org_created",
            ),
        ]

    def __str__(self):
        return f"InvestigationMcpToolCall({self.id}, {self.tool_name})"


class InvestigationDecodeStageArtifact(models.Model):
    """Document-linked decode stages for search notebook tabs (DEC-AI-037)."""

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="decode_stage_artifacts",
    )
    index = models.CharField(max_length=128)
    doc_id = models.CharField(max_length=512)
    stages = models.JSONField(default=list, blank=True)
    default_stage_id = models.CharField(max_length=64, blank=True, default="")
    source = models.CharField(max_length=64, blank=True, default="")
    job_id = models.CharField(max_length=64, blank=True, default="")
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="decode_stage_artifacts",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "index", "doc_id"],
                name="uniq_decode_stage_org_index_doc",
            ),
        ]
        indexes = [
            models.Index(
                fields=["organization", "index", "doc_id"],
                name="invdecode_org_idx_doc",
            ),
        ]

    def __str__(self):
        return f"DecodeStage({self.organization_id}:{self.index}/{self.doc_id})"


class InvestigationCollectionRequest(models.Model):
    """Agent-requested Acquisition; always pending until a human approves."""

    STATUS_PENDING_APPROVAL = "pending_approval"
    STATUS_APPROVED = "approved"
    STATUS_RUNNING = "running"
    STATUS_DONE = "done"
    STATUS_REJECTED = "rejected"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = [
        (STATUS_PENDING_APPROVAL, "Pending approval"),
        (STATUS_APPROVED, "Approved"),
        (STATUS_RUNNING, "Running"),
        (STATUS_DONE, "Done"),
        (STATUS_REJECTED, "Rejected"),
        (STATUS_FAILED, "Failed"),
    ]

    id = models.CharField(max_length=64, primary_key=True)
    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="investigation_collection_requests",
    )
    system = models.ForeignKey(
        System,
        on_delete=models.CASCADE,
        related_name="investigation_collection_requests",
    )
    triage_job = models.ForeignKey(
        "InvestigationTriageJob",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="collection_requests",
    )
    requested_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_collection_requests",
    )
    artifact_types = models.JSONField(default=list)
    justification = models.TextField()
    status = models.CharField(
        max_length=32, choices=STATUS_CHOICES, default=STATUS_PENDING_APPROVAL
    )
    acquisition_job = models.ForeignKey(
        "AcquisitionJob",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_collection_requests",
    )
    approved_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigation_collection_approvals",
    )
    approved_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(
                fields=["organization", "status", "-created_at"],
                name="invcolreq_org_status_created",
            ),
        ]

    def __str__(self):
        return f"InvestigationCollectionRequest({self.id}, {self.status})"


class InvestigationHuntStepFeedback(models.Model):
    """Append-only accept/dismiss/merge records keyed by Hunt step id. No ML."""

    ACTION_ACCEPTED = "accepted"
    ACTION_DISMISSED = "dismissed"
    ACTION_MERGED = "merged"
    ACTION_CHOICES = [
        (ACTION_ACCEPTED, "Accepted"),
        (ACTION_DISMISSED, "Dismissed"),
        (ACTION_MERGED, "Merged"),
    ]

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="hunt_step_feedback",
    )
    lead = models.ForeignKey(
        "InvestigationLead",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="hunt_step_feedback",
    )
    hunt_step_id = models.CharField(max_length=64)
    action = models.CharField(max_length=16, choices=ACTION_CHOICES)
    recorded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-recorded_at"]
        indexes = [
            models.Index(
                fields=["organization", "hunt_step_id", "action"],
                name="invhuntfb_org_step_action",
            ),
        ]

    def __str__(self):
        return f"HuntStepFeedback({self.hunt_step_id}, {self.action})"


class HostProcess(models.Model):
    """Rolled-up per-host executable/process inventory synced from OCSF artifacts."""

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="host_processes",
    )
    system = models.ForeignKey(
        System,
        on_delete=models.CASCADE,
        related_name="host_processes",
    )
    process_key = models.CharField(max_length=64)
    name = models.CharField(max_length=255, db_index=True)
    path = models.CharField(max_length=1024, blank=True, default="")
    sha256 = models.CharField(max_length=64, blank=True, default="", db_index=True)
    sha1 = models.CharField(max_length=40, blank=True, default="", db_index=True)
    md5 = models.CharField(max_length=32, blank=True, default="")
    publisher = models.CharField(max_length=255, blank=True, default="")
    sources = models.JSONField(default=list, blank=True)
    source_counts = models.JSONField(default=dict, blank=True)
    execution_count = models.IntegerField(default=0)
    first_seen = models.DateTimeField(null=True, blank=True, db_index=True)
    last_seen = models.DateTimeField(null=True, blank=True, db_index=True)
    users = models.JSONField(default=list, blank=True)
    parent_processes = models.JSONField(default=list, blank=True)
    command_lines = models.JSONField(default=list, blank=True)
    pid_instances = models.JSONField(default=list, blank=True)
    is_lolbin = models.BooleanField(default=False, db_index=True)
    detection_count = models.IntegerField(default=0)
    tagged_malicious = models.IntegerField(default=0)
    tagged_suspicious = models.IntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_seen", "-execution_count", "name"]
        constraints = [
            models.UniqueConstraint(
                fields=("system", "process_key"),
                name="uniq_host_process_system_key",
            )
        ]
        indexes = [
            models.Index(fields=["system", "-last_seen"], name="hostproc_sys_last_seen"),
            models.Index(fields=["system", "-execution_count"], name="hostproc_sys_exec_cnt"),
            models.Index(fields=["system", "is_lolbin"], name="hostproc_sys_lolbin"),
        ]

    def __str__(self) -> str:
        return f"HostProcess(system={self.system_id}, name={self.name!r})"
