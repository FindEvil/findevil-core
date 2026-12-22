"""Tests for cloud-bucket intake (issue #481 / Spec v3 AC 20–28)."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from processor.integration_crypto import encrypt_secret
from processor.models import (
    AcquisitionJob,
    CompressedFile,
    DiskImageFileListing,
    IntakePull,
    Organization,
    OrganizationCloudBucket,
    System,
    SystemAcquisition,
    UserProfile,
)
from processor.offline_ingest import PHASE_READY
from processor.storage_backends.intake import (
    IntakeError,
    ReadOnlyS3Client,
    classify_intake_object,
    execute_intake_pull,
    parse_manifest,
    test_intake_connection,
)
from processor.storage_backends.quota import QuotaExceededError
from processor.storage_backends.s3_client import sanitize_user_storage_config

User = get_user_model()

FAKE_ACCESS = "FAKE-INTAKE-ACCESS-0000"
FAKE_SECRET = "FAKE-INTAKE-SECRET-0000"


def _zip_bytes(payload: bytes = b"synthetic-collection") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", payload)
    return buf.getvalue()


def _manifest_for(name: str, data: bytes) -> tuple[bytes, str]:
    digest = hashlib.sha256(data).hexdigest()
    body = json.dumps(
        {
            "archives": [
                {"name": name, "size_bytes": len(data), "sha256": digest},
            ]
        }
    ).encode("utf-8")
    return body, hashlib.sha256(body).hexdigest()


class FakeBody:
    def __init__(self, data: bytes):
        self._buf = io.BytesIO(data)

    def read(self, amt: int = -1):
        return self._buf.read(amt)


class FakeS3:
    """In-memory S3 stub: list / head / get only."""

    def __init__(self, objects: dict[str, bytes]):
        self.objects = dict(objects)
        self.calls: list[str] = []

    def list_objects_v2(self, **kwargs):
        self.calls.append("list_objects_v2")
        prefix = kwargs.get("Prefix") or ""
        delimiter = kwargs.get("Delimiter") or ""
        contents = []
        common_prefixes = set()
        for key, data in sorted(self.objects.items()):
            if not key.startswith(prefix):
                continue
            rest = key[len(prefix) :]
            if delimiter and delimiter in rest:
                folder = prefix + rest.split(delimiter, 1)[0] + delimiter
                common_prefixes.add(folder)
                continue
            etag = hashlib.md5(data).hexdigest()  # noqa: S324 — S3 ETag stub
            contents.append({"Key": key, "Size": len(data), "ETag": f'"{etag}"'})
        result = {"Contents": contents, "IsTruncated": False}
        if delimiter:
            result["CommonPrefixes"] = [{"Prefix": p} for p in sorted(common_prefixes)]
        return result

    def head_bucket(self, **kwargs):
        self.calls.append("head_bucket")
        return {}

    def head_object(self, **kwargs):
        self.calls.append("head_object")
        key = kwargs["Key"]
        data = self.objects[key]
        etag = hashlib.md5(data).hexdigest()  # noqa: S324 — S3 ETag stub
        return {"ContentLength": len(data), "ETag": f'"{etag}"'}

    def get_object(self, **kwargs):
        self.calls.append("get_object")
        key = kwargs["Key"]
        data = self.objects[key]
        return {"Body": FakeBody(data), "ContentLength": len(data)}

    def put_object(self, **kwargs):
        self.calls.append("put_object")
        raise AssertionError("put_object must not be called")

    def delete_object(self, **kwargs):
        self.calls.append("delete_object")
        raise AssertionError("delete_object must not be called")

    def copy_object(self, **kwargs):
        self.calls.append("copy_object")
        raise AssertionError("copy_object must not be called")

    def create_multipart_upload(self, **kwargs):
        self.calls.append("create_multipart_upload")
        raise AssertionError("multipart must not be called")


@override_settings(
    MEDIA_ROOT="/tmp/intake_test_media",
    INTAKE_ARCHIVE_MAX_BYTES=5 * 1024 * 1024,
    INTAKE_PULL_MAX_BYTES=10 * 1024 * 1024,
)
class CloudBucketIntakeTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            folder_path="WS-01",
        )
        self.staff = User.objects.create_user(username="staff-intake", password="x", is_staff=True)
        profile, _ = UserProfile.get_or_create_for_user(self.staff)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.client = APIClient()
        self.client.force_authenticate(user=self.staff)

        self.zip_name = "collection.zip"
        self.zip_data = _zip_bytes(b"contoso-synthetic")
        self.manifest_body, self.manifest_sha = _manifest_for(self.zip_name, self.zip_data)
        # Fixture key deliberately contains a fake hostname (AC 26).
        self.hostname_key = "intake/WS-01.contoso.com/collection.zip"
        self.objects = {
            "intake/manifest.json": self.manifest_body,
            self.hostname_key: self.zip_data,
            "intake/notes.txt": b"skip-me",
        }
        creds = json.dumps({"access_key_id": FAKE_ACCESS, "secret_access_key": FAKE_SECRET})
        self.bucket = OrganizationCloudBucket.objects.create(
            organization=self.org,
            name="contoso-intake",
            provider=OrganizationCloudBucket.PROVIDER_AWS_S3,
            allow_storage=False,
            allow_intake=True,
            is_active_storage=False,
            verified_at=timezone.now(),
            config={
                "region": "us-east-1",
                "bucket": "example-intake-bucket",
                "prefix": "intake",
                "endpoint_url": "http://169.254.169.254/",
            },
            credentials_encrypted=encrypt_secret(creds),
        )
        # Config should already be sanitizable; save sanitized form like the view does.
        self.bucket.config = sanitize_user_storage_config(self.bucket.config)
        self.bucket.save(update_fields=["config"])

    def _patch_client(self, fake: FakeS3):
        return patch(
            "processor.storage_backends.intake.build_s3_client",
            return_value=fake,
        )

    def test_sanitize_strips_endpoint_url(self):
        cleaned = sanitize_user_storage_config(
            {"bucket": "b", "region": "us-east-1", "endpoint_url": "http://evil.example"}
        )
        self.assertNotIn("endpoint_url", cleaned)

    def test_read_only_proxy_blocks_put(self):
        fake = FakeS3({})
        proxy = ReadOnlyS3Client(fake)
        with self.assertRaises(RuntimeError):
            proxy.put_object(Bucket="b", Key="k", Body=b"x")

    def test_parse_manifest(self):
        archives, digest = parse_manifest(self.manifest_body)
        self.assertEqual(len(archives), 1)
        self.assertEqual(archives[0].name, self.zip_name)
        self.assertEqual(digest, self.manifest_sha)

    @patch("processor.tasks.scan_and_parse_system_task.delay")
    def test_successful_pull_creates_acquisition_and_queues_parse(self, mock_parse):
        mock_parse.return_value = MagicMock(id="task-1")
        fake = FakeS3(self.objects)
        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
        )
        with self._patch_client(fake):
            result = execute_intake_pull(pull)
        pull.refresh_from_db()
        self.assertEqual(pull.status, IntakePull.STATUS_COMPLETE)
        self.assertEqual(result.created_count, 1)
        self.assertEqual(result.skipped_non_zip, 1)
        self.assertTrue(SystemAcquisition.objects.filter(system=self.system).exists())
        acq = SystemAcquisition.objects.get(system=self.system)
        self.assertEqual(acq.sha256, hashlib.sha256(self.zip_data).hexdigest())
        self.assertIn("cloud-intake", acq.local_path.replace("\\", "/"))
        mock_parse.assert_called_once()
        # AC 22: only read-style calls
        for call in fake.calls:
            self.assertNotIn(
                call,
                {
                    "put_object",
                    "delete_object",
                    "copy_object",
                    "create_multipart_upload",
                },
            )

    @patch("processor.tasks.scan_and_parse_system_task.delay")
    def test_tampered_hash_rejects_archive(self, mock_parse):
        bad_manifest = json.dumps(
            {
                "archives": [
                    {
                        "name": self.zip_name,
                        "size_bytes": len(self.zip_data),
                        "sha256": "0" * 64,
                    }
                ]
            }
        ).encode("utf-8")
        objects = {
            "intake/manifest.json": bad_manifest,
            self.hostname_key: self.zip_data,
        }
        fake = FakeS3(objects)
        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
        )
        with self._patch_client(fake):
            result = execute_intake_pull(pull)
        self.assertEqual(result.created_count, 0)
        self.assertGreaterEqual(result.rejected_count, 1)
        self.assertFalse(SystemAcquisition.objects.filter(system=self.system).exists())
        mock_parse.assert_not_called()

    @patch("processor.tasks.scan_and_parse_system_task.delay")
    def test_object_not_in_manifest_rejected(self, mock_parse):
        objects = {
            "intake/manifest.json": self.manifest_body,
            self.hostname_key: self.zip_data,
            "intake/extra.zip": _zip_bytes(b"extra"),
        }
        fake = FakeS3(objects)
        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
        )
        with self._patch_client(fake):
            result = execute_intake_pull(pull)
        self.assertGreaterEqual(result.rejected_count, 1)
        self.assertEqual(result.created_count, 1)

    @patch("processor.tasks.scan_and_parse_system_task.delay")
    def test_repull_same_manifest_idempotent(self, mock_parse):
        mock_parse.return_value = MagicMock(id="task-1")
        fake = FakeS3(self.objects)
        pull1 = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
        )
        with self._patch_client(fake):
            execute_intake_pull(pull1)
        count_after_first = SystemAcquisition.objects.filter(system=self.system).count()
        pull2 = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
        )
        with self._patch_client(FakeS3(self.objects)):
            result = execute_intake_pull(pull2)
        pull2.refresh_from_db()
        self.assertTrue(result.idempotent)
        self.assertEqual(pull2.status, IntakePull.STATUS_IDEMPOTENT)
        self.assertEqual(
            SystemAcquisition.objects.filter(system=self.system).count(),
            count_after_first,
        )

    @patch("processor.tasks.scan_and_parse_system_task.delay")
    def test_logs_omit_object_keys_and_hostnames(self, mock_parse):
        mock_parse.return_value = MagicMock(id="task-1")
        fake = FakeS3(self.objects)
        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
        )
        with self.assertLogs("processor.storage_backends.intake", level="INFO") as captured:
            with self._patch_client(fake):
                execute_intake_pull(pull)
        joined = "\n".join(captured.output)
        self.assertNotIn("WS-01.contoso.com", joined)
        self.assertNotIn(self.hostname_key, joined)
        self.assertNotIn(FAKE_ACCESS, joined)
        self.assertNotIn(FAKE_SECRET, joined)
        self.assertIn(f"pull_id={pull.id}", joined)

    def test_credentials_absent_from_api_get(self):
        url = reverse(
            "organization-intake-bucket-detail",
            kwargs={"organization_id": self.org.id, "bucket_id": self.bucket.id},
        )
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        body = json.dumps(response.json())
        self.assertNotIn(FAKE_ACCESS, body)
        self.assertNotIn(FAKE_SECRET, body)
        self.assertNotIn("credentials", response.json())
        self.assertIn("read_only_note", response.json())

    @patch("processor.views_intake.test_intake_connection", return_value=(True, "ok"))
    def test_create_strips_endpoint_url(self, _mock_test):
        url = reverse(
            "organization-intake-buckets",
            kwargs={"organization_id": self.org.id},
        )
        response = self.client.post(
            url,
            {
                "name": "second",
                "provider": "aws_s3",
                "config": {
                    "region": "us-east-1",
                    "bucket": "example-intake-2",
                    "endpoint_url": "http://169.254.169.254/latest",
                },
                "credentials": {
                    "access_key_id": FAKE_ACCESS,
                    "secret_access_key": FAKE_SECRET,
                },
            },
            format="json",
        )
        self.assertEqual(response.status_code, 201, response.content)
        created = OrganizationCloudBucket.objects.get(id=response.json()["id"])
        self.assertNotIn("endpoint_url", created.config or {})
        body = json.dumps(response.json())
        self.assertNotIn(FAKE_SECRET, body)

    @patch("processor.tasks.run_intake_pull_task.delay")
    def test_start_pull_api(self, mock_delay):
        mock_delay.return_value = MagicMock(id="celery-1")
        url = reverse(
            "organization-intake-pulls",
            kwargs={"organization_id": self.org.id},
        )
        response = self.client.post(
            url,
            {"system_id": self.system.id, "intake_bucket_id": self.bucket.id},
            format="json",
        )
        self.assertEqual(response.status_code, 202, response.content)
        self.assertEqual(response.json()["system_id"], self.system.id)
        mock_delay.assert_called_once()

    @patch("processor.storage_backends.intake.build_s3_client")
    def test_connection_probe_read_only(self, mock_build):
        fake = FakeS3({"a": b"1"})
        mock_build.return_value = fake
        ok, detail = test_intake_connection(
            "aws_s3",
            {"region": "us-east-1", "bucket": "example-intake-bucket"},
            {"access_key_id": FAKE_ACCESS, "secret_access_key": FAKE_SECRET},
        )
        self.assertTrue(ok)
        self.assertIn("read-only", detail.lower())
        self.assertIn("head_bucket", fake.calls)
        self.assertIn("list_objects_v2", fake.calls)
        self.assertNotIn("put_object", fake.calls)

    @patch("processor.storage_backends.intake.build_object_client")
    def test_azure_intake_probe_uses_native_client_not_boto3(self, mock_build):
        fake = FakeS3({"a": b"1"})
        mock_build.return_value = fake
        import sys
        from types import ModuleType

        fake_boto3 = ModuleType("boto3")
        fake_boto3.client = MagicMock()
        with patch.dict(sys.modules, {"boto3": fake_boto3}):
            ok, _detail = test_intake_connection(
                OrganizationCloudBucket.PROVIDER_AZURE_BLOB,
                {"account_name": "fabrikamstore", "container": "intake"},
                {"account_key": "fake"},
            )
        self.assertTrue(ok)
        mock_build.assert_called_once()
        fake_boto3.client.assert_not_called()

    def test_gcp_build_s3_client_uses_interop_endpoint(self):
        import sys
        from types import ModuleType

        fake_boto3 = ModuleType("boto3")
        fake_boto3.client = MagicMock()
        sys.modules["boto3"] = fake_boto3
        try:
            from processor.storage_backends.s3_client import build_s3_client

            build_s3_client(
                OrganizationCloudBucket.PROVIDER_GCP_GCS,
                {"region": "auto", "bucket": "example-gcs"},
                {"access_key_id": "a", "secret_access_key": "b"},
            )
            kwargs = fake_boto3.client.call_args.kwargs
            self.assertEqual(kwargs.get("endpoint_url"), "https://storage.googleapis.com")
        finally:
            sys.modules.pop("boto3", None)

    @override_settings(INTAKE_ARCHIVE_MAX_BYTES=10)
    @patch("processor.tasks.scan_and_parse_system_task.delay")
    def test_size_cap_rejects_before_download(self, mock_parse):
        fake = FakeS3(self.objects)
        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
        )
        with self._patch_client(fake):
            result = execute_intake_pull(pull)
        self.assertEqual(result.created_count, 0)
        self.assertGreaterEqual(result.rejected_count, 1)
        mock_parse.assert_not_called()
        # get_object should not have been used for the oversized zip
        # (manifest get is fine).
        zip_gets = [c for c in fake.calls if c == "get_object"]
        # Only manifest downloaded
        self.assertEqual(len(zip_gets), 1)

    def test_browse_bucket_objects_and_classification(self):
        browse_objects = {
            "intake/manifest.json": self.manifest_body,
            "intake/WS-01.contoso.com/triage.zip": self.zip_data,
            "intake/WS-01.contoso.com/disk.E01": b"EVF\x09\x0d\x0a\xff\x00",
            "intake/WS-01.contoso.com/notes.txt": b"readme",
        }
        fake = FakeS3(browse_objects)
        url = reverse(
            "organization-intake-bucket-objects",
            kwargs={"organization_id": self.org.id, "bucket_id": self.bucket.id},
        )
        with self.assertLogs("processor.storage_backends.intake", level="INFO") as captured:
            with self._patch_client(fake):
                root_res = self.client.get(url)
                sub_res = self.client.get(url, {"prefix": "WS-01.contoso.com/"})

        self.assertEqual(root_res.status_code, 200, root_res.content)
        root_data = root_res.json()
        self.assertEqual(
            root_data["folders"], [{"prefix": "WS-01.contoso.com/", "name": "WS-01.contoso.com"}]
        )
        self.assertEqual([o["name"] for o in root_data["objects"]], ["manifest.json"])
        self.assertEqual(root_data["objects"][0]["kind"], "manifest")
        self.assertFalse(root_data["objects"][0]["importable"])

        self.assertEqual(sub_res.status_code, 200, sub_res.content)
        by_name = {o["name"]: o for o in sub_res.json()["objects"]}
        self.assertEqual(by_name["triage.zip"]["kind"], "archive")
        self.assertTrue(by_name["triage.zip"]["importable"])
        self.assertEqual(by_name["disk.E01"]["kind"], "disk_image")
        self.assertTrue(by_name["disk.E01"]["importable"])
        self.assertEqual(by_name["notes.txt"]["kind"], "other")
        self.assertFalse(by_name["notes.txt"]["importable"])

        joined = "\n".join(captured.output)
        self.assertNotIn("WS-01.contoso.com", joined)
        self.assertNotIn("triage.zip", joined)
        self.assertNotIn(FAKE_SECRET, joined)

    def test_browse_bucket_rejects_path_traversal(self):
        url = reverse(
            "organization-intake-bucket-objects",
            kwargs={"organization_id": self.org.id, "bucket_id": self.bucket.id},
        )
        with self._patch_client(FakeS3(self.objects)):
            res = self.client.get(url, {"prefix": "../other-tenant/"})
        self.assertEqual(res.status_code, 400)

    @patch("processor.tasks.run_intake_pull_task.delay")
    def test_object_pull_without_manifest_defers_for_confirm(self, mock_delay):
        mock_delay.return_value = MagicMock(id="celery-obj-1")
        obj_zip = _zip_bytes(b"contoso-no-manifest")
        obj_key = "intake/WS-02.contoso.com/triage.zip"
        fake = FakeS3({obj_key: obj_zip})

        url = reverse(
            "organization-intake-pulls",
            kwargs={"organization_id": self.org.id},
        )
        res = self.client.post(
            url,
            {
                "system_id": self.system.id,
                "intake_bucket_id": self.bucket.id,
                "object_key": "WS-02.contoso.com/triage.zip",
                "defer_parsing": True,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 202, res.content)
        pull = IntakePull.objects.get(id=res.json()["id"])
        # Stored full key without double-prepending prefix.
        self.assertEqual(pull.object_key, obj_key)
        self.assertTrue(pull.defer_parsing)

        with self.assertLogs("processor.storage_backends.intake", level="INFO") as captured:
            with self._patch_client(fake):
                result = execute_intake_pull(pull)

        pull.refresh_from_db()
        self.system.refresh_from_db()
        self.assertEqual(pull.status, IntakePull.STATUS_COMPLETE)
        self.assertEqual(result.created_count, 1)
        expected_sha = hashlib.sha256(obj_zip).hexdigest()
        self.assertEqual(pull.object_sha256, expected_sha)
        self.assertEqual(self.system.status, "Awaiting Confirmation")
        self.assertEqual((self.system.ingest_progress or {}).get("phase"), "ready")
        self.assertTrue(
            SystemAcquisition.objects.filter(system=self.system, sha256=expected_sha).exists()
        )
        self.assertTrue(
            CompressedFile.objects.filter(system=self.system, sha256=expected_sha).exists()
        )

        # Confirming browse now flags this object as already_imported.
        browse_url = reverse(
            "organization-intake-bucket-objects",
            kwargs={"organization_id": self.org.id, "bucket_id": self.bucket.id},
        )
        with self._patch_client(fake):
            browse_res = self.client.get(browse_url, {"prefix": "WS-02.contoso.com/"})
        self.assertEqual(browse_res.status_code, 200)
        entry = browse_res.json()["objects"][0]
        self.assertTrue(entry["already_imported"])
        self.assertEqual(entry["imported_system_ids"], [self.system.id])

        # Log hygiene: never log hostname or object key.
        joined = "\n".join(captured.output)
        self.assertNotIn("WS-02.contoso.com", joined)
        self.assertNotIn(obj_key, joined)

    def test_object_pull_with_mismatched_sibling_manifest_rejects(self):
        bad_manifest, _ = _manifest_for("triage.zip", b"different-content")
        obj_zip = _zip_bytes(b"actual-content")
        fake = FakeS3(
            {
                "intake/sub/manifest.json": bad_manifest,
                "intake/sub/triage.zip": obj_zip,
            }
        )
        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
            object_key="intake/sub/triage.zip",
            defer_parsing=True,
        )
        with self._patch_client(fake):
            with self.assertRaises(IntakeError):
                execute_intake_pull(pull)
        pull.refresh_from_db()
        self.system.refresh_from_db()
        self.assertEqual(pull.status, IntakePull.STATUS_FAILED)
        self.assertEqual(self.system.status, "Extraction Failed")
        self.assertEqual(SystemAcquisition.objects.filter(system=self.system).count(), 0)

    @override_settings(INTAKE_ARCHIVE_MAX_BYTES=10)
    def test_object_pull_exceeds_size_cap_rejects_before_download(self):
        fake = FakeS3({"intake/big.zip": _zip_bytes(b"larger-than-10-bytes")})
        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
            object_key="intake/big.zip",
            defer_parsing=True,
        )
        with self._patch_client(fake):
            with self.assertRaises(IntakeError):
                execute_intake_pull(pull)
        self.assertNotIn("get_object", fake.calls)

    def test_object_pull_exceeds_quota_rejects_before_download(self):
        self.org.storage_limit_bytes = 5
        self.org.save(update_fields=["storage_limit_bytes"])
        fake = FakeS3({"intake/over-quota.zip": _zip_bytes(b"over-quota-payload")})
        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
            object_key="intake/over-quota.zip",
            defer_parsing=True,
        )
        with self._patch_client(fake):
            with self.assertRaises(QuotaExceededError):
                execute_intake_pull(pull)
        self.assertNotIn("get_object", fake.calls)

    @patch("processor.tasks.finalize_offline_evidence_task.delay")
    def test_confirm_offline_evidence_after_cloud_pull_uses_cloud_intake_source(self, mock_delay):
        mock_delay.return_value = MagicMock(id="finalize-1")
        self.system.status = "Awaiting Confirmation"
        self.system.save(update_fields=["status"])
        IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
            object_key="intake/WS-01.contoso.com/triage.zip",
            defer_parsing=True,
            status=IntakePull.STATUS_COMPLETE,
        )
        url = reverse("confirm-offline-evidence", kwargs={"system_id": self.system.id})
        res = self.client.post(
            url,
            {
                "name": "WS-01",
                "hostname": "WS-01",
                "os": "Windows",
                "upload_filename": "triage.zip",
                "source": "cloud_intake",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 202, res.content)
        job = AcquisitionJob.objects.get(id=res.json()["acquisition_job_id"])
        self.assertEqual(job.source, AcquisitionJob.SOURCE_CLOUD_INTAKE)

    def test_classify_disk_image_extensions_align_with_ingest(self):
        for name in (
            "disk.E01",
            "disk.ex01",
            "disk.s01",
            "disk.L01",
            "disk.lx01",
            "disk.001",
            "disk.raw",
            "disk.vmdk",
        ):
            kind, importable = classify_intake_object(name)
            self.assertEqual(kind, "disk_image", name)
            self.assertTrue(importable, name)

    @patch("processor.tasks.finalize_offline_evidence_task.delay")
    def test_disk_image_object_pull_sets_hostname_and_file_tree(self, mock_finalize):
        """Mocked S3 disk-image pull → Confirm → system hostname + listing rows."""
        mock_finalize.return_value = MagicMock(id="finalize-disk-1")
        image_key = "intake/WS-01.contoso.com/disk.E01"
        image_bytes = b"EVF\x09\x0d\x0a\xff\x00synthetic-disk-image"
        fake = FakeS3({image_key: image_bytes})

        def fake_disk_image_phase(**kwargs):
            system = kwargs["system"]
            compressed_file = kwargs["compressed_file"]
            listing_stored = DiskImageFileListing.objects.create(
                organization=system.organization,
                system=system,
                image_id=f"intake-{system.id}",
                partition_index=0,
                entry_number=5,
                sequence=1,
                full_path="/Windows/System32/config/SYSTEM",
                name="SYSTEM",
                type=DiskImageFileListing.TYPE_FILE,
                size=4096,
                is_deleted=False,
                source=DiskImageFileListing.SOURCE_MFT,
            )
            DiskImageFileListing.objects.create(
                organization=system.organization,
                system=system,
                image_id=f"intake-{system.id}",
                partition_index=0,
                entry_number=12,
                sequence=1,
                full_path="/Users/alice/Documents/notes.txt",
                name="notes.txt",
                type=DiskImageFileListing.TYPE_FILE,
                size=128,
                is_deleted=False,
                source=DiskImageFileListing.SOURCE_MFT,
            )
            system.hostname = "WS-01"
            system.os = "Windows"
            system.system_info_extracted = True
            system.system_info_source = "registry"
            system.status = "Awaiting Confirmation"
            system.ingest_progress = {
                "phase": PHASE_READY,
                "status": "Awaiting Confirmation",
            }
            system.save(
                update_fields=[
                    "hostname",
                    "os",
                    "system_info_extracted",
                    "system_info_source",
                    "status",
                    "ingest_progress",
                ]
            )
            compressed_file.status = "Extracted"
            compressed_file.extracted_file_count = 1
            compressed_file.save(update_fields=["status", "extracted_file_count"])
            return {
                "handled": True,
                "parsing_tasks": [],
                "extracted_count": 1,
                "listing_row_count": 2,
                "listing_stored": 2,
                "image_sha256": hashlib.sha256(image_bytes).hexdigest(),
                "notes": [f"listing:{listing_stored.id}"],
            }

        pull = IntakePull.objects.create(
            organization=self.org,
            system=self.system,
            cloud_bucket=self.bucket,
            initiated_by=self.staff,
            object_key=image_key,
            defer_parsing=True,
        )

        with self._patch_client(fake):
            with patch(
                "processor.disk_images.ingest.should_attempt_disk_image_ingest",
                return_value=True,
            ):
                with patch(
                    "processor.disk_images.ingest.run_extracting_image_phase",
                    side_effect=fake_disk_image_phase,
                ):
                    result = execute_intake_pull(pull)

        pull.refresh_from_db()
        self.system.refresh_from_db()
        self.assertEqual(pull.status, IntakePull.STATUS_COMPLETE)
        self.assertEqual(result.created_count, 1)
        self.assertEqual(self.system.status, "Awaiting Confirmation")
        self.assertEqual(self.system.hostname, "WS-01")
        self.assertEqual(self.system.os, "Windows")
        listing_paths = set(
            DiskImageFileListing.objects.filter(system=self.system).values_list(
                "full_path", flat=True
            )
        )
        self.assertIn("/Windows/System32/config/SYSTEM", listing_paths)
        self.assertIn("/Users/alice/Documents/notes.txt", listing_paths)

        url = reverse("confirm-offline-evidence", kwargs={"system_id": self.system.id})
        res = self.client.post(
            url,
            {
                "name": "WS-01",
                "hostname": "WS-01",
                "os": "Windows",
                "upload_filename": "disk.E01",
                "source": "cloud_intake",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 202, res.content)
        job = AcquisitionJob.objects.get(id=res.json()["acquisition_job_id"])
        self.assertEqual(job.source, AcquisitionJob.SOURCE_CLOUD_INTAKE)
        mock_finalize.assert_called_once()


class AcquisitionCloudIntakePathTests(TestCase):
    def test_cloud_intake_folder(self):
        from processor.storage_backends.edr_paths import acquisition_edr_folder

        self.assertEqual(acquisition_edr_folder("cloud_intake"), "cloud-intake")
