"""Velociraptor collection import (issue #424, ACs 28–34, 29a, 31a, 13, 24, 14)."""

from __future__ import annotations

import gzip
import hashlib
import inspect
import io
import os
import shutil
import tarfile
import tempfile
import zipfile
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from processor.edr_connectors.velociraptor import client as vr_client
from processor.edr_connectors.velociraptor.address_policy import ResolvedEndpoint
from processor.edr_connectors.velociraptor.archive_safety import (
    UnsafeArchiveError,
    inspect_archive_file,
    inspect_zip_bytes,
)
from processor.edr_connectors.velociraptor.collections import (
    COLLECTION_CAP_MESSAGE,
    list_system_collections,
)
from processor.edr_connectors.velociraptor.fake_server import (
    FAKE_CLIENT_ID,
    FAKE_FLOW_ID,
    default_seed_rows,
    start_fake_server,
)
from processor.edr_connectors.velociraptor.import_job import (
    FILE_CAP_MESSAGE,
    create_import_job,
    execute_import_job,
    part_path_for,
)
from processor.edr_connectors.velociraptor.import_storage import (
    KIND_CUSTOMER,
    KIND_LOCAL,
    KIND_PLATFORM,
    multipart_upload_local_file,
    resolve_import_destination,
    s3_client_for_recorded_acquisition,
    velociraptor_object_key,
)
from processor.edr_connectors.velociraptor.paths import UnsafePathError, normalize_upload_path
from processor.edr_connectors.velociraptor.queries import ALLOWED_QUERIES, FORBIDDEN_WRITE_PLUGINS
from processor.integration_crypto import encrypt_secret
from processor.models import (
    AcquisitionJob,
    Organization,
    OrganizationStorageBackend,
    OrganizationVelociraptorIntegration,
    System,
    SystemAcquisition,
    UserProfile,
    VelociraptorImportedFile,
    VelociraptorIntegrationAudit,
)
from processor.storage_backends.edr_paths import acquisition_edr_folder
from processor.velociraptor_sync import sync_velociraptor_agents

_VR_TEST_KEY = Fernet.generate_key().decode()
_SYNTHETIC = b"contoso-synthetic-upload"
_SYNTHETIC_SHA = hashlib.sha256(_SYNTHETIC).hexdigest()


def _v7_tar_header(name: bytes, size: int, typeflag: bytes, linkname: bytes) -> bytes:
    """POSIX v7 tar header: no ustar magic at offset 257."""
    header = bytearray(512)
    header[0 : len(name)] = name
    header[100:108] = b"0000644\0"
    header[108:116] = b"0000000\0"
    header[116:124] = b"0000000\0"
    header[124:136] = f"{size:011o}\0".encode()
    header[136:148] = b"00000000000\0"
    header[148:156] = b"        "
    header[156:157] = typeflag
    header[157 : 157 + len(linkname)] = linkname
    checksum = sum(header)
    header[148:156] = f"{checksum:06o}\0 ".encode()
    return bytes(header)


def _old_style_tar_gz(members: list[tuple[bytes, bytes, bytes, bytes]]) -> bytes:
    raw = bytearray()
    for name, payload, typeflag, linkname in members:
        data = b"" if typeflag == b"2" else payload
        raw += _v7_tar_header(name, len(data), typeflag, linkname)
        if data:
            raw += data
            raw += b"\0" * ((512 - (len(data) % 512)) % 512)
    raw += b"\0" * 1024
    return gzip.compress(bytes(raw))


def _write_bytes(data: bytes) -> str:
    with tempfile.NamedTemporaryFile(delete=False) as handle:
        handle.write(data)
        return handle.name


_EMPTY_PLATFORM = {
    "PLATFORM_STORAGE_PROVIDER": "",
    "PLATFORM_STORAGE_BUCKET": "",
    "PLATFORM_STORAGE_ACCESS_KEY_ID": "",
    "PLATFORM_STORAGE_SECRET_ACCESS_KEY": "",
}


def _make_member(username: str, org: Organization, *, staff: bool = False) -> User:
    user = User.objects.create_user(username=username, password="pass12345", is_staff=staff)
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


class PathNormalizeTests(SimpleTestCase):
    def test_windows_drive_maps_to_content(self):
        self.assertEqual(
            normalize_upload_path(r"C:\Windows\Temp\contoso.bin"),
            "Content/C/Windows/Temp/contoso.bin",
        )

    def test_device_prefix_windows_path(self):
        self.assertEqual(
            normalize_upload_path(r"\\.\C:\Windows\Temp\contoso.bin"),
            "Content/C/Windows/Temp/contoso.bin",
        )

    def test_posix_absolute_drops_root(self):
        self.assertEqual(normalize_upload_path("/var/tmp/contoso.bin"), "var/tmp/contoso.bin")

    def test_rejects_dotdot(self):
        with self.assertRaises(UnsafePathError):
            normalize_upload_path(r"C:\Windows\..\Temp\x.bin")
        with self.assertRaises(UnsafePathError):
            normalize_upload_path("../evil.bin")

    def test_rejects_nul_and_drive_trick(self):
        with self.assertRaises(UnsafePathError):
            normalize_upload_path("foo\x00bar")
        with self.assertRaises(UnsafePathError):
            normalize_upload_path("Content/C:evil")


class ArchiveSafetyTests(SimpleTestCase):
    def test_zip_slip_member_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("../evil.txt", b"x")
        with self.assertRaises(UnsafeArchiveError):
            inspect_zip_bytes(buf.getvalue())

    def test_zip_symlink_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            info = zipfile.ZipInfo("link")
            info.external_attr = 0o120000 << 16
            archive.writestr(info, "target")
        with self.assertRaises(UnsafeArchiveError):
            inspect_zip_bytes(buf.getvalue())

    @override_settings(VELOCIRAPTOR_MAX_ARCHIVE_ENTRIES=2)
    def test_too_many_entries_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("a.txt", b"a")
            archive.writestr("b.txt", b"b")
            archive.writestr("c.txt", b"c")
        with self.assertRaises(UnsafeArchiveError):
            inspect_zip_bytes(buf.getvalue())

    @override_settings(VELOCIRAPTOR_MAX_ZIP_EXPANSION_RATIO=100)
    def test_zip_bomb_ratio_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("zeros.bin", b"\x00" * 200_000)
        with self.assertRaises(UnsafeArchiveError):
            inspect_zip_bytes(buf.getvalue())

    def test_plain_file_is_ignored(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(_SYNTHETIC)
            path = handle.name
        try:
            inspect_archive_file(path)
        finally:
            os.unlink(path)

    @override_settings(VELOCIRAPTOR_MAX_ZIP_EXPANSION_RATIO=100)
    def test_tar_gz_bomb_ratio_rejected(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as archive:
            payload = b"\x00" * 200_000
            info = tarfile.TarInfo("zeros.bin")
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
        compressed = gzip.compress(raw.getvalue())
        with tempfile.NamedTemporaryFile(delete=False, suffix=".tar.gz") as handle:
            handle.write(compressed)
            path = handle.name
        try:
            self.assertLess(len(compressed) * 100, 200_000)
            with self.assertRaises(UnsafeArchiveError):
                inspect_archive_file(path)
        finally:
            os.unlink(path)

    def test_plain_gzip_log_is_not_treated_as_tar(self):
        payload = gzip.compress(b"contoso access log line\n")
        with tempfile.NamedTemporaryFile(delete=False, suffix=".gz") as handle:
            handle.write(payload)
            path = handle.name
        try:
            inspect_archive_file(path)
        finally:
            os.unlink(path)

    def test_old_style_tar_gz_traversal_rejected(self):
        path = _write_bytes(_old_style_tar_gz([(b"../../evil.txt", b"x", b"0", b"")]))
        try:
            with self.assertRaises(UnsafeArchiveError):
                inspect_archive_file(path)
        finally:
            os.unlink(path)

    def test_old_style_tar_gz_symlink_rejected(self):
        path = _write_bytes(_old_style_tar_gz([(b"link", b"", b"2", b"target")]))
        try:
            with self.assertRaises(UnsafeArchiveError):
                inspect_archive_file(path)
        finally:
            os.unlink(path)

    @override_settings(VELOCIRAPTOR_MAX_ZIP_EXPANSION_RATIO=100)
    def test_old_style_tar_gz_bomb_rejected(self):
        payload = b"\x00" * 200_000
        compressed = _old_style_tar_gz([(b"zeros.bin", payload, b"0", b"")])
        self.assertLess(len(compressed) * 100, len(payload))
        path = _write_bytes(compressed)
        try:
            with self.assertRaises(UnsafeArchiveError):
                inspect_archive_file(path)
        finally:
            os.unlink(path)

    def test_corrupt_gzip_is_rejected(self):
        payload = bytearray(gzip.compress(b"contoso access log line\n" * 20))
        payload[10] ^= 0xFF
        path = _write_bytes(bytes(payload))
        try:
            with self.assertRaises(UnsafeArchiveError):
                inspect_archive_file(path)
        finally:
            os.unlink(path)

    def test_truncated_gzip_is_rejected(self):
        payload = gzip.compress(b"contoso access log line\n")[:8]
        path = _write_bytes(payload)
        try:
            with self.assertRaises(UnsafeArchiveError):
                inspect_archive_file(path)
        finally:
            os.unlink(path)

    def test_unreadable_tar_is_rejected(self):
        blob = bytearray(b"\x00" * 300)
        blob[257:262] = b"ustar"
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(blob)
            path = handle.name
        try:
            with self.assertRaises(UnsafeArchiveError):
                inspect_archive_file(path)
        finally:
            os.unlink(path)


class AllowlistCollectionsTests(SimpleTestCase):
    def test_uploads_and_flows_are_allowlisted_reads(self):
        self.assertIn("flows", ALLOWED_QUERIES)
        self.assertIn("uploads", ALLOWED_QUERIES)
        blob = "\n".join(ALLOWED_QUERIES.values()).lower()
        for plugin in FORBIDDEN_WRITE_PLUGINS:
            self.assertNotIn(f"{plugin.lower()}(", blob, msg=plugin)

    def test_import_job_never_calls_persist_and_upload(self):
        import processor.edr_connectors.velociraptor.import_job as mod

        src = inspect.getsource(mod)
        self.assertNotIn("persist_and_upload_acquisition", src)
        for plugin in ("collect_client", "hunt", "cancel_flow"):
            self.assertNotIn(plugin, src)

    def test_celery_task_takes_job_id_only(self):
        from processor.tasks import import_velociraptor_collection_job

        params = list(inspect.signature(import_velociraptor_collection_job.run).parameters)
        self.assertEqual(params, ["job_id"])
        src = inspect.getsource(import_velociraptor_collection_job.run)
        self.assertNotIn("api_client_yaml", src)
        self.assertNotIn("decrypt_secret", src)

    def test_velociraptor_edr_folder(self):
        self.assertEqual(acquisition_edr_folder("velociraptor"), "velociraptor")
        self.assertEqual(acquisition_edr_folder("falcon"), "falcon")


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY, **_EMPTY_PLATFORM)
class Destination29aTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Contoso", folder_path="org_contoso_vr_dest")

    def test_no_customer_record_and_no_platform_is_local(self):
        dest = resolve_import_destination(self.org)
        self.assertEqual(dest.kind, KIND_LOCAL)
        self.assertIn("this server only", dest.notice.lower())

    @override_settings(
        INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY,
        PLATFORM_STORAGE_PROVIDER="aws_s3",
        PLATFORM_STORAGE_BUCKET="platform-bucket",
        PLATFORM_STORAGE_ACCESS_KEY_ID="AKIATEST",
        PLATFORM_STORAGE_SECRET_ACCESS_KEY="secret",
        PLATFORM_STORAGE_REGION="us-east-1",
    )
    def test_no_customer_record_uses_platform(self):
        dest = resolve_import_destination(self.org)
        self.assertEqual(dest.kind, KIND_PLATFORM)
        self.assertEqual(dest.bucket, "platform-bucket")

    @override_settings(
        INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY,
        PLATFORM_STORAGE_PROVIDER="aws_s3",
        PLATFORM_STORAGE_BUCKET="platform-bucket",
        PLATFORM_STORAGE_ACCESS_KEY_ID="AKIATEST",
        PLATFORM_STORAGE_SECRET_ACCESS_KEY="secret",
        PLATFORM_STORAGE_REGION="us-east-1",
    )
    def test_unverified_customer_does_not_fall_back_to_platform(self):
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_AWS_S3,
            config={"region": "us-east-1", "bucket": "customer-bucket"},
            credentials_encrypted=encrypt_secret('{"access_key_id":"a","secret_access_key":"b"}'),
            verified_at=None,
        )
        dest = resolve_import_destination(self.org)
        self.assertEqual(dest.kind, KIND_LOCAL)
        self.assertIn("not copied to Find Evil's platform bucket", dest.notice)

    @override_settings(
        INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY,
        PLATFORM_STORAGE_PROVIDER="aws_s3",
        PLATFORM_STORAGE_BUCKET="platform-bucket",
        PLATFORM_STORAGE_ACCESS_KEY_ID="AKIATEST",
        PLATFORM_STORAGE_SECRET_ACCESS_KEY="secret",
        PLATFORM_STORAGE_REGION="us-east-1",
    )
    def test_unverified_customer_bucket_stays_local(self):
        OrganizationStorageBackend.objects.filter(organization=self.org).delete()
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_GCP_GCS,
            config={"bucket": "gcs-bucket"},
            credentials_encrypted=encrypt_secret("{}"),
            verified_at=None,
        )
        dest = resolve_import_destination(self.org)
        self.assertEqual(dest.kind, KIND_LOCAL)
        self.assertIn("not ready", dest.notice.lower())

    def test_verified_s3_customer_bucket(self):
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_AWS_S3,
            config={"region": "us-east-1", "bucket": "customer-bucket"},
            credentials_encrypted=encrypt_secret('{"access_key_id":"a","secret_access_key":"b"}'),
            verified_at=timezone.now(),
        )
        dest = resolve_import_destination(self.org)
        self.assertEqual(dest.kind, KIND_CUSTOMER)
        self.assertEqual(dest.bucket, "customer-bucket")
        self.assertEqual(dest.storage_provider, SystemAcquisition.STORAGE_PROVIDER_CUSTOMER)

    def test_multipart_transfer_config_for_file_above_threshold(self):
        resolved = MagicMock()
        client = MagicMock()
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"x" * 64)
            path = handle.name
        try:
            with patch(
                "processor.edr_connectors.velociraptor.import_storage._s3_client_for_resolved",
                return_value=(client, "bucket"),
            ):
                multipart_upload_local_file(resolved, path, "key", multipart_threshold=16)
            config = client.upload_file.call_args.kwargs["Config"]
            self.assertEqual(config.multipart_threshold, 16)
            self.assertGreater(os.path.getsize(path), config.multipart_threshold)
        finally:
            os.unlink(path)

    def test_object_key_uses_velociraptor_folder(self):
        system = System.objects.create(organization=self.org, name="WS-01", folder_path="WS-01")
        key = velociraptor_object_key(
            self.org, system, FAKE_FLOW_ID, "Content/C/Windows/Temp/contoso.bin"
        )
        self.assertIn("/acquisitions/velociraptor/", key)
        self.assertIn(FAKE_FLOW_ID, key)
        self.assertNotIn("/falcon/", key)


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY, **_EMPTY_PLATFORM)
class CollectionImportPipelineTests(TestCase):
    def setUp(self):
        cache.clear()
        self.media = tempfile.mkdtemp(prefix="vr_col_")
        self.addCleanup(shutil.rmtree, self.media, True)
        media = override_settings(MEDIA_ROOT=self.media)
        media.enable()
        self.addCleanup(media.disable)

        self.organization = Organization.objects.create(
            name="Contoso", folder_path="org_contoso_vr_col"
        )
        self.org_b = Organization.objects.create(name="Fabrikam", folder_path="org_fabrikam_vr_col")
        self.member = _make_member("vr_col_member", self.organization)
        self.member_b = _make_member("vr_col_member_b", self.org_b)
        self.api = APIClient()
        self.base = f"/api/organizations/{self.organization.id}/integrations/velociraptor"
        self.server = start_fake_server()
        self.yaml_text = self.server.api_client_yaml_bytes().decode("utf-8")
        self.addCleanup(self.server.stop)
        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=self.server.host,
            dial_host=self.server.host,
            port=self.server.port,
            checked_addresses=(self.server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))
        self.system = System.objects.create(
            organization=self.organization,
            name="WS-01",
            folder_path="ws01_vr_col",
            system_metadata={"velociraptor": {"client_id": FAKE_CLIENT_ID}},
        )
        self.integration = OrganizationVelociraptorIntegration.objects.create(
            organization=self.organization,
            server_address=self.server.host,
            api_port=self.server.port,
            api_client_yaml_encrypted=encrypt_secret(self.yaml_text),
            api_client_name="fe-test",
        )
        delay = patch("processor.tasks.import_velociraptor_collection_job.delay")
        self.mock_delay = delay.start()
        self.addCleanup(delay.stop)
        parse = patch("processor.tasks.scan_and_parse_system_task.delay")
        self.mock_parse = parse.start()
        self.mock_parse.return_value = MagicMock(id="parse-task-1")
        self.addCleanup(parse.stop)

    def _client(self):
        from processor.edr_connectors.velociraptor.import_job import client_for_integration

        return client_for_integration(self.integration)

    def test_list_one_system_finished_collections(self):
        payload = list_system_collections(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            client=self._client(),
        )
        self.assertEqual(payload["count"], 1)
        row = payload["collections"][0]
        self.assertEqual(row["flow_id"], FAKE_FLOW_ID)
        self.assertEqual(row["client_id"], FAKE_CLIENT_ID)
        self.assertEqual(row["system_id"], self.system.id)
        self.assertIn("Windows.KapeFiles.Targets", row["artifacts"])
        self.assertEqual(row["creator"], "contoso.analyst")
        self.assertFalse(row["import_disabled"])
        self.assertEqual(payload["storage"]["kind"], KIND_LOCAL)

    def test_list_does_not_include_other_client_flows(self):
        rows = default_seed_rows()
        rows["flows"].append(
            {
                "session_id": "F.OTHER0001",
                "client_id": "C.other00000002",
                "state": "FINISHED",
                "artifacts_with_results": ["Linux.Sys.Pslist"],
                "total_uploaded_files": 1,
                "total_uploaded_bytes": 99,
            }
        )
        self.server.scenario.query_rows = rows
        payload = list_system_collections(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            client=self._client(),
        )
        ids = {row["flow_id"] for row in payload["collections"]}
        self.assertEqual(ids, {FAKE_FLOW_ID})

    def test_listed_over_cap_disables_import_and_post_400(self):
        self.integration.max_collection_bytes = 10
        self.integration.save(update_fields=["max_collection_bytes", "updated_at"])
        payload = list_system_collections(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            client=self._client(),
        )
        self.assertTrue(payload["collections"][0]["import_disabled"])
        self.assertEqual(
            payload["collections"][0]["import_disabled_reason"], COLLECTION_CAP_MESSAGE
        )

        self.api.force_authenticate(user=self.member)
        res = self.api.post(
            f"{self.base}/systems/{self.system.id}/collections/{FAKE_FLOW_ID}/import/"
        )
        self.assertEqual(res.status_code, 400, res.content)
        self.assertIn("per-collection", res.json()["error"])

    def test_import_stores_locally_and_never_uses_falcon_put(self):
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        self.assertEqual(job.source, AcquisitionJob.SOURCE_EDR)
        self.assertEqual(job.provider, AcquisitionJob.PROVIDER_VELOCIRAPTOR)
        self.assertEqual(job.provenance_client_id, FAKE_CLIENT_ID)
        self.assertEqual(job.provenance_flow_id, FAKE_FLOW_ID)

        with patch("processor.storage_backends.upload.persist_and_upload_acquisition") as persist:
            result = execute_import_job(job, client=vr)
            persist.assert_not_called()

        self.assertEqual(result["status"], AcquisitionJob.STATUS_COMPLETE)
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_COMPLETE)
        acq = SystemAcquisition.objects.get(job=job)
        self.assertEqual(acq.sha256, _SYNTHETIC_SHA)
        self.assertEqual(acq.size_bytes, len(_SYNTHETIC))
        self.assertTrue(os.path.isfile(acq.local_path))
        with open(acq.local_path, "rb") as handle:
            self.assertEqual(handle.read(), _SYNTHETIC)
        imported = VelociraptorImportedFile.objects.get(
            organization=self.organization,
            flow_id=FAKE_FLOW_ID,
            normalized_path="Content/C/Windows/Temp/contoso.bin",
        )
        self.assertTrue(imported.uploaded)
        self.assertEqual(imported.sha256, _SYNTHETIC_SHA)
        self.assertFalse(imported.part_path)
        self.mock_parse.assert_called_once()
        args, kwargs = self.mock_parse.call_args
        self.assertEqual(args[0], self.system.id)
        self.assertEqual(args[1], job.id)

    def test_idempotent_skip_same_size_and_sha(self):
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        execute_import_job(job, client=vr)
        first_count = SystemAcquisition.objects.filter(job=job).count()

        job2 = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job2, client=vr)
        self.assertEqual(result["summary"]["skipped"], 1)
        self.assertEqual(result["summary"]["succeeded"], 0)
        self.assertEqual(
            SystemAcquisition.objects.filter(system=self.system, status="success").count(),
            first_count,
        )

    def test_changed_size_refetches(self):
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        execute_import_job(job, client=vr)
        imported = VelociraptorImportedFile.objects.get(
            organization=self.organization, flow_id=FAKE_FLOW_ID
        )
        imported.size_bytes = 1
        imported.sha256 = "deadbeef"
        imported.save(update_fields=["size_bytes", "sha256", "updated_at"])

        new_bytes = b"contoso-changed-upload-xx"
        self.server.scenario.vfs_data = new_bytes
        self.server.scenario.query_rows["uploads"][0]["Size"] = len(new_bytes)
        job2 = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job2, client=vr)
        self.assertEqual(result["summary"]["succeeded"], 1)
        imported.refresh_from_db()
        self.assertEqual(imported.size_bytes, len(new_bytes))
        self.assertEqual(imported.sha256, hashlib.sha256(new_bytes).hexdigest())

    def test_file_over_cap_is_skipped(self):
        self.integration.max_file_bytes = 10
        self.integration.save(update_fields=["max_file_bytes", "updated_at"])
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["summary"]["skipped"], 1)
        self.assertEqual(result["summary"]["files"][0]["message"], FILE_CAP_MESSAGE)

    def test_running_bytes_cap_aborts_remaining(self):
        self.server.scenario.query_rows["uploads"].append(
            {
                "ClientId": FAKE_CLIENT_ID,
                "FlowId": FAKE_FLOW_ID,
                "Components": ["uploads", "second.bin"],
                "client_path": r"C:\Windows\Temp\second.bin",
                "Size": 24,
            }
        )
        self.server.scenario.query_rows["flows"][0]["total_uploaded_files"] = 2
        # Listed total stays under the cap so Import is allowed; running bytes abort.
        self.server.scenario.query_rows["flows"][0]["total_uploaded_bytes"] = 20
        self.integration.max_collection_bytes = 30
        self.integration.save(update_fields=["max_collection_bytes", "updated_at"])
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_FAILED)
        self.assertEqual(result["error"], COLLECTION_CAP_MESSAGE)
        self.assertGreaterEqual(
            SystemAcquisition.objects.filter(job=job, status="success").count(), 1
        )

    def test_unsafe_path_fails_that_file(self):
        self.server.scenario.query_rows["uploads"] = [
            {
                "ClientId": FAKE_CLIENT_ID,
                "FlowId": FAKE_FLOW_ID,
                "Components": ["..", "evil.bin"],
                "client_path": "../evil.bin",
                "Size": 24,
            }
        ]
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_FAILED)
        self.assertEqual(result["summary"]["failed"], 1)

    def test_quota_aborts_with_admin_message(self):
        self.organization.storage_limit_bytes = 10
        self.organization.save(update_fields=["storage_limit_bytes"])
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_FAILED)
        self.assertIn("storage quota", result["error"].lower())

    def test_multipart_used_for_customer_bucket(self):
        OrganizationStorageBackend.objects.create(
            organization=self.organization,
            provider=OrganizationStorageBackend.PROVIDER_AWS_S3,
            config={"region": "us-east-1", "bucket": "customer-bucket"},
            credentials_encrypted=encrypt_secret('{"access_key_id":"a","secret_access_key":"b"}'),
            verified_at=timezone.now(),
        )
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        self.assertEqual((job.summary or {}).get("storage_kind"), KIND_CUSTOMER)
        with (
            patch(
                "processor.edr_connectors.velociraptor.import_job.multipart_upload_local_file"
            ) as upload,
            patch(
                "processor.edr_connectors.velociraptor.import_job.head_uploaded_size",
                return_value=len(_SYNTHETIC),
            ),
        ):
            result = execute_import_job(job, client=vr)
        upload.assert_called_once()
        self.assertEqual(result["status"], AcquisitionJob.STATUS_COMPLETE)
        acq = SystemAcquisition.objects.get(job=job)
        self.assertEqual(acq.storage_provider, SystemAcquisition.STORAGE_PROVIDER_CUSTOMER)
        self.assertEqual(acq.storage_bucket, "customer-bucket")
        self.assertIn("/acquisitions/velociraptor/", acq.cloud_object_key)

    def test_recorded_download_uses_stored_bucket_not_resolver(self):
        acq = SystemAcquisition.objects.create(
            system=self.system,
            organization=self.organization,
            remote_path=r"C:\Windows\Temp\contoso.bin",
            local_filename="contoso.bin",
            sha256=_SYNTHETIC_SHA,
            size_bytes=len(_SYNTHETIC),
            cloud_object_key="find-evil/org/sys/acquisitions/velociraptor/F.x/contoso.bin",
            cloud_uploaded_at=timezone.now(),
            storage_provider=SystemAcquisition.STORAGE_PROVIDER_PLATFORM,
            storage_bucket="recorded-bucket",
        )
        mock_client = MagicMock()
        with (
            patch(
                "processor.edr_connectors.velociraptor.import_storage.get_platform_storage_config",
                return_value=(
                    "aws_s3",
                    {"bucket": "today-platform-bucket", "region": "us-east-1"},
                    {"access_key_id": "a", "secret_access_key": "b"},
                ),
            ),
            patch(
                "processor.edr_connectors.velociraptor.import_storage.build_object_client",
                return_value=mock_client,
            ) as build,
        ):
            client, bucket = s3_client_for_recorded_acquisition(acq)
        self.assertEqual(bucket, "recorded-bucket")
        self.assertIs(client, mock_client)
        config = build.call_args[0][1]
        self.assertEqual(config["bucket"], "recorded-bucket")
        self.assertNotEqual(config["bucket"], "today-platform-bucket")

    def test_api_list_and_import_audit(self):
        self.api.force_authenticate(user=self.member)
        listed = self.api.get(f"{self.base}/systems/{self.system.id}/collections/")
        self.assertEqual(listed.status_code, 200, listed.content)
        self.assertEqual(listed.json()["count"], 1)

        res = self.api.post(
            f"{self.base}/systems/{self.system.id}/collections/{FAKE_FLOW_ID}/import/"
        )
        self.assertEqual(res.status_code, 202, res.content)
        body = res.json()
        self.assertTrue(body["ok"])
        self.assertTrue(body["import_queued"])
        job_id = body["acquisition_job_id"]
        self.mock_delay.assert_called_once_with(job_id)
        audit = VelociraptorIntegrationAudit.objects.get(
            organization=self.organization,
            action=VelociraptorIntegrationAudit.ACTION_COLLECTION_IMPORT,
        )
        self.assertEqual(audit.actor_id, self.member.id)
        self.assertEqual(audit.client_id, FAKE_CLIENT_ID)
        self.assertEqual(audit.flow_id, FAKE_FLOW_ID)
        blob = str(audit.details)
        self.assertNotIn("BEGIN ", blob)
        self.assertNotIn("PRIVATE KEY", blob)
        self.assertNotIn(self.yaml_text[:32], blob)

    def test_org_isolation(self):
        self.api.force_authenticate(user=self.member_b)
        listed = self.api.get(f"{self.base}/systems/{self.system.id}/collections/")
        self.assertIn(listed.status_code, (403, 404))
        imported = self.api.post(
            f"{self.base}/systems/{self.system.id}/collections/{FAKE_FLOW_ID}/import/"
        )
        self.assertIn(imported.status_code, (403, 404))

        other_system = System.objects.create(
            organization=self.org_b,
            name="HOST-A",
            folder_path="host_a_vr_col",
            system_metadata={"velociraptor": {"client_id": FAKE_CLIENT_ID}},
        )
        OrganizationVelociraptorIntegration.objects.create(
            organization=self.org_b,
            server_address=self.server.host,
            api_port=self.server.port,
            api_client_yaml_encrypted=encrypt_secret(self.yaml_text),
            api_client_name="fe-test",
        )
        own = self.api.get(
            f"/api/organizations/{self.org_b.id}/integrations/velociraptor"
            f"/systems/{self.system.id}/collections/"
        )
        self.assertEqual(own.status_code, 404)
        own_ok = self.api.get(
            f"/api/organizations/{self.org_b.id}/integrations/velociraptor"
            f"/systems/{other_system.id}/collections/"
        )
        self.assertEqual(own_ok.status_code, 200, own_ok.content)

    def test_delete_connection_keeps_evidence(self):
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        execute_import_job(job, client=vr)
        acq_id = SystemAcquisition.objects.get(job=job).id
        imported_id = VelociraptorImportedFile.objects.get(
            organization=self.organization, flow_id=FAKE_FLOW_ID
        ).id
        job_id = job.id
        self.integration.delete()
        self.assertTrue(SystemAcquisition.objects.filter(id=acq_id).exists())
        self.assertTrue(VelociraptorImportedFile.objects.filter(id=imported_id).exists())
        self.assertTrue(AcquisitionJob.objects.filter(id=job_id).exists())
        self.assertTrue(System.objects.filter(id=self.system.id).exists())

    def _customer_bucket(self):
        OrganizationStorageBackend.objects.create(
            organization=self.organization,
            provider=OrganizationStorageBackend.PROVIDER_AWS_S3,
            config={"region": "us-east-1", "bucket": "customer-bucket"},
            credentials_encrypted=encrypt_secret('{"access_key_id":"a","secret_access_key":"b"}'),
            verified_at=timezone.now(),
        )

    def test_same_basename_files_keep_distinct_local_copies(self):
        alice = b"alice-ntuser-bytes"
        bob = b"bob-ntuser-bytes!!"
        self.server.scenario.query_rows["uploads"] = [
            {
                "ClientId": FAKE_CLIENT_ID,
                "FlowId": FAKE_FLOW_ID,
                "Components": ["uploads", "alice"],
                "client_path": r"C:\Users\alice\NTUSER.DAT",
                "Size": len(alice),
            },
            {
                "ClientId": FAKE_CLIENT_ID,
                "FlowId": FAKE_FLOW_ID,
                "Components": ["uploads", "bob"],
                "client_path": r"C:\Users\bob\NTUSER.DAT",
                "Size": len(bob),
            },
        ]
        self.server.scenario.query_rows["flows"][0]["total_uploaded_files"] = 2
        self.server.scenario.query_rows["flows"][0]["total_uploaded_bytes"] = len(alice) + len(bob)
        self.server.scenario.vfs_files = {
            "uploads/alice": alice,
            "uploads/bob": bob,
        }
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_COMPLETE)
        rows = list(SystemAcquisition.objects.filter(job=job, status="success").order_by("id"))
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0].local_path, rows[1].local_path)
        contents = []
        for row in rows:
            self.assertIn("Content/C/Users/", row.local_path.replace("\\", "/"))
            with open(row.local_path, "rb") as handle:
                contents.append(handle.read())
            self.assertEqual(hashlib.sha256(contents[-1]).hexdigest(), row.sha256)
        self.assertEqual(set(contents), {alice, bob})
        raw_folder = (job.summary or {}).get("raw_folder") or result["summary"].get("raw_folder")
        job.refresh_from_db()
        raw_folder = (job.summary or {}).get("raw_folder")
        staged = []
        for root, _dirs, files in os.walk(raw_folder):
            for name in files:
                if name == "NTUSER.DAT":
                    with open(os.path.join(root, name), "rb") as handle:
                        staged.append(handle.read())
        self.assertEqual(set(staged), {alice, bob})

    def test_part_paths_differ_for_equal_length_names(self):
        left = "Content/C/Users/aaaa/NTUSER.DAT"
        right = "Content/C/Users/bbbb/NTUSER.DAT"
        self.assertEqual(len(left), len(right))
        self.assertNotEqual(
            part_path_for("/tmp/vr", 9, left),
            part_path_for("/tmp/vr", 9, right),
        )

    def test_plain_gzip_log_imports_successfully(self):
        payload = gzip.compress(b"contoso access log line\n")
        self.server.scenario.vfs_data = payload
        self.server.scenario.query_rows["uploads"][0]["client_path"] = (
            r"C:\Windows\Temp\access.log.gz"
        )
        self.server.scenario.query_rows["uploads"][0]["Size"] = len(payload)
        self.server.scenario.query_rows["flows"][0]["total_uploaded_bytes"] = len(payload)
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_COMPLETE)
        acq = SystemAcquisition.objects.get(job=job, status="success")
        self.assertEqual(acq.size_bytes, len(payload))
        self.assertEqual(acq.sha256, hashlib.sha256(payload).hexdigest())
        with open(acq.local_path, "rb") as handle:
            self.assertEqual(handle.read(), payload)

    def test_corrupt_gzip_fails_only_that_file(self):
        corrupt = bytearray(gzip.compress(b"contoso access log line\n" * 20))
        corrupt[10] ^= 0xFF
        corrupt_bytes = bytes(corrupt)
        components = [
            "clients",
            FAKE_CLIENT_ID,
            "collections",
            FAKE_FLOW_ID,
            "uploads",
            "C:",
            "Windows",
            "Temp",
            "access.log.gz",
        ]
        self.server.scenario.query_rows["uploads"].append(
            {
                "ClientId": FAKE_CLIENT_ID,
                "FlowId": FAKE_FLOW_ID,
                "Components": components,
                "client_path": r"C:\Windows\Temp\access.log.gz",
                "Size": len(corrupt_bytes),
            }
        )
        self.server.scenario.query_rows["flows"][0]["total_uploaded_files"] = 2
        self.server.scenario.query_rows["flows"][0]["total_uploaded_bytes"] = len(_SYNTHETIC) + len(
            corrupt_bytes
        )
        self.server.scenario.vfs_files = {"/".join(components): corrupt_bytes}
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_PARTIAL)
        self.assertEqual(result["summary"]["failed"], 1)
        self.assertEqual(result["summary"]["succeeded"], 1)
        self.assertEqual(
            SystemAcquisition.objects.filter(job=job, status="success").count(),
            1,
        )
        failed = [row for row in result["summary"]["files"] if row["status"] == "failed"]
        self.assertEqual(len(failed), 1)
        self.assertIn("could not be read", failed[0]["message"].lower())

    def test_listed_size_smaller_than_file_stores_full_bytes(self):
        actual = b"contoso-synthetic-upload-full"
        self.server.scenario.vfs_data = actual
        self.server.scenario.query_rows["uploads"][0]["Size"] = 4
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_COMPLETE)
        acq = SystemAcquisition.objects.get(job=job)
        self.assertEqual(acq.size_bytes, len(actual))
        with open(acq.local_path, "rb") as handle:
            self.assertEqual(handle.read(), actual)

    def test_kept_part_is_reused_on_resume(self):
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        normalized = "Content/C/Windows/Temp/contoso.bin"
        from processor.falcon_acquire import ensure_acquisitions_dir

        tmp_dir = os.path.join(ensure_acquisitions_dir(self.system), f".vr_import_{job.id}")
        os.makedirs(tmp_dir, exist_ok=True)
        part = part_path_for(tmp_dir, job.id, normalized)
        with open(part, "wb") as handle:
            handle.write(_SYNTHETIC)
        VelociraptorImportedFile.objects.create(
            organization=self.organization,
            client_id=FAKE_CLIENT_ID,
            flow_id=FAKE_FLOW_ID,
            normalized_path=normalized,
            uploaded=False,
            part_path=part,
            job=job,
        )
        self.server.scenario.vfs_data = b"should-not-be-downloaded"
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_COMPLETE)
        acq = SystemAcquisition.objects.get(job=job)
        with open(acq.local_path, "rb") as handle:
            self.assertEqual(handle.read(), _SYNTHETIC)

    def test_upload_failure_keeps_part_and_continues(self):
        self._customer_bucket()
        other = b"second-upload-bytes"
        self.server.scenario.query_rows["uploads"].append(
            {
                "ClientId": FAKE_CLIENT_ID,
                "FlowId": FAKE_FLOW_ID,
                "Components": ["uploads", "second.bin"],
                "client_path": r"C:\Windows\Temp\second.bin",
                "Size": len(other),
            }
        )
        self.server.scenario.query_rows["flows"][0]["total_uploaded_files"] = 2
        self.server.scenario.query_rows["flows"][0]["total_uploaded_bytes"] = len(_SYNTHETIC) + len(
            other
        )
        self.server.scenario.vfs_files = {"uploads/second.bin": other}
        calls = {"n": 0}

        def flaky(*_args, **_kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("upload failed")

        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        with (
            patch(
                "processor.edr_connectors.velociraptor.import_job.multipart_upload_local_file",
                side_effect=flaky,
            ),
            patch(
                "processor.edr_connectors.velociraptor.import_job.head_uploaded_size",
                return_value=len(other),
            ),
        ):
            result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_PARTIAL)
        self.assertEqual(result["summary"]["failed"], 1)
        self.assertEqual(result["summary"]["succeeded"], 1)
        failed = VelociraptorImportedFile.objects.get(
            organization=self.organization,
            normalized_path="Content/C/Windows/Temp/contoso.bin",
        )
        self.assertFalse(failed.uploaded)
        self.assertTrue(failed.part_path and os.path.isfile(failed.part_path))
        ok = VelociraptorImportedFile.objects.get(
            organization=self.organization,
            normalized_path="Content/C/Windows/Temp/second.bin",
        )
        self.assertTrue(ok.uploaded)

    def test_collection_cap_boundary_listed_and_running(self):
        size = len(_SYNTHETIC)
        self.server.scenario.query_rows["flows"][0]["total_uploaded_bytes"] = size
        self.integration.max_collection_bytes = size
        self.integration.save(update_fields=["max_collection_bytes", "updated_at"])
        payload = list_system_collections(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            client=self._client(),
        )
        self.assertFalse(payload["collections"][0]["import_disabled"])
        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result = execute_import_job(job, client=vr)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_COMPLETE)

        self.integration.max_collection_bytes = size - 1
        self.integration.save(update_fields=["max_collection_bytes", "updated_at"])
        payload = list_system_collections(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            client=self._client(),
        )
        self.assertTrue(payload["collections"][0]["import_disabled"])

        extra = b"z"
        self.integration.max_collection_bytes = size
        self.integration.save(update_fields=["max_collection_bytes", "updated_at"])
        self.server.scenario.query_rows["uploads"].append(
            {
                "ClientId": FAKE_CLIENT_ID,
                "FlowId": FAKE_FLOW_ID,
                "Components": ["uploads", "extra.bin"],
                "client_path": r"C:\Windows\Temp\extra.bin",
                "Size": len(extra),
            }
        )
        self.server.scenario.query_rows["flows"][0]["total_uploaded_bytes"] = size
        self.server.scenario.vfs_files = {"uploads/extra.bin": extra}
        VelociraptorImportedFile.objects.filter(organization=self.organization).delete()
        job2 = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        result2 = execute_import_job(job2, client=vr)
        self.assertEqual(result2["status"], AcquisitionJob.STATUS_FAILED)
        self.assertEqual(result2["error"], COLLECTION_CAP_MESSAGE)

    def test_recorded_download_removes_temp_file(self):
        acq = SystemAcquisition.objects.create(
            system=self.system,
            organization=self.organization,
            remote_path=r"C:\Windows\Temp\contoso.bin",
            local_filename="contoso.bin",
            sha256=_SYNTHETIC_SHA,
            size_bytes=len(_SYNTHETIC),
            cloud_object_key="find-evil/org/sys/acquisitions/velociraptor/F.x/contoso.bin",
            cloud_uploaded_at=timezone.now(),
            storage_provider=SystemAcquisition.STORAGE_PROVIDER_PLATFORM,
            storage_bucket="recorded-bucket",
            status=SystemAcquisition.STATUS_SUCCESS,
        )
        created = {}
        real_named = tempfile.NamedTemporaryFile

        def capture(*args, **kwargs):
            tmp = real_named(*args, **kwargs)
            created["path"] = tmp.name
            return tmp

        def write_bytes(_acquisition, dest):
            with open(dest, "wb") as handle:
                handle.write(_SYNTHETIC)

        self.api.force_authenticate(user=self.member)
        with (
            patch("tempfile.NamedTemporaryFile", side_effect=capture),
            patch(
                "processor.edr_connectors.velociraptor.import_storage.download_recorded_object_to_path",
                side_effect=write_bytes,
            ),
        ):
            res = self.api.get(f"/api/systems/{self.system.id}/acquisitions/{acq.id}/download/")
            self.assertEqual(res.status_code, 200)
            body = b"".join(res.streaming_content)
            res.close()
        self.assertEqual(body, _SYNTHETIC)
        self.assertIn("path", created)
        self.assertFalse(os.path.exists(created["path"]))

    def test_unknown_flow_is_400(self):
        self.api.force_authenticate(user=self.member)
        res = self.api.post(f"{self.base}/systems/{self.system.id}/collections/F.MISSING/import/")
        self.assertEqual(res.status_code, 400, res.content)

    def test_celery_task_executes_from_job_id(self):
        from processor.tasks import import_velociraptor_collection_job

        vr = self._client()
        job = create_import_job(
            case=self.organization,
            system=self.system,
            integration=self.integration,
            flow_id=FAKE_FLOW_ID,
            initiated_by=self.member,
            client=vr,
        )
        import_velociraptor_collection_job.run(job.id)
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_COMPLETE)


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY, **_EMPTY_PLATFORM)
class FalconRegressionTests(TestCase):
    def test_sync_still_links_client_id(self):
        org = Organization.objects.create(name="Contoso", folder_path="org_contoso_vr_falcon")
        server = start_fake_server()
        self.addCleanup(server.stop)
        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=server.host,
            dial_host=server.host,
            port=server.port,
            checked_addresses=(server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))
        integration = OrganizationVelociraptorIntegration.objects.create(
            organization=org,
            server_address=server.host,
            api_port=server.port,
            api_client_yaml_encrypted=encrypt_secret(
                server.api_client_yaml_bytes().decode("utf-8")
            ),
            api_client_name="fe-test",
        )
        sync_velociraptor_agents(org, integration)
        system = System.objects.get(organization=org, name="WS-01")
        self.assertEqual(
            (system.system_metadata or {}).get("velociraptor", {}).get("client_id"),
            FAKE_CLIENT_ID,
        )
        self.assertEqual(acquisition_edr_folder("falcon"), "falcon")
