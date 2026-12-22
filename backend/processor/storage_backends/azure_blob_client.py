"""Azure Blob Storage via the official azure-storage-blob SDK (native API)."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, BinaryIO, Iterator

from ..models import OrganizationStorageBackend
from .azure_blob import (
    build_azure_blob_account_url,
    is_valid_azure_storage_account,
)
from .s3_client import normalize_prefix

logger = logging.getLogger(__name__)


def azure_container_name(config: dict[str, Any]) -> str:
    container = (config.get("container") or "").strip()
    if not container:
        raise ValueError("container is required in storage config.")
    return container


def _resolve_azure_credential(credentials: dict[str, str]):
    account_key = (credentials.get("account_key") or "").strip()
    sas_token = (credentials.get("sas_token") or "").strip()
    if sas_token:
        from azure.core.credentials import AzureSasCredential

        return AzureSasCredential(sas_token.lstrip("?"))
    if account_key:
        return account_key
    raise ValueError("account_key or sas_token is required for azure_blob.")


class _AzureStreamingBody:
    """S3-shaped streaming body backed by Azure download_blob().chunks()."""

    def __init__(self, downloader) -> None:
        self._downloader = downloader
        self._chunk_iter: Iterator[bytes] | None = None
        self._buffer = b""

    def read(self, amt: int = -1) -> bytes:
        if amt == 0:
            return b""
        if amt < 0:
            chunks: list[bytes] = []
            while True:
                piece = self.read(1024 * 1024)
                if not piece:
                    break
                chunks.append(piece)
            return b"".join(chunks)

        want = int(amt)
        out = bytearray()
        while len(out) < want:
            if not self._buffer:
                if self._chunk_iter is None:
                    self._chunk_iter = iter(self._downloader.chunks())
                try:
                    self._buffer = next(self._chunk_iter)
                except StopIteration:
                    break
            take = min(want - len(out), len(self._buffer))
            out.extend(self._buffer[:take])
            self._buffer = self._buffer[take:]
        return bytes(out)


def build_blob_service_client(config: dict[str, Any], credentials: dict[str, str]):
    from azure.storage.blob import BlobServiceClient

    account_name = (config.get("account_name") or "").strip()
    if not is_valid_azure_storage_account(account_name):
        raise ValueError(f"Invalid Azure storage account name: {account_name!r}")
    account_url = build_azure_blob_account_url(account_name)
    credential = _resolve_azure_credential(credentials)
    return BlobServiceClient(account_url=account_url, credential=credential)


class AzureBlobS3Adapter:
    """
    S3-shaped surface for shared upload/intake/delete helpers.

    Azure Blob Storage does not speak the S3 API; this adapter maps the small
    subset of boto3 calls used in this codebase onto azure-storage-blob.
    """

    def __init__(
        self,
        service_client,
        *,
        container_name: str,
        account_name: str,
        credential: dict[str, str],
    ) -> None:
        self._service = service_client
        self._container_name = container_name
        self._account_name = account_name
        self._credential = credential
        self._container = service_client.get_container_client(container_name)

    def head_bucket(self, Bucket: str | None = None, **_kwargs) -> None:
        self._container.get_container_properties()

    def list_objects_v2(
        self,
        Bucket: str | None = None,
        Prefix: str = "",
        Delimiter: str | None = None,
        MaxKeys: int = 1000,
        ContinuationToken: str | None = None,
        **_kwargs,
    ) -> dict[str, Any]:
        max_results = max(1, min(int(MaxKeys or 1000), 5000))
        prefix = Prefix or ""
        page_kwargs: dict[str, Any] = {
            "name_starts_with": prefix,
            "results_per_page": max_results,
        }
        # list_blobs flat listing does not accept delimiter (it is passed through to
        # HTTP and raises TypeError on azure-storage-blob 12.x). Hierarchy listing
        # uses walk_blobs -> list_blob_hierarchy_segment.
        if Delimiter:
            pager = self._container.walk_blobs(
                delimiter=Delimiter,
                **page_kwargs,
            ).by_page(continuation_token=ContinuationToken or None)
        else:
            pager = self._container.list_blobs(**page_kwargs).by_page(
                continuation_token=ContinuationToken or None
            )

        try:
            page = next(pager)
        except StopIteration:
            return {
                "Contents": [],
                "CommonPrefixes": [],
                "IsTruncated": False,
                "NextContinuationToken": None,
            }

        from azure.storage.blob import BlobPrefix

        contents: list[dict[str, Any]] = []
        common_prefixes: list[dict[str, str]] = []
        for item in page:
            if isinstance(item, BlobPrefix):
                prefix_value = getattr(item, "prefix", None) or getattr(item, "name", None) or ""
                if prefix_value:
                    common_prefixes.append({"Prefix": prefix_value})
                continue
            name = getattr(item, "name", "") or ""
            if not name or name.endswith("/"):
                continue
            last_mod = getattr(item, "last_modified", None)
            contents.append(
                {
                    "Key": name,
                    "Size": int(getattr(item, "size", 0) or 0),
                    "ETag": str(getattr(item, "etag", "") or ""),
                    "LastModified": last_mod,
                }
            )
            if len(contents) >= max_results:
                break

        continuation = pager.continuation_token
        return {
            "Contents": contents,
            "CommonPrefixes": common_prefixes,
            "IsTruncated": bool(continuation),
            "NextContinuationToken": continuation,
        }

    def head_object(self, Bucket: str | None = None, Key: str = "", **_kwargs) -> dict[str, Any]:
        props = self._container.get_blob_client(Key).get_blob_properties()
        etag = props.etag or ""
        if etag and not etag.startswith('"'):
            etag = f'"{etag}"'
        return {"ContentLength": int(props.size or 0), "ETag": etag}

    def get_object(self, Bucket: str | None = None, Key: str = "", **_kwargs) -> dict[str, Any]:
        blob = self._container.get_blob_client(Key)
        props = blob.get_blob_properties()
        downloader = blob.download_blob()
        etag = props.etag or ""
        if etag and not etag.startswith('"'):
            etag = f'"{etag}"'
        content_length = int(props.size or 0)
        return {
            "Body": _AzureStreamingBody(downloader),
            "ContentLength": content_length,
            "ETag": etag,
        }

    def put_object(
        self, Bucket: str | None = None, Key: str = "", Body: Any = None, **_kwargs
    ) -> None:
        blob = self._container.get_blob_client(Key)
        if Body is None:
            blob.upload_blob(b"", overwrite=True)
        elif hasattr(Body, "read"):
            blob.upload_blob(Body, overwrite=True)
        else:
            blob.upload_blob(Body, overwrite=True)

    def upload_fileobj(
        self,
        fileobj: BinaryIO,
        bucket: str,
        key: str,
        ExtraArgs: dict[str, Any] | None = None,
        **_kwargs,
    ) -> None:
        from azure.storage.blob import ContentSettings

        extra = ExtraArgs or {}
        content_type = extra.get("ContentType")
        kwargs: dict[str, Any] = {"overwrite": True}
        if content_type:
            kwargs["content_settings"] = ContentSettings(content_type=content_type)
        self._container.get_blob_client(key).upload_blob(fileobj, **kwargs)

    def upload_file(
        self,
        local_path: str,
        bucket: str,
        key: str,
        ExtraArgs: dict[str, Any] | None = None,
        Config: Any = None,  # noqa: ARG002 — S3 TransferConfig; Azure SDK chunks internally
        **_kwargs,
    ) -> None:
        from azure.storage.blob import ContentSettings

        extra = ExtraArgs or {}
        content_type = extra.get("ContentType")
        kwargs: dict[str, Any] = {"overwrite": True}
        if content_type:
            kwargs["content_settings"] = ContentSettings(content_type=content_type)
        with open(local_path, "rb") as handle:
            self._container.get_blob_client(key).upload_blob(handle, **kwargs)

    def download_file(self, bucket: str, key: str, dest_path: str, **_kwargs) -> None:
        blob = self._container.get_blob_client(key)
        with open(dest_path, "wb") as handle:
            blob.download_blob().readinto(handle)

    def download_fileobj(
        self,
        bucket: str,
        key: str,
        fileobj: BinaryIO,
        Callback=None,
        **_kwargs,
    ) -> None:
        """S3-shaped stream download used by ``download_object_to_fileobj`` (#538)."""
        downloader = self._container.get_blob_client(key).download_blob()
        for chunk in downloader.chunks():
            if not chunk:
                continue
            written = fileobj.write(chunk)
            if Callback is not None:
                nbytes = int(written if written is not None else len(chunk))
                Callback(nbytes)

    def delete_objects(
        self,
        Bucket: str | None = None,
        Delete: dict[str, Any] | None = None,
        **_kwargs,
    ) -> dict[str, Any]:
        objects = (Delete or {}).get("Objects") or []
        deleted: list[dict[str, str]] = []
        for entry in objects:
            key = entry.get("Key")
            if not key:
                continue
            self._container.delete_blob(key)
            deleted.append({"Key": key})
        return {"Deleted": deleted}

    def generate_presigned_url(
        self,
        ClientMethod: str,
        Params: dict[str, Any] | None = None,
        ExpiresIn: int = 3600,
        HttpMethod: str = "PUT",  # noqa: ARG002
        **_kwargs,
    ) -> str:
        if ClientMethod != "put_object":
            raise ValueError(f"Unsupported presigned client method for Azure: {ClientMethod}")
        params = Params or {}
        blob_name = str(params.get("Key") or "").strip()
        if not blob_name:
            raise ValueError("Key is required for Azure presigned upload.")
        account_key = (self._credential.get("account_key") or "").strip()
        if not account_key:
            raise ValueError("Presigned Azure uploads require account_key credentials.")
        from azure.storage.blob import BlobSasPermissions, generate_blob_sas

        expiry = datetime.now(timezone.utc) + timedelta(seconds=int(ExpiresIn or 3600))
        sas = generate_blob_sas(
            account_name=self._account_name,
            container_name=self._container_name,
            blob_name=blob_name,
            account_key=account_key,
            permission=BlobSasPermissions(create=True, write=True),
            expiry=expiry,
        )
        account_url = build_azure_blob_account_url(self._account_name)
        encoded_key = blob_name.replace(" ", "%20")
        return f"{account_url}/{self._container_name}/{encoded_key}?{sas}"


def build_azure_blob_object_client(
    config: dict[str, Any],
    credentials: dict[str, str],
) -> AzureBlobS3Adapter:
    container = azure_container_name(config)
    service = build_blob_service_client(config, credentials)
    return AzureBlobS3Adapter(
        service,
        container_name=container,
        account_name=(config.get("account_name") or "").strip(),
        credential=credentials,
    )


def azure_delete_objects_under_prefix(adapter: AzureBlobS3Adapter, prefix: str) -> int:
    deleted = 0
    list_prefix = normalize_prefix(prefix).rstrip("/")
    start = f"{list_prefix}/" if list_prefix else ""
    for blob in adapter._container.list_blobs(name_starts_with=start):
        name = getattr(blob, "name", "") or ""
        if not name or name.endswith("/"):
            continue
        adapter._container.delete_blob(name)
        deleted += 1
    return deleted


def azure_sum_prefix_bytes(adapter: AzureBlobS3Adapter, prefix: str) -> int:
    total = 0
    list_prefix = normalize_prefix(prefix).rstrip("/")
    start = f"{list_prefix}/" if list_prefix else ""
    for blob in adapter._container.list_blobs(name_starts_with=start):
        if (getattr(blob, "name", "") or "").endswith("/"):
            continue
        total += int(getattr(blob, "size", 0) or 0)
    return total


def assert_azure_provider(provider: str) -> None:
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        return
    raise ValueError(f"Expected azure_blob provider, got {provider!r}")
