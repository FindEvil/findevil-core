import asyncio
import bz2
import gzip
import json
import logging
import os
import re
import shutil
import tarfile
import tempfile
import threading
import time
import zipfile
from datetime import datetime
from pathlib import Path

import git
import rarfile
import requests
import yaml
from asgiref.sync import async_to_sync
from celery.result import AsyncResult
from channels.layers import get_channel_layer
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.core.files.storage import default_storage
from django.db.models import F, Max, Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods
from rest_framework import status, viewsets
from rest_framework.decorators import action, api_view, parser_classes, permission_classes
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import IsAdminUser, IsAuthenticated
from rest_framework.response import Response

from .edition import CORE_ORGANIZATION_LIMIT_CODE, check_can_create_organization
from .es_indices import CASE_ARTIFACT_ES_INDICES
from .file_identification import apply_parsers, identify_file
from .forms import CompressedFileForm, OrganizationForm, SystemForm
from .identity_artifacts import (
    EMPTY_REASON_GROUPS,
    EMPTY_REASON_PRIVILEGES,
    EMPTY_REASON_RDP,
    get_case_name_for_es,
    get_es_client,
    has_high_privilege,
    normalize_username_canonical,
    query_identity_sessions,
    query_session_events_with_meta,
    query_user_activity,
    resolve_identities_for_session_id,
)
from .models import (
    CompressedFile,
    Detection,
    DetectionGroup,
    DetectionRepository,
    FileScanner,
    Organization,
    OrganizationIdentity,
    ProcessedFile,
    RecordComment,
    System,
    UserProfile,
    VaultFile,
)
from .scanner_discovery import get_scanner_config
from .serializers import (
    CurrentUserSerializer,
    FileScannerSerializer,
    OrganizationIdentitySerializer,
    OrganizationSerializer,
    RecordCommentSerializer,
    SystemListSerializer,
    SystemSerializer,
    annotate_systems_for_list,
    organization_queryset_with_prefetches,
)
from .tenant_es import scope_search_body_for_user
from .tenant_permissions import (
    UNASSIGNED_FORBIDDEN_BODY,
    check_detection_group_access,
    check_org_access,
    check_staff_access,
    check_system_access,
    check_tenant_assigned,
    detection_groups_for_user,
    get_user_organization_id,
    is_staff_user,
    progress_group_for_system,
)

logger = logging.getLogger(__name__)


@api_view(["GET", "PATCH"])
@permission_classes([IsAuthenticated])
@parser_classes([JSONParser, MultiPartParser, FormParser])
def current_user(request):
    profile, _ = UserProfile.get_or_create_for_user(request.user)
    if request.method == "GET":
        serializer = CurrentUserSerializer(request.user, context={"request": request})
        return Response(serializer.data)
    # PATCH — optional JSON fields + optional multipart avatar file
    if request.FILES.get("avatar"):
        profile.avatar = request.FILES["avatar"]
        profile.save()
    data = request.data.copy() if hasattr(request.data, "copy") else dict(request.data)
    if hasattr(data, "pop"):
        data.pop("avatar", None)
    serializer = CurrentUserSerializer(
        request.user,
        data=data,
        partial=True,
        context={"request": request},
    )
    if serializer.is_valid():
        serializer.save()
        request.user.refresh_from_db()
        return Response(CurrentUserSerializer(request.user, context={"request": request}).data)
    return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


@login_required
def home(request):
    if is_staff_user(request.user):
        cases = Organization.objects.all()
    else:
        user_org_id = get_user_organization_id(request.user)
        if user_org_id is None:
            cases = Organization.objects.none()
        else:
            cases = Organization.objects.filter(id=user_org_id)
    return render(request, "processor/home.html", {"cases": cases})


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def create_case(request):
    """Legacy organization create page. Staff only, same as organization_list POST."""
    if denied := check_staff_access(request, "create_case"):
        return denied
    if request.method == "POST":
        allowed, limit_message = check_can_create_organization()
        if not allowed:
            return Response(
                {"error": limit_message, "code": CORE_ORGANIZATION_LIMIT_CODE},
                status=status.HTTP_403_FORBIDDEN,
            )
        form = OrganizationForm(request.POST)
        if form.is_valid():
            case = form.save()
            _ensure_organization_folder_path(case)
            return redirect("organization_detail_page", case_id=case.id)
    else:
        form = OrganizationForm()
    return render(request, "processor/create_case.html", {"form": form})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_detail_page(request, case_id):
    if denied := check_org_access(request, case_id, "organization_detail_page"):
        return denied
    case = get_object_or_404(Organization, id=case_id)
    systems = case.systems.all()
    evidence = case.files.all()  # Changed from case.evidence.all()

    for system in systems:
        system.file_count = system.files.count()

    for file in evidence:
        if file.status == "Completed" and file.extracted_path:
            file_count = sum([len(files) for r, d, files in os.walk(file.extracted_path)])
            file.extracted_count = file_count
        else:
            file.extracted_count = 0

    return render(
        getattr(request, "_request", request),
        "processor/case_detail.html",
        {"case": case, "organization": case, "systems": systems, "evidence": evidence},
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def upload_evidence(request, case_id):
    if denied := check_org_access(request, case_id, "upload_evidence"):
        return denied
    case = get_object_or_404(Organization, id=case_id)
    system_id = request.GET.get("system_id")
    system = None
    if system_id:
        system = get_object_or_404(System, id=system_id, organization=case)

    if request.FILES:
        file = request.FILES["file"]
        compressed_file = CompressedFile.objects.create(
            organization=case, system=system, file=file, status="Uploading"
        )

        try:
            from .tasks import extract_uploaded_zip

            extract_uploaded_zip(compressed_file.id)
            compressed_file.refresh_from_db()
            return JsonResponse(
                {
                    "success": True,
                    "file_id": compressed_file.id,
                    "file": {
                        "name": file.name,
                        "size": file.size,
                        "uploaded_at": compressed_file.uploaded_at.strftime("%Y-%m-%d %H:%M:%S"),
                        "status": "Extracted",
                        "extracted_count": compressed_file.extracted_file_count,
                    },
                }
            )
        except Exception as e:
            compressed_file.status = "Failed"
            compressed_file.save()
            return JsonResponse({"success": False, "error": str(e)})
    else:
        return JsonResponse({"success": False, "error": "No file uploaded"})


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def upload_file(request):
    """Legacy upload page. No organization is bound on the form, so staff only."""
    if denied := check_staff_access(request, "upload_file"):
        return denied
    if request.method == "POST":
        files = request.FILES.getlist("file")
        uploaded_files = []
        for file in files:
            form = CompressedFileForm(request.POST, {"file": file})
            if form.is_valid():
                compressed_file = form.save(commit=False)
                compressed_file.status = "Pending"
                compressed_file.save()
                uploaded_files.append(
                    {
                        "id": compressed_file.id,
                        "name": file.name,
                        "size": file.size,  # This is in bytes
                        "status": "Pending",
                    }
                )
        return JsonResponse({"files": uploaded_files})
    return render(request, "processor/upload.html")


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def process_confirmed_files(request):
    """Legacy bulk extract. File ids are not org-scoped, so staff only."""
    if denied := check_staff_access(request, "process_confirmed_files"):
        return denied
    data = request.data if isinstance(request.data, dict) else {}
    file_ids = data.get("file_ids", [])

    # Start processing files asynchronously
    asyncio.run(process_files_async(file_ids))

    return JsonResponse({"status": "Processing started"})


async def process_files_async(file_ids):
    for file_id in file_ids:
        await asyncio.to_thread(process_file, file_id)


def process_file(file_id):
    compressed_file = CompressedFile.objects.get(id=file_id)

    try:
        # Create a directory for extracted files
        extract_dir = os.path.join("extracted_files", str(compressed_file.id))
        os.makedirs(extract_dir, exist_ok=True)

        file_path = compressed_file.file.path
        file_extension = os.path.splitext(file_path)[1].lower()

        # Extract based on file type
        if file_extension == ".zip":
            from .utils import safe_extract_zip_archive

            with zipfile.ZipFile(file_path, "r") as zip_ref:
                safe_extract_zip_archive(zip_ref, extract_dir)
        elif file_extension == ".7z":
            from .utils import safe_extract_7z_archive

            safe_extract_7z_archive(file_path, extract_dir)
        elif file_extension == ".rar":
            from .utils import safe_extract_rar_archive

            with rarfile.RarFile(file_path, "r") as rar_ref:
                safe_extract_rar_archive(rar_ref, extract_dir)
        elif file_extension in [".tar", ".gz", ".bz2"]:
            if file_extension == ".gz":
                with gzip.open(file_path, "rb") as gz_file:
                    with open(os.path.join(extract_dir, "extracted_file"), "wb") as out_file:
                        shutil.copyfileobj(gz_file, out_file)
            elif file_extension == ".bz2":
                with bz2.open(file_path, "rb") as bz2_file:
                    with open(os.path.join(extract_dir, "extracted_file"), "wb") as out_file:
                        shutil.copyfileobj(bz2_file, out_file)

            if file_extension in [".tar", ".gz", ".bz2"]:
                with tarfile.open(
                    file_path
                    if file_extension == ".tar"
                    else os.path.join(extract_dir, "extracted_file"),
                    "r:*",
                ) as tar_ref:
                    from .utils import safe_extract_tar_archive

                    safe_extract_tar_archive(tar_ref, extract_dir)

        # Count the number of extracted files
        extracted_file_count = sum([len(files) for r, d, files in os.walk(extract_dir)])

        compressed_file.extracted_path = extract_dir
        compressed_file.status = "Completed"
        compressed_file.extracted_file_count = extracted_file_count
        compressed_file.save()

        update_progress(file_id, 100, "Completed")
    except Exception as e:
        compressed_file.status = "Failed"
        compressed_file.save()
        update_progress(file_id, 0, "Failed", str(e))


def update_progress(file_id, progress, status="Processing", error=None):
    channel_layer = get_channel_layer()
    async_to_sync(channel_layer.group_send)(
        "progress_group",
        {
            "type": "progress_message",
            "message": json.dumps(
                {"id": file_id, "progress": progress, "status": status, "error": error}
            ),
        },
    )
    time.sleep(0.1)  # Simulate longer extraction time


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def create_system(request, case_id):
    if denied := check_org_access(request, case_id, "create_system"):
        return denied
    case = get_object_or_404(Organization, id=case_id)
    if request.method == "POST":
        form = SystemForm(request.POST)
        if form.is_valid():
            system = form.save(commit=False)
            system.organization = case
            system.save()
            if request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return JsonResponse(
                    {"success": True, "system_id": system.id, "system_name": system.name}
                )
            else:
                return redirect("organization_detail_page", case_id=case.id)
        else:
            if request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return JsonResponse({"success": False, "errors": form.errors})
            # If it's a regular form submission, we'll fall through to re-rendering the form with errors
    else:
        form = SystemForm()

    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return JsonResponse({"success": False, "error": "Invalid request method"})
    return render(request, "processor/create_system.html", {"form": form, "organization": case})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def upload_evidence_system(request, system_id):
    if denied := check_system_access(request, system_id, "upload_evidence_system"):
        return denied
    system = get_object_or_404(System, id=system_id)
    if request.FILES:
        file = request.FILES["file"]
        compressed_file = CompressedFile.objects.create(
            organization=system.organization, system=system, file=file, status="Uploading"
        )

        try:
            from .tasks import extract_uploaded_zip

            extract_uploaded_zip(compressed_file.id)
            compressed_file.refresh_from_db()
            return JsonResponse(
                {
                    "success": True,
                    "file_id": compressed_file.id,
                    "file": {
                        "name": file.name,
                        "size": file.size,
                        "uploaded_at": compressed_file.uploaded_at.strftime("%Y-%m-%d %H:%M:%S"),
                        "status": "Extracted",
                        "extracted_count": compressed_file.extracted_file_count,
                    },
                }
            )
        except Exception as e:
            compressed_file.status = "Failed"
            compressed_file.save()
            return JsonResponse({"success": False, "error": str(e)})
    else:
        return JsonResponse({"success": False, "error": "No file uploaded"})


def _safe_rmtree_under(base_dir: str, rel_path: str | None, label: str) -> bool:
    """Safely delete ``base_dir / rel_path`` only when non-empty and strictly nested."""
    cleaned = (rel_path or "").strip()
    if not cleaned:
        logger.warning("Refusing to delete empty folder_path for %s", label)
        return False
    base = Path(base_dir).resolve()
    target = (base / cleaned).resolve()
    if target == base or not target.is_relative_to(base):
        logger.warning("Refusing to delete unsafe path %s outside %s for %s", target, base, label)
        return False
    if target.exists():
        shutil.rmtree(target)
        logger.info("Deleted folder for %s: %s", label, target)
        return True
    return False


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def delete_case(request, case_id):
    if denied := check_staff_access(request, "delete_case"):
        return denied
    case = get_object_or_404(Organization, id=case_id)
    try:
        folder_path = case.folder_path

        # Delete the case from the database first
        case.delete()

        # Delete the case folder safely if it exists
        _safe_rmtree_under(settings.MEDIA_ROOT, folder_path, f"case {case_id}")

        return JsonResponse({"success": True})
    except Exception as e:
        logger.error(f"Error deleting case: {str(e)}")
        return JsonResponse({"success": False, "error": str(e)})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def search_view(request):
    if denied := check_tenant_assigned(request, "search_view"):
        return denied
    query = request.GET.get("q", "")

    search_body = {
        "query": {
            "bool": {
                "should": [
                    {"multi_match": {"query": query, "fields": ["*"]}},
                    {"query_string": {"query": f"*{query}*", "fields": ["*"]}},
                ]
            }
        },
        "size": 1000,
    }

    scoped_body, scope_error = scope_search_body_for_user(request, search_body, "search_view")
    if scope_error is not None:
        return scope_error

    es = get_es_client()
    response = es.search(index="mft", body=scoped_body)
    results = [hit["_source"] for hit in response["hits"]["hits"]]

    # Prepare context for the template
    context = {"query": query, "results": results, "total_hits": len(results)}

    return render(request, "processor/search_results.html", context)


def delete_elasticsearch_case_data(case_name):
    """
    Delete all Elasticsearch records for a specific case by case_name.
    This function deletes records from all relevant indices that contain case data.
    Uses optimized deletion for large indices and runs in background.
    """
    try:
        from processor.parsers.base_parser import elasticsearch_client_from_settings

        es = elasticsearch_client_from_settings()

        case_indices = list(CASE_ARTIFACT_ES_INDICES)

        total_deleted = 0

        for index_name in case_indices:
            try:
                # Check if index exists
                if not es.indices.exists(index=index_name):
                    logger.info(f"Index {index_name} does not exist, skipping")
                    continue

                # Use delete_by_query with wait_for_completion=False for all indices
                # This prevents timeouts and allows background processing
                delete_query = {"query": {"term": {"case_name": case_name}}}

                logger.info(f"Starting deletion from index {index_name} for case '{case_name}'")

                # Start async delete by query - don't wait for completion
                response = es.delete_by_query(
                    index=index_name,
                    body=delete_query,
                    wait_for_completion=False,  # Always use async for background processing
                    conflicts="proceed",
                    refresh=False,  # Don't refresh immediately for better performance
                )

                task_id = response.get("task")
                if task_id:
                    logger.info(f"Started async deletion task {task_id} for index {index_name}")
                    # Don't wait for completion - let it run in background
                    # The task will complete eventually and ES will clean up
                else:
                    # If no task ID, the deletion was immediate (small dataset)
                    deleted_count = response.get("deleted", 0)
                    total_deleted += deleted_count
                    logger.info(
                        f"Immediate deletion completed: {deleted_count} records deleted from {index_name}"
                    )

            except Exception as e:
                logger.error(
                    f"Error deleting from index {index_name} for case '{case_name}': {str(e)}"
                )
                # Continue with other indices even if one fails
                continue

        # Also delete any case-specific aliases
        try:
            # Remove case aliases if they exist
            alias_name = f"case_{case_name}"
            if es.indices.exists_alias(name=alias_name):
                es.indices.delete_alias(index="_all", name=alias_name)
                logger.info(f"Deleted case alias: {alias_name}")
        except Exception as e:
            logger.warning(f"Could not delete case alias {alias_name}: {str(e)}")

        logger.info(
            f"Elasticsearch deletion initiated for case '{case_name}'. Background tasks are running."
        )
        return total_deleted

    except Exception as e:
        logger.error(f"Error in delete_elasticsearch_case_data for case '{case_name}': {str(e)}")
        # Don't raise the exception in background thread - just log it
        return 0


def _delete_cloud_storage_prefix(org: Organization, prefix: str, label: str) -> int:
    """Best-effort cleanup of evidence objects before DB rows are removed."""
    try:
        from .storage_backends.resolver import (
            StorageNotConfiguredError,
            resolve_storage_for_organization,
        )
        from .storage_backends.s3_client import (
            delete_objects_under_prefix_for_provider,
            get_bucket_name,
        )

        resolved = resolve_storage_for_organization(org)
        bucket = get_bucket_name(resolved.provider, resolved.config)
        deleted = delete_objects_under_prefix_for_provider(
            resolved.provider,
            resolved.config,
            resolved.credentials,
            bucket=bucket,
            prefix=prefix,
        )
        logger.info(
            "Deleted %s cloud storage object(s) for %s from %s storage",
            deleted,
            label,
            resolved.storage_provider,
        )
        return deleted
    except StorageNotConfiguredError:
        logger.info("Cloud storage cleanup skipped for %s: storage is not configured", label)
    except Exception as exc:
        logger.warning("Cloud storage cleanup skipped for %s: %s", label, exc)
    return 0


@api_view(["GET", "DELETE"])
def organization_detail(request, organization_id):
    if request.method == "DELETE":
        if denied := check_staff_access(request, "organization_detail"):
            return denied
    elif denied := check_org_access(request, organization_id, "organization_detail"):
        return denied
    try:
        org_qs = (
            organization_queryset_with_prefetches(Organization.objects)
            if request.method == "GET"
            else Organization.objects
        )
        case = org_qs.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response(
            {"error": f"Organization with ID {organization_id} not found"},
            status=status.HTTP_404_NOT_FOUND,
        )

    if request.method == "GET":
        serializer = OrganizationSerializer(case)
        return Response(serializer.data)

    elif request.method == "DELETE":
        case_name = case.name
        es_case_name = get_case_name_for_es(case)
        case_id = case.id
        folder_path = case.folder_path
        logger.info(f"Starting deletion of case: {case_name} (es_case_name={es_case_name})")

        # Delete cloud bucket objects under the org prefix before DB rows remove
        # the storage credentials needed to access them.
        try:
            from .storage_backends.key_policy import org_storage_prefix

            _delete_cloud_storage_prefix(
                case,
                org_storage_prefix(case),
                f"org {case_id}",
            )
        except Exception as exc:
            logger.warning(
                "Cloud storage cleanup skipped for org %s: %s",
                case_id,
                exc,
            )

        # Step 2: Delete the case from the database first (this will cascade delete systems and files)
        case.delete()
        logger.info(f"Successfully deleted case from database: {case_name}")

        # Step 3: Delete the case folder safely if it exists
        try:
            _safe_rmtree_under(settings.MEDIA_ROOT, folder_path, f"org {case_id}")
        except Exception as e:
            logger.error(f"Error deleting case folder for org {case_id}: {str(e)}")
            # Continue even if folder deletion fails

        # Step 4: Start Elasticsearch cleanup in background (don't wait for it)
        try:
            import threading

            def cleanup_elasticsearch():
                try:
                    delete_elasticsearch_case_data(es_case_name)
                    logger.info(
                        "Successfully deleted Elasticsearch data for case %s (es_case_name=%s)",
                        case_name,
                        es_case_name,
                    )
                except Exception as e:
                    logger.error(
                        "Error deleting Elasticsearch data for case %s (es_case_name=%s): %s",
                        case_name,
                        es_case_name,
                        e,
                    )

            # Start the cleanup in a separate thread
            cleanup_thread = threading.Thread(target=cleanup_elasticsearch)
            cleanup_thread.daemon = True
            cleanup_thread.start()
            logger.info(
                "Started background Elasticsearch cleanup for case %s (es_case_name=%s)",
                case_name,
                es_case_name,
            )
        except Exception as e:
            logger.error(f"Error starting Elasticsearch cleanup for case {case_name}: {str(e)}")
            # Don't fail the request if background cleanup fails to start

        return Response(
            {
                "message": f"Organization '{case_name}' deleted successfully. Elasticsearch cleanup is running in the background."
            },
            status=status.HTTP_200_OK,
        )


def sanitize_folder_name(name):
    # Remove any characters that are not alphanumeric, space, or underscore
    sanitized = re.sub(r"[^\w\s-]", "", name)
    # Replace spaces with underscores
    sanitized = sanitized.replace(" ", "_")
    # Ensure the name is not empty and doesn't start with a dash
    return sanitized.strip("-") or "unnamed_system"


def _ensure_organization_folder_path(case: Organization) -> None:
    """Assign a unique on-disk folder_path when missing (legacy create_case path)."""
    if (case.folder_path or "").strip():
        return
    sanitized_name = sanitize_folder_name(case.name)
    case_folder = os.path.join(settings.MEDIA_ROOT, sanitized_name)
    folder_number = 1
    original_case_folder = case_folder
    while os.path.exists(case_folder):
        case_folder = f"{original_case_folder}_{folder_number}"
        folder_number += 1
    os.makedirs(case_folder, exist_ok=True)
    case.folder_path = os.path.relpath(case_folder, settings.MEDIA_ROOT)
    case.save(update_fields=["folder_path"])


@api_view(["GET", "POST"])
def add_system(request, organization_id):
    if denied := check_org_access(request, organization_id, "add_system"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        logger.error(f"Organization with id {organization_id} not found")
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        systems = annotate_systems_for_list(System.objects.filter(organization=case))
        serializer = SystemListSerializer(systems, many=True)
        return Response(serializer.data)

    elif request.method == "POST":
        serializer = SystemSerializer(data=request.data)
        if serializer.is_valid():
            try:
                system = serializer.save(organization=case)

                # Create a folder for the system under the case folder
                sanitized_name = sanitize_folder_name(system.name)
                case_folder = os.path.join(settings.MEDIA_ROOT, case.folder_path)
                system_folder = os.path.join(case_folder, sanitized_name)

                # If the folder already exists, append a number to make it unique
                folder_number = 1
                original_system_folder = system_folder
                while os.path.exists(system_folder):
                    system_folder = f"{original_system_folder}_{folder_number}"
                    folder_number += 1

                # Create the system folder and its subdirectories
                os.makedirs(system_folder, exist_ok=True)
                os.makedirs(
                    os.path.join(system_folder, "raw"), exist_ok=True
                )  # Create raw folder for uploads
                os.makedirs(os.path.join(system_folder, "acquisitions"), exist_ok=True)
                logger.info(f"System folder created: {system_folder}")

                # Update the system with the folder path relative to the case folder
                system.folder_path = os.path.relpath(system_folder, case_folder)
                system.save()

                logger.info(f"System {system.name} added successfully to case {case.name}")
                return Response(serializer.data, status=status.HTTP_201_CREATED)
            except Exception as e:
                logger.error(f"Unexpected error while saving system: {str(e)}")
                return Response(
                    {"error": "An unexpected error occurred"},
                    status=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
        else:
            logger.error(f"Invalid data for system: {serializer.errors}")
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


@api_view(["GET"])
def organization_identities_list(request, organization_id):
    """GET /api/organizations/<organization_id>/identities/ — list OrganizationIdentity rows."""
    if denied := check_org_access(request, organization_id, "organization_identities_list"):
        return denied
    return _organization_identities_list_impl(request, organization_id)


def _organization_identities_list_impl(request, organization_id):
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    page = max(1, int(request.GET.get("page", 1)))
    page_size = min(200, max(1, int(request.GET.get("page_size", 25))))
    filter_type = request.GET.get("filter", "users_only")
    sort = request.GET.get("sort", "-last_seen")
    q = (request.GET.get("q") or "").strip()
    sid = (request.GET.get("sid") or "").strip()
    group = (request.GET.get("group") or "").strip()
    privilege = (request.GET.get("privilege") or "").strip()
    rdp_destination = (request.GET.get("rdp_destination") or "").strip()
    account_type_param = (request.GET.get("account_type") or "").strip().lower()
    source_param = (request.GET.get("source") or "").strip()
    high_privilege_param = (request.GET.get("high_privilege") or "").strip().lower() in {
        "1",
        "true",
        "yes",
    }

    # Single lightweight org-wide metadata scan for KPI counts and exact JSON facet filters.
    all_meta = list(
        OrganizationIdentity.objects.filter(organization=case).values_list(
            "id",
            "is_machine_account",
            "account_type",
            "observed_privileges",
            "artifact_sources",
        )
    )
    total_count = len(all_meta)
    user_count = sum(1 for _, is_m, *_ in all_meta if not is_m)
    machine_count = total_count - user_count
    domain_count = sum(
        1
        for _, is_m, at, *_ in all_meta
        if not is_m and at == OrganizationIdentity.ACCOUNT_TYPE_DOMAIN
    )
    local_count = sum(
        1
        for _, is_m, at, *_ in all_meta
        if not is_m and at == OrganizationIdentity.ACCOUNT_TYPE_LOCAL
    )
    high_privilege_ids = {pk for pk, _, _, privs, _ in all_meta if has_high_privilege(privs)}
    high_privilege_count = len(high_privilege_ids)
    available_sources = sorted({str(src) for *_, srcs in all_meta for src in (srcs or []) if src})

    qs = OrganizationIdentity.objects.filter(organization=case)
    if filter_type == "users_only":
        qs = qs.filter(is_machine_account=False)
    elif filter_type == "machine_only":
        qs = qs.filter(is_machine_account=True)

    valid_account_types = {
        OrganizationIdentity.ACCOUNT_TYPE_LOCAL,
        OrganizationIdentity.ACCOUNT_TYPE_DOMAIN,
        OrganizationIdentity.ACCOUNT_TYPE_MACHINE,
        OrganizationIdentity.ACCOUNT_TYPE_UNKNOWN,
    }
    if account_type_param in valid_account_types:
        qs = qs.filter(account_type=account_type_param)

    if high_privilege_param:
        qs = qs.filter(id__in=high_privilege_ids)

    if source_param:
        source_ids = {pk for pk, *_, srcs in all_meta if source_param in (srcs or [])}
        qs = qs.filter(id__in=source_ids)

    if sid:
        qs = qs.filter(sid__iexact=sid)
    if q:
        qs = qs.filter(
            Q(display_name__icontains=q) | Q(sid__icontains=q) | Q(username_variants__icontains=q)
        )
    if group:
        qs = qs.filter(observed_groups__icontains=group)
    if privilege:
        qs = qs.filter(observed_privileges__icontains=privilege)
    if rdp_destination:
        qs = qs.filter(rdp_destinations__icontains=rdp_destination)

    offset = (page - 1) * page_size
    if sort in {"systems", "-systems", "high_privilege", "-high_privilege"}:
        rows = list(qs)
        reverse = sort.startswith("-")
        if sort.endswith("systems"):
            rows.sort(
                key=lambda obj: (len(obj.system_names or []), obj.display_name.lower()),
                reverse=reverse,
            )
        else:
            # Tie-break high-privilege sort by newest last_seen then display_name.
            rows.sort(
                key=lambda obj: (
                    1 if obj.id in high_privilege_ids else 0,
                    obj.last_seen.timestamp() if obj.last_seen else float("-inf"),
                ),
                reverse=reverse,
            )
        count = len(rows)
        page_rows = rows[offset : offset + page_size]
    else:
        db_orders = {
            "username": ("display_name",),
            "-username": ("-display_name",),
            "display_name": ("display_name",),
            "-display_name": ("-display_name",),
            "last_seen": (F("last_seen").asc(nulls_last=True), "display_name"),
            "-last_seen": (F("last_seen").desc(nulls_last=True), "display_name"),
            "first_seen": (F("first_seen").asc(nulls_last=True), "display_name"),
            "-first_seen": (F("first_seen").desc(nulls_last=True), "display_name"),
        }
        order_by = db_orders.get(sort, (F("last_seen").desc(nulls_last=True), "display_name"))
        qs = qs.order_by(*order_by)
        count = qs.count()
        page_rows = qs[offset : offset + page_size]

    serializer = OrganizationIdentitySerializer(page_rows, many=True)

    return Response(
        {
            "results": serializer.data,
            "count": count,
            "total_count": total_count,
            "page": page,
            "page_size": page_size,
            "user_count": user_count,
            "machine_count": machine_count,
            "high_privilege_count": high_privilege_count,
            "domain_count": domain_count,
            "local_count": local_count,
            "available_sources": available_sources,
        }
    )


@api_view(["POST"])
def organization_identities_sync(request, organization_id):
    """POST /api/organizations/<organization_id>/identities/sync/"""
    if denied := check_org_access(request, organization_id, "organization_identities_sync"):
        return denied
    return _organization_identities_sync_impl(request, organization_id)


def _organization_identities_sync_impl(request, organization_id):
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)
    try:
        from .tasks import sync_organization_identities_task

        task = sync_organization_identities_task.delay(case.id)
        return Response(
            {
                "status": "queued",
                "task_id": getattr(task, "id", None),
                "organization_id": case.id,
                "message": "Identity sync queued.",
            },
            status=status.HTTP_202_ACCEPTED,
        )
    except Exception as e:
        logger.exception("organization_identities_sync: failed to enqueue task")
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(["GET"])
def organization_identities_lookup(request, organization_id):
    """GET /api/organizations/<organization_id>/identities/lookup/"""
    if denied := check_org_access(request, organization_id, "organization_identities_lookup"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    q = (request.GET.get("q") or "").strip()
    sid = (request.GET.get("sid") or "").strip()
    username = (request.GET.get("username") or "").strip()
    session_id = (request.GET.get("session_id") or "").strip()
    group = (request.GET.get("group") or "").strip()
    privilege = (request.GET.get("privilege") or "").strip()
    rdp_destination = (request.GET.get("rdp_destination") or "").strip()
    page_size = min(200, max(1, int(request.GET.get("page_size", 25))))

    if not any([q, sid, username, session_id, group, privilege, rdp_destination]):
        return Response(
            {
                "error": (
                    "At least one of sid, username, session_id, group, privilege, "
                    "rdp_destination, or q must be provided"
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    qs = OrganizationIdentity.objects.filter(organization=case)
    if sid:
        qs = qs.filter(sid__iexact=sid)
    if username:
        canonical = normalize_username_canonical(username)
        qs = qs.filter(
            Q(display_name__iexact=canonical)
            | Q(display_name__iexact=username)
            | Q(username_variants__icontains=username)
            | Q(username_variants__icontains=canonical)
        )
    if q:
        qs = qs.filter(
            Q(display_name__icontains=q) | Q(sid__icontains=q) | Q(username_variants__icontains=q)
        )
    if group:
        qs = qs.filter(observed_groups__icontains=group)
    if privilege:
        qs = qs.filter(observed_privileges__icontains=privilege)
    if rdp_destination:
        qs = qs.filter(rdp_destinations__icontains=rdp_destination)

    if session_id:
        try:
            es = get_es_client()
            session_matches = resolve_identities_for_session_id(
                es, get_case_name_for_es(case), session_id, case
            )
        except Exception:
            logger.exception("identities_lookup: session_id ES query failed")
            session_matches = []
        session_ids = {i.id for i in session_matches}
        other_filters = any([sid, username, q, group, privilege, rdp_destination])
        if other_filters:
            results = [i for i in qs if i.id in session_ids][:page_size]
        else:
            results = session_matches[:page_size]
    else:
        results = list(qs[:page_size])

    serializer = OrganizationIdentitySerializer(results, many=True)
    return Response({"results": serializer.data, "count": len(serializer.data)})


def _get_org_identity(organization_id, identity_id):
    """Return (org, identity) or (None, error Response)."""
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return (
            None,
            None,
            Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND),
        )
    try:
        identity = OrganizationIdentity.objects.get(organization=case, id=identity_id)
    except OrganizationIdentity.DoesNotExist:
        return (
            None,
            None,
            Response({"error": "Identity not found"}, status=status.HTTP_404_NOT_FOUND),
        )
    return case, identity, None


@api_view(["GET"])
def organization_identity_detail(request, organization_id, identity_id):
    """GET /api/organizations/<organization_id>/identities/<identity_id>/"""
    if denied := check_org_access(request, organization_id, "organization_identity_detail"):
        return denied
    case, identity, err = _get_org_identity(organization_id, identity_id)
    if err:
        return err
    return Response(OrganizationIdentitySerializer(identity).data)


@api_view(["GET"])
def organization_identity_activity(request, organization_id, identity_id):
    """GET /api/organizations/<organization_id>/identities/<identity_id>/activity/"""
    if denied := check_org_access(request, organization_id, "organization_identity_activity"):
        return denied
    case, identity, err = _get_org_identity(organization_id, identity_id)
    if err:
        return err
    size = min(int(request.GET.get("size", 50)), 500)
    from_ = max(0, int(request.GET.get("from", 0)))
    variants = identity.username_variants if identity.username_variants else [identity.display_name]
    try:
        es = get_es_client()
        result = query_user_activity(
            es,
            get_case_name_for_es(case),
            variants,
            size=size,
            from_=from_,
            sid=identity.sid,
        )
    except Exception as e:
        logger.exception("organization_identity_activity: ES query failed")
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    return Response(
        {
            "hits": result["hits"],
            "total": result["total"],
            "from": from_,
            "size": size,
        }
    )


@api_view(["GET"])
def organization_identity_sessions(request, organization_id, identity_id):
    """GET /api/organizations/<organization_id>/identities/<identity_id>/sessions/"""
    if denied := check_org_access(request, organization_id, "organization_identity_sessions"):
        return denied
    case, identity, err = _get_org_identity(organization_id, identity_id)
    if err:
        return err
    try:
        es = get_es_client()
        variants = (
            identity.username_variants if identity.username_variants else [identity.display_name]
        )
        results = query_identity_sessions(
            es,
            get_case_name_for_es(case),
            sid=identity.sid,
            username_variants=variants,
            org_id=organization_id,
        )
    except Exception as e:
        logger.exception("organization_identity_sessions: ES query failed")
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    return Response({"results": results, "count": len(results)})


@api_view(["GET"])
def organization_session_events(request, organization_id):
    """GET /api/organizations/<organization_id>/session-events/?system_name=&logon_id="""
    if denied := check_org_access(request, organization_id, "organization_session_events"):
        return denied
    system_name = (request.query_params.get("system_name") or "").strip()
    logon_id = (request.query_params.get("logon_id") or "").strip()
    if not system_name or not logon_id:
        return Response(
            {"error": "system_name and logon_id are required"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    try:
        size = int(request.query_params.get("size") or 500)
    except (TypeError, ValueError):
        size = 500
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)
    try:
        es = get_es_client()
        meta = query_session_events_with_meta(
            es,
            get_case_name_for_es(case),
            system_name=system_name,
            logon_id=logon_id,
            size=size,
        )
    except Exception as e:
        logger.exception("organization_session_events: ES query failed")
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    return Response(
        {
            "results": meta["results"],
            "count": len(meta["results"]),
            "total": meta["total"],
            "earliest": meta["earliest"],
            "latest": meta["latest"],
            "system_name": system_name,
            "logon_id": logon_id,
        }
    )


@api_view(["GET"])
def organization_identity_groups(request, organization_id, identity_id):
    """GET /api/organizations/<organization_id>/identities/<identity_id>/groups/"""
    if denied := check_org_access(request, organization_id, "organization_identity_groups"):
        return denied
    _case, identity, err = _get_org_identity(organization_id, identity_id)
    if err:
        return err
    results = identity.observed_groups or []
    payload = {"results": results, "count": len(results)}
    if not results:
        payload["empty_reason"] = EMPTY_REASON_GROUPS
    return Response(payload)


@api_view(["GET"])
def organization_identity_privileges(request, organization_id, identity_id):
    """GET /api/organizations/<organization_id>/identities/<identity_id>/privileges/"""
    if denied := check_org_access(request, organization_id, "organization_identity_privileges"):
        return denied
    _case, identity, err = _get_org_identity(organization_id, identity_id)
    if err:
        return err
    results = identity.observed_privileges or []
    payload = {"results": results, "count": len(results)}
    if not results:
        payload["empty_reason"] = EMPTY_REASON_PRIVILEGES
    return Response(payload)


@api_view(["GET"])
def organization_identity_rdp(request, organization_id, identity_id):
    """GET /api/organizations/<organization_id>/identities/<identity_id>/rdp/"""
    if denied := check_org_access(request, organization_id, "organization_identity_rdp"):
        return denied
    _case, identity, err = _get_org_identity(organization_id, identity_id)
    if err:
        return err
    results = identity.rdp_destinations or []
    payload = {"results": results, "count": len(results)}
    if not results:
        payload["empty_reason"] = EMPTY_REASON_RDP
    return Response(payload)


@api_view(["GET"])
def organization_users_list(request, organization_id):
    """Deprecated alias of list — implemented by organization_identities_list via URL."""
    if denied := check_org_access(request, organization_id, "organization_users_list"):
        return denied
    return _organization_identities_list_impl(request, organization_id)


@api_view(["POST"])
def organization_users_sync(request, organization_id):
    """Deprecated alias of sync."""
    if denied := check_org_access(request, organization_id, "organization_users_sync"):
        return denied
    return _organization_identities_sync_impl(request, organization_id)


@api_view(["GET"])
def organization_user_activity(request, organization_id):
    """GET /api/organizations/<organization_id>/users/activity/?username=... (legacy)."""
    if denied := check_org_access(request, organization_id, "organization_user_activity"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)
    username = request.GET.get("username")
    if not username:
        return Response(
            {"error": "Missing query parameter: username"}, status=status.HTTP_400_BAD_REQUEST
        )
    canonical = normalize_username_canonical(username)
    size = min(int(request.GET.get("size", 100)), 500)
    from_ = max(0, int(request.GET.get("from", 0)))
    try:
        es = get_es_client()
        try:
            identity = OrganizationIdentity.objects.get(organization=case, display_name=canonical)
            usernames = identity.username_variants if identity.username_variants else [canonical]
            sid = identity.sid
        except OrganizationIdentity.DoesNotExist:
            usernames = [canonical]
            sid = None
        case_name_for_es = get_case_name_for_es(case)
        result = query_user_activity(
            es, case_name_for_es, usernames, size=size, from_=from_, sid=sid
        )
    except Exception as e:
        logger.exception("case_user_activity: ES query failed")
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    return Response(
        {
            "hits": result["hits"],
            "total": result["total"],
            "from": from_,
            "size": size,
        }
    )


RECORD_COMMENT_BODY_MAX_LEN = 8000
RECORD_COMMENT_PRESENCE_MAX = 500


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def record_comments_presence(request, organization_id):
    """
    POST /api/organizations/<organization_id>/record-comments/presence/
    Body: { "records": [ { "es_index": "...", "es_doc_id": "..." }, ... ] } (max 500)
    Response: { "presence": { "<encodeURIComponent(index)>::<encodeURIComponent(id)>": true|false, ... } }
    """
    from urllib.parse import quote

    if denied := check_org_access(request, organization_id, "record_comments_presence"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    records = request.data.get("records")
    if not isinstance(records, list):
        return Response({"error": "records must be an array"}, status=status.HTTP_400_BAD_REQUEST)
    if len(records) == 0:
        return Response({"presence": {}})
    if len(records) > RECORD_COMMENT_PRESENCE_MAX:
        return Response(
            {"error": f"At most {RECORD_COMMENT_PRESENCE_MAX} records per request"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    def make_key(ei: str, eid: str) -> str:
        return f"{quote(ei, safe='')}::{quote(eid, safe='')}"

    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for r in records:
        if not isinstance(r, dict):
            continue
        ei = (r.get("es_index") or "").strip()
        eid = (r.get("es_doc_id") or "").strip()
        if not ei or not eid:
            continue
        t = (ei, eid)
        if t in seen:
            continue
        seen.add(t)
        pairs.append(t)

    if not pairs:
        return Response({"presence": {}})

    q = Q()
    for ei, eid in pairs:
        q |= Q(es_index=ei, es_doc_id=eid)

    existing = set(
        RecordComment.objects.filter(organization=case)
        .filter(q)
        .values_list("es_index", "es_doc_id")
        .distinct()
    )

    presence = {make_key(ei, eid): (ei, eid) in existing for ei, eid in pairs}

    include_authors = bool(request.data.get("include_authors"))
    if not include_authors:
        return Response({"presence": presence})

    # Up to 3 distinct commenters per record (most recent first), for avatar strip in incident timeline.
    comments_qs = (
        RecordComment.objects.filter(organization=case)
        .filter(q)
        .select_related("author")
        .order_by("es_index", "es_doc_id", "-created_at")
    )
    by_pair = {}
    author_ids = set()
    for c in comments_qs:
        t = (c.es_index, c.es_doc_id)
        if t not in by_pair:
            by_pair[t] = []
        by_pair[t].append(c)
        author_ids.add(c.author_id)

    profile_by_user_id = {p.user_id: p for p in UserProfile.objects.filter(user_id__in=author_ids)}

    def author_preview(user):
        prof = profile_by_user_id.get(user.id)
        avatar_url = None
        if prof and prof.avatar:
            avatar_url = prof.avatar.url
        return {
            "username": user.username,
            "first_name": user.first_name or "",
            "last_name": user.last_name or "",
            "avatar_url": avatar_url,
        }

    authors = {}
    latest_comments = {}
    for ei, eid in pairs:
        k = make_key(ei, eid)
        if (ei, eid) not in existing:
            authors[k] = []
            continue
        rows_for_pair = by_pair.get((ei, eid), [])
        seen_uid = set()
        previews = []
        for c in rows_for_pair:
            if c.author_id in seen_uid:
                continue
            seen_uid.add(c.author_id)
            previews.append(author_preview(c.author))
            if len(previews) >= 3:
                break
        authors[k] = previews
        if rows_for_pair:
            latest = rows_for_pair[0]
            latest_comments[k] = {
                "body": (latest.body or "").strip()[:280],
                "count": len(rows_for_pair),
                "author": author_preview(latest.author),
                "created_at": latest.created_at.isoformat() if latest.created_at else None,
            }

    return Response({"presence": presence, "authors": authors, "latest_comments": latest_comments})


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def record_comments_list_create(request, organization_id):
    """
    GET /api/organizations/<organization_id>/record-comments/?es_index=...&es_doc_id=...
    POST /api/organizations/<organization_id>/record-comments/
    Body: es_index, es_doc_id, body, case_name (must match ES case_name for the case)
    """
    if denied := check_org_access(request, organization_id, "record_comments_list_create"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        es_index = (request.GET.get("es_index") or "").strip()
        es_doc_id = (request.GET.get("es_doc_id") or "").strip()
        if not es_index or not es_doc_id:
            return Response(
                {"error": "Query parameters es_index and es_doc_id are required"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        qs = RecordComment.objects.filter(
            organization=case, es_index=es_index, es_doc_id=es_doc_id
        ).order_by("-created_at")
        serializer = RecordCommentSerializer(qs, many=True)
        return Response(serializer.data)

    # POST
    data = request.data
    es_index = (data.get("es_index") or "").strip()
    es_doc_id = (data.get("es_doc_id") or "").strip()
    body = (data.get("body") or "").strip()
    case_name = (data.get("case_name") or "").strip()

    if not es_index or not es_doc_id:
        return Response(
            {"error": "es_index and es_doc_id are required"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if not body:
        return Response({"error": "body must not be empty"}, status=status.HTTP_400_BAD_REQUEST)
    if len(body) > RECORD_COMMENT_BODY_MAX_LEN:
        return Response(
            {"error": f"body exceeds maximum length ({RECORD_COMMENT_BODY_MAX_LEN} characters)"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if not case_name:
        return Response({"error": "case_name is required"}, status=status.HTTP_400_BAD_REQUEST)

    expected = get_case_name_for_es(case)
    if case_name != expected:
        return Response(
            {"error": "case_name does not match this case"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    comment = RecordComment.objects.create(
        organization=case,
        es_index=es_index,
        es_doc_id=es_doc_id,
        author=request.user,
        body=body,
    )
    serializer = RecordCommentSerializer(comment)
    return Response(serializer.data, status=status.HTTP_201_CREATED)


@api_view(["GET", "PATCH", "DELETE"])
def system_detail(request, system_id):
    if denied := check_system_access(request, system_id, "system_detail"):
        return denied
    try:
        system = System.objects.get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        from .acquisition_parse_summary import reconcile_parsing_state_for_read

        reconcile_parsing_state_for_read(system_id)
        system.refresh_from_db()
        serializer = SystemSerializer(system)
        return Response(serializer.data)

    elif request.method == "PATCH":
        serializer = SystemSerializer(system, data=request.data, partial=True)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    elif request.method == "DELETE":
        # Capture folder paths before deleting the system
        org_folder_path = (system.organization.folder_path or "").strip()
        sys_folder_path = (system.folder_path or "").strip()
        media_root = str(Path(settings.MEDIA_ROOT).resolve())
        system_id_for_log = system.id

        # Delete cloud evidence under this system prefix before cascading the
        # database rows that record which storage backend owns the objects.
        try:
            from .storage_backends.key_policy import system_storage_prefix

            _delete_cloud_storage_prefix(
                system.organization,
                system_storage_prefix(system.organization, system),
                f"system {system_id_for_log}",
            )
        except Exception as exc:
            logger.warning(
                "Cloud storage cleanup skipped for system %s: %s",
                system_id_for_log,
                exc,
            )

        # Delete the system from the database (CASCADE deletes related rows)
        system.delete()

        # Delete the system folder in a background thread so we don't block the response
        if org_folder_path and sys_folder_path:
            base = Path(media_root)
            case_dir = (base / org_folder_path).resolve()
            if case_dir != base and case_dir.is_relative_to(base):

                def delete_folder_safe(parent_dir: str, rel_folder: str) -> None:
                    try:
                        _safe_rmtree_under(parent_dir, rel_folder, f"system {system_id_for_log}")
                    except Exception as e:
                        logger.error(
                            "Error deleting system folder for system %s: %s",
                            system_id_for_log,
                            e,
                        )

                thread = threading.Thread(
                    target=delete_folder_safe,
                    args=(str(case_dir), sys_folder_path),
                    daemon=True,
                )
                thread.start()
            else:
                logger.warning(
                    "Refusing to delete system %s under unsafe org folder_path=%r",
                    system_id_for_log,
                    org_folder_path,
                )

        return Response(status=status.HTTP_204_NO_CONTENT)


@api_view(["POST"])
def upload_system_file(request, system_id):
    if denied := check_system_access(request, system_id, "upload_system_file"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    if "file" not in request.FILES:
        return Response({"error": "No file provided"}, status=status.HTTP_400_BAD_REQUEST)

    from .views_upload import upload_system_file_to_cloud

    return upload_system_file_to_cloud(request, system, request.FILES["file"])


@api_view(["POST"])
def confirm_offline_evidence(request, system_id):
    """Apply analyst-confirmed system details and start scan/parse for offline wizard uploads."""
    if denied := check_system_access(request, system_id, "confirm_offline_evidence"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    if system.status != "Awaiting Confirmation":
        return Response(
            {"error": "System is not awaiting offline evidence confirmation."},
            status=status.HTTP_409_CONFLICT,
        )

    payload = request.data if isinstance(request.data, dict) else {}
    from .registry_info_parser import sanitize_registry_text

    editable_fields = {}
    for field in ("name", "hostname", "os", "ip_address", "os_display_name"):
        if field not in payload or payload[field] is None:
            continue
        value = payload[field]
        if field in ("name", "hostname", "os_display_name"):
            value = sanitize_registry_text(value)
        if field == "ip_address":
            from .tasks import pick_assignable_ip

            if value in ("", "0.0.0.0"):
                value = pick_assignable_ip(system.ip_addresses) or None
            elif value:
                value = pick_assignable_ip([value], fallback=value)
        editable_fields[field] = value

    registry_snapshot = {
        "name": system.name,
        "hostname": system.hostname,
        "os": system.os,
        "ip_address": system.ip_address,
        "os_display_name": system.os_display_name,
    }
    user_edited = any(
        str(editable_fields.get(field, "")) != str(registry_snapshot.get(field, ""))
        for field in editable_fields
    )

    if editable_fields:
        serializer = SystemSerializer(system, data=editable_fields, partial=True)
        if not serializer.is_valid():
            messages = []
            for field, errors in serializer.errors.items():
                for err in errors:
                    messages.append(f"{field}: {err}")
            return Response(
                {
                    "error": messages[0] if messages else "Invalid system details.",
                    "details": serializer.errors,
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        system = serializer.save()

    if user_edited:
        system.system_info_source = "manual"
    elif not system.system_info_source:
        system.system_info_source = "registry"
    system.status = "Scanning Files"
    system.save(update_fields=["system_info_source", "status"])

    from .models import AcquisitionJob, IntakePull, SystemAcquisition

    upload_filename = (payload.get("upload_filename") or "").strip()
    if not upload_filename:
        latest = CompressedFile.objects.filter(system=system).order_by("-uploaded_at").first()
        if latest and latest.file:
            upload_filename = os.path.basename(latest.file.name)
    if not upload_filename:
        latest_acq = SystemAcquisition.objects.filter(system=system).order_by("-created_at").first()
        if latest_acq and latest_acq.local_filename:
            upload_filename = latest_acq.local_filename

    from .acquisition_job_service import (
        acquisition_display_id,
        create_pending_offline_acquisition_job,
    )
    from .tasks import finalize_offline_evidence_task
    from .views_acquire import _serialize_single_job

    source_in = str(payload.get("source") or "").strip()
    is_cloud_intake = (
        source_in == AcquisitionJob.SOURCE_CLOUD_INTAKE
        or IntakePull.objects.filter(system=system, status=IntakePull.STATUS_COMPLETE).exists()
    )
    job_source = (
        AcquisitionJob.SOURCE_CLOUD_INTAKE if is_cloud_intake else AcquisitionJob.SOURCE_OFFLINE
    )

    initiated_by_id = request.user.id if request.user.is_authenticated else None
    job = create_pending_offline_acquisition_job(
        system,
        upload_filename=upload_filename,
        initiated_by=request.user if request.user.is_authenticated else None,
        source=job_source,
    )
    async_result = finalize_offline_evidence_task.delay(
        system.id,
        job.id,
        upload_filename=upload_filename,
        initiated_by_id=initiated_by_id,
    )
    job.celery_task_id = async_result.id
    job.save(update_fields=["celery_task_id"])

    return Response(
        {
            "system": SystemSerializer(system).data,
            "acquisition_job": _serialize_single_job(job, include_artifacts=True),
            "acquisition_job_id": job.id,
            "acquisition_display_id": acquisition_display_id(job.id),
            "celery_task_id": async_result.id,
            "message": "Offline evidence confirmed; processing continues in the background.",
        },
        status=status.HTTP_202_ACCEPTED,
    )


@api_view(["GET", "POST"])
def organization_list(request):
    try:
        if request.method == "GET":
            logger.info("Received GET request for organization list")
            if is_staff_user(request.user):
                cases = organization_queryset_with_prefetches(Organization.objects.all())
            else:
                from .edition import get_access_policy

                org_ids = get_access_policy().get_accessible_organization_ids(request.user)
                if not org_ids:
                    cases = Organization.objects.none()
                else:
                    cases = organization_queryset_with_prefetches(
                        Organization.objects.filter(id__in=org_ids)
                    )
            logger.info(f"Fetched {len(cases)} organizations from database")
            serializer = OrganizationSerializer(cases, many=True)
            logger.info("Successfully serialized organizations")
            return Response(serializer.data)

        elif request.method == "POST":
            if denied := check_staff_access(request, "organization_list"):
                return denied
            allowed, limit_message = check_can_create_organization()
            if not allowed:
                return Response(
                    {"error": limit_message, "code": CORE_ORGANIZATION_LIMIT_CODE},
                    status=status.HTTP_403_FORBIDDEN,
                )
            logger.info("Received POST request to create organization")
            serializer = OrganizationSerializer(data=request.data)
            if serializer.is_valid():
                case = serializer.save()
                logger.info(f"Organization created: id={case.id}, name={case.name}")
                _ensure_organization_folder_path(case)
                logger.info(
                    "Organization folder created for id=%s at %s", case.id, case.folder_path
                )

                return Response(serializer.data, status=status.HTTP_201_CREATED)
            logger.error(f"Organization creation failed: {serializer.errors}")
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        logger.error(f"Error in organization_list view: {str(e)}", exc_info=True)
        return Response(
            {"error": "An error occurred while processing your request"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def debug_cases(request):
    if denied := check_staff_access(request, "debug_cases"):
        return denied
    cases = Organization.objects.all().values("id", "name")
    return Response(list(cases))


@api_view(["GET"])
def extraction_progress(request, system_id):
    if denied := check_system_access(request, system_id, "extraction_progress"):
        return denied
    try:
        from .acquisition_parse_summary import reconcile_parsing_state_for_read

        reconcile_parsing_state_for_read(system_id)
        system = System.objects.get(id=system_id)
        return JsonResponse({"progress": system.processing_progress, "status": system.status})
    except System.DoesNotExist:
        return JsonResponse({"error": "System not found"}, status=404)


class FileScannerViewSet(viewsets.ModelViewSet):
    queryset = FileScanner.objects.all()
    serializer_class = FileScannerSerializer

    def get_permissions(self):
        if self.action in {"create", "update", "partial_update", "destroy", "update_yaml"}:
            return [IsAuthenticated(), IsAdminUser()]
        return super().get_permissions()

    @action(detail=False, methods=["get"])
    def yaml_configs(self, request):
        scanner_dir = os.path.join(settings.BASE_DIR, "processor", "parsers")
        configs = {}

        # Walk through all subdirectories in parsers
        from .scanner_discovery import is_scanner_yaml_filename

        for root, dirs, files in os.walk(scanner_dir):
            for filename in files:
                if is_scanner_yaml_filename(filename):
                    yaml_path = os.path.join(root, filename)
                    try:
                        with open(yaml_path, "r") as file:
                            configs[filename] = yaml.safe_load(file)
                    except Exception as e:
                        print(f"Error loading {yaml_path}: {str(e)}")

        return Response(configs)

    @action(detail=False, methods=["post"])
    def update_yaml(self, request):
        from .ocsf_catalog import CATALOG_FILENAME

        filename = request.data.get("filename")
        content = request.data.get("content")
        if not filename or not content:
            return Response(
                {"error": "Filename and content are required"}, status=status.HTTP_400_BAD_REQUEST
            )
        if filename == CATALOG_FILENAME or os.path.basename(filename) == CATALOG_FILENAME:
            return Response(
                {"error": "OCSF field catalogs are read-only"},
                status=status.HTTP_405_METHOD_NOT_ALLOWED,
            )

        # Change this to look in parsers directory
        scanner_dir = os.path.join(settings.BASE_DIR, "processor", "parsers")

        # Find the file in any subdirectory
        file_path = None
        for root, dirs, files in os.walk(scanner_dir):
            if filename in files:
                file_path = os.path.join(root, filename)
                break

        if not file_path:
            return Response({"error": "File not found"}, status=status.HTTP_404_NOT_FOUND)

        try:
            yaml.safe_load(content)  # Validate YAML
            with open(file_path, "w") as file:
                file.write(content)
            return Response({"message": "YAML file updated successfully"})
        except yaml.YAMLError as e:
            return Response(
                {"error": f"Invalid YAML: {str(e)}"}, status=status.HTTP_400_BAD_REQUEST
            )


@api_view(["POST", "OPTIONS"])
@require_http_methods(["POST", "OPTIONS"])
def scan_system_files(request, system_id):
    """Scan system files with selected scanners"""
    if request.method == "OPTIONS":
        return Response(status=200)

    if denied := check_system_access(request, system_id, "scan_system_files"):
        return denied

    print(f"Received scan request for system_id: {system_id}")
    print(f"Request data: {request.data}")

    try:
        system = System.objects.get(id=system_id)
    except System.DoesNotExist:
        print(f"System with id {system_id} not found")
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    selected_scanners = request.data.get("scanners", [])
    print(f"Selected scanners: {selected_scanners}")

    # Get the raw folder path
    raw_folder = os.path.join(
        settings.MEDIA_ROOT, system.organization.folder_path, system.folder_path, "raw"
    )
    print(f"Raw folder: {raw_folder}")

    results = []

    if not os.path.exists(raw_folder):
        print(f"Raw folder not found: {raw_folder}")
        return Response(
            {"error": f"Raw folder not found: {raw_folder}"}, status=status.HTTP_404_NOT_FOUND
        )

    # Walk through raw folder and its subdirectories
    for root, _, files in os.walk(raw_folder):
        # Skip __MACOSX directories
        if "__MACOSX" in root:
            continue

        for file in files:
            # Skip .DS_Store files
            if file == ".DS_Store":
                continue

            file_path = os.path.join(root, file)
            print(f"Processing file: {file_path}")

            for scanner_name in selected_scanners:
                scanner_config = get_scanner_config(scanner_name)
                if scanner_config is None:
                    print(f"Scanner YAML not found for: {scanner_name}")
                    results.append(
                        {
                            "file": file,
                            "full_path": file_path,
                            "scanner": scanner_name,
                            "error": "Scanner configuration not found",
                        }
                    )
                    continue

                try:
                    file_type, parser_info = identify_file(file_path, scanner_config)
                    if file_type:
                        print(f"Match found: {file} - {scanner_name}")
                        print(f"Parser info: {parser_info}")

                        # Use relative path from raw folder for display
                        rel_path = os.path.relpath(file_path, raw_folder)
                        results.append(
                            {
                                "file": rel_path,
                                "full_path": file_path,
                                "scanner": scanner_name,
                                "file_type": file_type,
                                "parser_info": parser_info,
                            }
                        )
                    else:
                        print(f"No match: {file} - {scanner_name}")
                except Exception as e:
                    rel_path = os.path.relpath(file_path, raw_folder)
                    print(f"Error processing {file} with {scanner_name} scanner: {str(e)}")
                    results.append(
                        {
                            "file": rel_path,
                            "full_path": file_path,
                            "scanner": scanner_name,
                            "error": str(e),
                        }
                    )

    print(f"Scan completed. Results: {results}")
    return Response({"results": results})


@api_view(["POST", "OPTIONS"])
@require_http_methods(["POST", "OPTIONS"])
def parse_system_files(request, system_id):
    """Parse system files with selected parsers"""
    if request.method == "OPTIONS":
        return Response(status=200)

    if denied := check_system_access(request, system_id, "parse_system_files"):
        return denied

    try:
        system = System.objects.get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    files_to_parse = request.data.get("files", [])
    results = []
    processed_paths = set()  # Track unique file paths

    total_files = len(files_to_parse)
    files_processed = 0

    raw_folder = os.path.join(
        settings.MEDIA_ROOT, system.organization.folder_path, system.folder_path, "raw"
    )
    system_folder = os.path.join(
        settings.MEDIA_ROOT, system.organization.folder_path, system.folder_path
    )

    # Set initial progress
    cache.set(f"parsing_progress_{system_id}", 0, 300)
    system.status = "Parsing in Progress"
    system.save(update_fields=["status"])

    # Send initial progress through WebSocket
    channel_layer = get_channel_layer()
    async_to_sync(channel_layer.group_send)(
        progress_group_for_system(system_id),
        {
            "type": "progress_message",
            "message": json.dumps({"system_id": system_id, "progress": 0, "status": system.status}),
        },
    )

    for file_info in files_to_parse:
        file_path = os.path.join(raw_folder, file_info["file"])

        # Skip if we've already processed this file path
        if file_path in processed_paths:
            logger.info(f"Skipping duplicate file in current batch: {file_path}")
            continue

        processed_paths.add(file_path)  # Add to processed set

        if not os.path.exists(file_path):
            results.append(
                {"file": file_info["file"], "status": f"Error: File not found at {file_path}"}
            )
            continue

        # Only use the first scanner
        scanner_name = file_info["scanners"][0]
        scanner_config = get_scanner_config(scanner_name)

        if scanner_config:
            try:
                file_type, parser_info = identify_file(file_path, scanner_config)
                if file_type:
                    # Check for existing completed ProcessedFile record
                    existing_processed = ProcessedFile.objects.filter(
                        system=system,
                        file_path=file_path,
                        parser_name=scanner_name,
                        status="COMPLETED",
                    ).exists()

                    if existing_processed:
                        logger.info(
                            f"File {file_path} was already successfully processed by parser {scanner_name}"
                        )
                        results.append(
                            {
                                "file": file_info["file"],
                                "full_path": file_path,
                                "scanner": scanner_name,
                                "status": "Already processed",
                            }
                        )
                        continue

                    # Get or create ProcessedFile record
                    processed_file, created = ProcessedFile.objects.get_or_create(
                        system=system,
                        file_path=file_path,
                        parser_name=scanner_name,
                        defaults={
                            "file_name": os.path.basename(file_path),
                            "file_type": scanner_name,
                            "status": "PARSING",
                            "started_at": timezone.now(),
                        },
                    )

                    # If record exists but isn't completed, update its status
                    if not created and processed_file.status != "COMPLETED":
                        processed_file.status = "PARSING"
                        processed_file.started_at = timezone.now()
                        processed_file.save()

                    parsed_data, output_file = apply_parsers(
                        file_path, file_type, parser_info, system_folder
                    )
                    results.append(
                        {
                            "file": file_info["file"],
                            "full_path": file_path,
                            "scanner": scanner_name,
                            "status": "Parsed successfully",
                            "stats": parsed_data,
                            "output_file": output_file,
                        }
                    )

                    # The task will update the ProcessedFile record with the correct counts
                    logger.info(f"Parsing task started for {file_path}")

            except Exception as e:
                # Update ProcessedFile status to FAILED on error
                if "processed_file" in locals():
                    processed_file.status = "FAILED"
                    processed_file.error_message = str(e)
                    processed_file.save()
                results.append(
                    {
                        "file": file_info["file"],
                        "full_path": file_path,
                        "scanner": scanner_name,
                        "status": f"Error: {str(e)}",
                    }
                )

        files_processed += 1
        progress = int((files_processed / total_files) * 100)
        cache.set(f"parsing_progress_{system_id}", progress, 300)

        # Send progress update through WebSocket
        async_to_sync(channel_layer.group_send)(
            progress_group_for_system(system_id),
            {
                "type": "progress_message",
                "message": json.dumps(
                    {"system_id": system_id, "progress": progress, "status": system.status}
                ),
            },
        )

    # Set final status and send final progress update
    system.status = "Ready for Analysis"
    system.processing_progress = 100
    system.save(update_fields=["status", "processing_progress"])
    async_to_sync(channel_layer.group_send)(
        progress_group_for_system(system_id),
        {
            "type": "progress_message",
            "message": json.dumps(
                {"system_id": system_id, "progress": 100, "status": "Ready for Analysis"}
            ),
        },
    )
    cache.set(f"parsing_progress_{system_id}", 100, 300)

    return Response({"message": "Processing completed", "results": results})


@api_view(["GET"])
def get_parse_status(request, task_id):
    """Get the status of a parsing task"""
    result = AsyncResult(task_id)
    if result.ready():
        if result.successful():
            return Response({"state": "SUCCESS", "progress": 100, "result": result.get()})
        else:
            return Response({"state": "FAILURE", "error": str(result.result)})
    else:
        return Response(
            {
                "state": result.state,
                "progress": result.info.get("progress", 0) if result.info else 0,
            }
        )


@api_view(["GET"])
def get_processed_files(request, system_id):
    if denied := check_system_access(request, system_id, "get_processed_files"):
        return denied
    try:
        from .acquisition_parse_summary import reconcile_parsing_state_for_read

        reconcile_parsing_state_for_read(system_id)
        # First, get raw records for debugging
        raw_records = (
            ProcessedFile.objects.filter(
                system_id=system_id,
                file_type__icontains="mft",  # Focus on MFT files
            )
            .values(
                "id",
                "file_path",
                "file_name",
                "file_type",
                "status",
                "records_processed",
                "failed_records",
                "parser_name",
                "started_at",
                "completed_at",
            )
            .order_by("file_path", "started_at")
        )

        logger.info(f"\n{'=' * 80}\nRaw ProcessedFile records from DB for system {system_id}:")
        for record in raw_records:
            logger.info(
                f"\nID: {record['id']}\n"
                f"File Path: {record['file_path']}\n"
                f"File Name: {record['file_name']}\n"
                f"Parser: {record['parser_name']}\n"
                f"Status: {record['status']}\n"
                f"Records Processed: {record['records_processed']}\n"
                f"Started: {record['started_at']}\n"
                f"Completed: {record['completed_at']}\n"
                f"{'=' * 40}"
            )

        # Get unique file paths
        unique_paths = set(record["file_path"] for record in raw_records)
        logger.info(f"\nUnique file paths found: {len(unique_paths)}")
        for path in unique_paths:
            logger.info(f"Path: {path}")
            matching_records = [r for r in raw_records if r["file_path"] == path]
            logger.info(f"Number of records for this path: {len(matching_records)}")

        # Get aggregated records as before
        processed_files = (
            ProcessedFile.objects.filter(system_id=system_id)
            .values("file_path")
            .annotate(
                id=Max("id"),
                file_name=Max("file_name"),
                file_type=Max("file_type"),
                status=Max("status"),
                records_processed=Max("records_processed"),
                failed_records=Max("failed_records"),
                error_message=Max("error_message"),
                started_at=Max("started_at"),
                completed_at=Max("completed_at"),
                parser_name=Max("parser_name"),
            )
            .order_by("-started_at")
        )

        data = list(processed_files)
        logger.info("\nAggregated response data:")
        for record in data:
            logger.info(
                f"\nFile: {record['file_name']}\n"
                f"Status: {record['status']}\n"
                f"Records Processed: {record['records_processed']}\n"
                f"Failed Records: {record['failed_records']}\n"
                f"{'=' * 40}"
            )

        return Response(data)
    except Exception as e:
        logger.error(f"Error in get_processed_files: {e}")
        return Response({"error": str(e)}, status=500)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_evidence_files(request, organization_id):
    """
    List a case's evidence parse rows, filterable by status / outcome.

    Query params:
      status — FAILED, PARTIAL, UNSUPPORTED, COMPLETED, or plain names
               (failed, partial, unsupported, parsed). Comma-separated OK.
      quarantined — true/false
      system_id — optional host filter
    """
    if denied := check_org_access(request, organization_id, "organization_evidence_files"):
        return denied

    from .parse_file_status import serialize_processed_file, status_query_values

    qs = ProcessedFile.objects.filter(system__organization_id=organization_id).select_related(
        "system"
    )
    status_values = status_query_values(request.query_params.get("status"))
    if status_values:
        qs = qs.filter(status__in=status_values)

    quarantined = request.query_params.get("quarantined")
    if quarantined is not None and str(quarantined).strip() != "":
        truthy = str(quarantined).strip().lower() in {"1", "true", "yes"}
        qs = qs.filter(quarantined=truthy)

    system_id = request.query_params.get("system_id")
    if system_id:
        try:
            qs = qs.filter(system_id=int(system_id))
        except (TypeError, ValueError):
            return Response({"error": "system_id must be an integer"}, status=400)

    qs = qs.order_by("-started_at", "-id")
    limit = min(int(request.query_params.get("limit") or 500), 2000)
    rows = list(qs[:limit])
    return Response(
        {
            "organization_id": int(organization_id),
            "count": len(rows),
            "files": [serialize_processed_file(row) for row in rows],
        }
    )


# Known artifact indices (lowercase); response normalizes to uppercase
KNOWN_ARTIFACT_INDICES = {
    "mft",
    "evtx",
    "registry",
    "defender",
    "useraccesslogging",
    "powershell",
    "prefetch",
    "usnjrnl",
    "shellbags",
    "lnk",
    "logfile",
    "browser_activity",
    "activities_cache",
    "eventlog",
    "amcache",
    "shimcache",
    "mpenginedb",
    "memory",
    "iis",
}


def _canonical_artifact_index(index_name: str) -> str | None:
    """Map physical ES index names (e.g. evtx-v2) to canonical artifact keys."""
    lower = (index_name or "").lower().strip()
    if not lower or lower.startswith("."):
        return None
    if lower in KNOWN_ARTIFACT_INDICES:
        return lower
    first = lower.split("-", 1)[0].split("_", 1)[0]
    if first == "ual":
        return "useraccesslogging"
    if first in KNOWN_ARTIFACT_INDICES:
        return first
    return None


@api_view(["GET"])
def get_artifact_types(request, system_name):
    """Get available artifact types for a system."""
    from .tenant_es import get_allowed_case_names, inject_case_name_filter
    from .tenant_permissions import check_tenant_assigned

    if denied := check_tenant_assigned(request, "get_artifact_types"):
        return denied
    try:
        es = get_es_client()
        body = {
            "size": 0,
            "query": {"term": {"system_name": system_name}},
            "aggs": {"indices": {"terms": {"field": "_index", "size": 50}}},
        }
        allowed = get_allowed_case_names(request.user)
        if allowed is not None:
            body = inject_case_name_filter(body, allowed)
        response = es.search(index="*", body=body, ignore_unavailable=True, allow_no_indices=True)
        buckets = (response.get("aggregations") or {}).get("indices", {}).get("buckets") or []
        artifact_types = set()
        for b in buckets:
            index_name = (b.get("key") or "").lower()
            canonical = _canonical_artifact_index(index_name)
            if canonical:
                artifact_types.add(canonical.upper())
        return Response(sorted(artifact_types))
    except Exception as e:
        logger.error(f"Error in get_artifact_types: {e}")
        return Response({"error": str(e)}, status=500)


@api_view(["GET", "OPTIONS"])
@require_http_methods(["GET", "OPTIONS"])
def parsing_progress(request, system_id):
    """Get the current parsing progress for a system"""
    if request.method == "OPTIONS":
        return Response(status=200)

    if denied := check_system_access(request, system_id, "parsing_progress"):
        return denied

    from .acquisition_parse_summary import reconcile_parsing_state_for_read

    reconcile_parsing_state_for_read(system_id)
    progress = cache.get(f"parsing_progress_{system_id}", 0)
    return Response({"progress": progress})


DETECTION_LIST_FIELDS = (
    "id",
    "name",
    "type",
    "description",
    "created_at",
    "updated_at",
    "source_repo",
    "source_path",
    "category",
    "is_enabled",
)


def _isoformat(value):
    return value.isoformat() if value is not None else None


def _detection_summary_payload(row: dict) -> dict:
    return {
        "id": row["id"],
        "name": row["name"],
        "type": row["type"],
        "description": row["description"] or "",
        "created_at": _isoformat(row["created_at"]),
        "updated_at": _isoformat(row["updated_at"]),
        "source_repo": row["source_repo"],
        "source_path": row["source_path"],
        "category": row["category"],
        "is_enabled": row["is_enabled"],
    }


def _detection_detail_payload(detection: Detection) -> dict:
    payload = _detection_summary_payload(
        {
            "id": detection.id,
            "name": detection.name,
            "type": detection.type,
            "description": detection.description,
            "created_at": detection.created_at,
            "updated_at": detection.updated_at,
            "source_repo": detection.source_repo,
            "source_path": detection.source_path,
            "category": detection.category,
            "is_enabled": detection.is_enabled,
        }
    )
    payload["content"] = detection.content or ""
    payload["rule_id"] = detection.stable_rule_id()
    return payload


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def detection_list(request):
    if request.method == "POST":
        from .views_detection_editor import create_platform_detection

        return create_platform_detection(request)
    rows = Detection.objects.order_by("type", "name", "id").values(*DETECTION_LIST_FIELDS)
    return JsonResponse({"detections": [_detection_summary_payload(row) for row in rows]})


@api_view(["GET", "PUT"])
@permission_classes([IsAuthenticated])
def detection_detail(request, detection_id):
    if request.method == "PUT":
        from .views_detection_editor import update_platform_detection

        return update_platform_detection(request, detection_id)
    try:
        detection = Detection.objects.get(pk=detection_id)
    except Detection.DoesNotExist:
        return JsonResponse({"error": "Not found"}, status=404)
    return JsonResponse({"detection": _detection_detail_payload(detection)})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def upload_zip_detections(request):
    if denied := check_staff_access(request, "upload_zip_detections"):
        return denied
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    if "file" not in request.FILES:
        return JsonResponse({"error": "No file provided"}, status=400)

    zip_file = request.FILES["file"]
    if not zip_file.name.endswith(".zip"):
        return JsonResponse({"error": "File must be a ZIP archive"}, status=400)

    with tempfile.TemporaryDirectory() as temp_dir:
        # Save zip file
        file_path = os.path.join(temp_dir, zip_file.name)
        with default_storage.open(file_path, "wb+") as destination:
            for chunk in zip_file.chunks():
                destination.write(chunk)

        # Extract zip
        from .utils import safe_extract_zip_archive

        with zipfile.ZipFile(file_path, "r") as zip_ref:
            safe_extract_zip_archive(zip_ref, temp_dir)

        # Process extracted files
        imported_rules = []
        for root, _, files in os.walk(temp_dir):
            for file in files:
                file_path = os.path.join(root, file)
                rule_type = None

                if file.endswith(".yar") or file.endswith(".yara"):
                    rule_type = "yara"
                elif file.endswith(".yml") or file.endswith(".yaml"):
                    rule_type = "sigma"
                elif file.endswith(".rules"):
                    rule_type = "suricata"

                if rule_type:
                    with open(file_path, "r") as f:
                        content = f.read()
                        detection = Detection.objects.create(
                            name=os.path.splitext(file)[0],
                            type=rule_type,
                            content=content,
                            description=f"Imported from {zip_file.name}",
                        )
                        imported_rules.append(
                            {"id": detection.id, "name": detection.name, "type": detection.type}
                        )

    return JsonResponse(
        {"message": f"Successfully imported {len(imported_rules)} rules", "rules": imported_rules}
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def upload_single_rule(request):
    if denied := check_staff_access(request, "upload_single_rule"):
        return denied
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    try:
        data = json.loads(request.body)
        content = data.get("content")
        rule_type = data.get("type")

        if not content or not rule_type:
            return JsonResponse({"error": "Missing content or type"}, status=400)

        # Extract name from first line or use default
        name = content.split("\n")[0].strip()
        if not name:
            name = f"New {rule_type.upper()} Rule"

        detection = Detection.objects.create(
            name=name, type=rule_type, content=content, description="Manually added rule"
        )

        return JsonResponse(
            {
                "message": "Rule uploaded successfully",
                "rule": {"id": detection.id, "name": detection.name, "type": detection.type},
            }
        )
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON"}, status=400)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def clone_detection_repo(request):
    if denied := check_staff_access(request, "clone_detection_repo"):
        return denied
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    try:
        data = json.loads(request.body)
        repo_url = data.get("repository")
        library_type = data.get("library_type", "core")

        if not repo_url:
            return JsonResponse({"error": "Repository URL is required"}, status=400)

        logger.info(f"Cloning repository {repo_url} with library type {library_type}")

        with tempfile.TemporaryDirectory() as temp_dir:
            # Clone the repository
            logger.info(f"Cloning into {temp_dir}")
            repo = git.Repo.clone_from(repo_url, temp_dir)

            # Get the current version (latest tag)
            tags = sorted(repo.tags, key=lambda t: t.commit.committed_datetime)
            current_version = tags[-1].name if tags else "main"
            logger.info(f"Current version: {current_version}")

            # Create or update repository record
            detection_repo, created = DetectionRepository.objects.get_or_create(
                url=repo_url,
                defaults={
                    "name": "SigmaHQ",
                    "repo_type": "sigma",
                    "library_type": library_type,
                    "current_version": current_version,
                    "latest_version": current_version,
                    "description": "Generic Signature Format for SIEM Systems",
                },
            )

            if not created:
                detection_repo.current_version = current_version
                detection_repo.library_type = library_type
                detection_repo.last_updated = datetime.now()
                detection_repo.save()

            # Process rules based on library type
            rules_path = os.path.join(temp_dir, "rules")
            imported_rules = []

            if os.path.exists(rules_path):
                logger.info(f"Processing rules from {rules_path}")
                # Get all .yml and .yaml files recursively
                for root, _, files in os.walk(rules_path):
                    for file in files:
                        if file.endswith((".yml", ".yaml")):
                            file_path = os.path.join(root, file)
                            try:
                                with open(file_path, "r", encoding="utf-8") as f:
                                    content = f.read()
                                    relative_path = os.path.relpath(file_path, rules_path)

                                    # Extract category from path
                                    path_parts = relative_path.split(os.sep)
                                    category = (
                                        path_parts[0] if len(path_parts) > 1 else "uncategorized"
                                    )

                                    # Skip rules not matching the selected library type
                                    if library_type == "core" and category not in [
                                        "windows",
                                        "linux",
                                        "macos",
                                    ]:
                                        continue
                                    elif library_type == "core_plus" and category in [
                                        "experimental",
                                        "unsupported",
                                    ]:
                                        continue
                                    elif library_type == "emerging_threats" and category not in [
                                        "emerging-threats"
                                    ]:
                                        continue

                                    # Create detection record
                                    detection = Detection.objects.create(
                                        name=os.path.splitext(file)[0],
                                        type="sigma",
                                        content=content,
                                        description=f"Imported from SigmaHQ/sigma ({category})",
                                        source_repo=repo_url,
                                        source_path=relative_path,
                                        category=category,
                                    )
                                    imported_rules.append(
                                        {
                                            "id": detection.id,
                                            "name": detection.name,
                                            "type": detection.type,
                                            "path": relative_path,
                                            "category": category,
                                        }
                                    )
                                    logger.info(f"Imported rule: {detection.name} ({category})")
                            except Exception as e:
                                logger.error(f"Error processing file {file_path}: {str(e)}")
                                continue

            # Update rules count
            detection_repo.rules_count = len(imported_rules)
            detection_repo.save()

            logger.info(f"Successfully imported {len(imported_rules)} rules")
            return JsonResponse(
                {
                    "message": f"Successfully imported {len(imported_rules)} rules",
                    "rules": imported_rules,
                    "repository": {
                        "id": detection_repo.id,
                        "name": detection_repo.name,
                        "current_version": detection_repo.current_version,
                        "rules_count": detection_repo.rules_count,
                    },
                }
            )

    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON"}, status=400)
    except git.GitCommandError as e:
        logger.error(f"Git error: {str(e)}")
        return JsonResponse({"error": f"Git error: {str(e)}"}, status=500)
    except Exception as e:
        logger.error(f"Unexpected error: {str(e)}")
        return JsonResponse({"error": f"Unexpected error: {str(e)}"}, status=500)


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def detection_group_list(request):
    if request.method == "GET":
        groups = detection_groups_for_user(request.user)
        return JsonResponse(
            {
                "groups": [
                    {
                        "id": g.id,
                        "name": g.name,
                        "description": g.description,
                        "created_at": g.created_at.isoformat(),
                        "detection_count": g.detections.count(),
                    }
                    for g in groups
                ]
            }
        )
    elif request.method == "POST":
        try:
            data = json.loads(request.body)
            name = data.get("name")
            description = data.get("description", "")

            if not name:
                return JsonResponse({"error": "Name is required"}, status=400)

            if is_staff_user(request.user):
                organization_id = None
            else:
                organization_id = get_user_organization_id(request.user)
                if organization_id is None:
                    return JsonResponse(UNASSIGNED_FORBIDDEN_BODY, status=403)

            group = DetectionGroup.objects.create(
                name=name,
                description=description,
                organization_id=organization_id,
                created_by=request.user if request.user.is_authenticated else None,
            )

            return JsonResponse(
                {
                    "message": "Group created successfully",
                    "group": {
                        "id": group.id,
                        "name": group.name,
                        "description": group.description,
                        "created_at": group.created_at.isoformat(),
                        "detection_count": 0,
                    },
                }
            )
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON"}, status=400)

    return JsonResponse({"error": "Method not allowed"}, status=405)


@api_view(["GET", "PUT", "DELETE"])
@permission_classes([IsAuthenticated])
def detection_group_detail(request, group_id):
    try:
        group = DetectionGroup.objects.get(id=group_id)
    except DetectionGroup.DoesNotExist:
        return JsonResponse({"error": "Group not found"}, status=404)

    if denied := check_detection_group_access(request, group, "detection_group_detail"):
        return JsonResponse(denied.data, status=denied.status_code)

    if request.method == "GET":
        return JsonResponse(
            {
                "group": {
                    "id": group.id,
                    "name": group.name,
                    "description": group.description,
                    "created_at": group.created_at.isoformat(),
                    "detections": [
                        {"id": d.id, "name": d.name, "type": d.type, "description": d.description}
                        for d in group.detections.all()
                    ],
                }
            }
        )
    elif request.method == "PUT":
        try:
            data = json.loads(request.body)

            if "name" in data:
                group.name = data["name"]
            if "description" in data:
                group.description = data["description"]
            if "detections" in data:
                group.detections.set(Detection.objects.filter(id__in=data["detections"]))

            group.save()

            return JsonResponse(
                {
                    "message": "Group updated successfully",
                    "group": {
                        "id": group.id,
                        "name": group.name,
                        "description": group.description,
                        "detection_count": group.detections.count(),
                    },
                }
            )
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON"}, status=400)
    elif request.method == "DELETE":
        group.delete()
        return JsonResponse({"message": "Group deleted successfully"})

    return JsonResponse({"error": "Method not allowed"}, status=405)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def check_repo_updates(request):
    """Check for updates in detection repositories."""
    if denied := check_staff_access(request, "check_repo_updates"):
        return denied
    try:
        repos = DetectionRepository.objects.all()
        updates_available = []

        for repo in repos:
            if repo.repo_type == "sigma":
                # Get latest release from GitHub API
                response = requests.get(
                    "https://api.github.com/repos/SigmaHQ/sigma/releases/latest",
                    headers={"Accept": "application/vnd.github.v3+json"},
                )

                if response.ok:
                    latest = response.json()
                    latest_version = latest["tag_name"]

                    # Update repository info
                    repo.latest_version = latest_version
                    repo.last_checked = datetime.now()
                    repo.save()

                    if repo.needs_update():
                        updates_available.append(
                            {
                                "id": repo.id,
                                "name": repo.name,
                                "current_version": repo.current_version,
                                "latest_version": repo.latest_version,
                                "release_notes": latest["body"],
                            }
                        )

        return JsonResponse({"updates_available": updates_available})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)


@api_view(["GET"])
def get_vault_files(request, system_id):
    """Get all files in the vault for a system"""
    if denied := check_system_access(request, system_id, "get_vault_files"):
        return denied
    try:
        system = System.objects.get(id=system_id)
        files = VaultFile.objects.filter(system=system)

        return JsonResponse(
            {
                "files": [
                    {
                        "id": file.id,
                        "filename": file.filename,
                        "file_type": file.file_type,
                        "size": file.size,
                        "created_at": file.created_at.isoformat(),
                        "source": file.source,
                        "status": file.status,
                        "path": file.path,
                        "hashes": {
                            "md5": file.hash_md5,
                            "sha1": file.hash_sha1,
                            "sha256": file.hash_sha256,
                        }
                        if file.hash_md5
                        else None,
                    }
                    for file in files
                ]
            }
        )
    except System.DoesNotExist:
        return JsonResponse({"error": "System not found"}, status=404)
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)


@api_view(["GET"])
def download_vault_file(request, system_id, file_id):
    """Download a file from the vault"""
    if denied := check_system_access(request, system_id, "download_vault_file"):
        return denied
    try:
        system = System.objects.get(id=system_id)
        vault_file = VaultFile.objects.get(id=file_id, system=system)

        if vault_file.status != "available":
            return JsonResponse({"error": "File is not available for download"}, status=400)

        file_path = vault_file.get_file_path()
        if not os.path.exists(file_path):
            return JsonResponse({"error": "File not found"}, status=404)

        with open(file_path, "rb") as f:
            response = HttpResponse(f.read(), content_type="application/octet-stream")
            response["Content-Disposition"] = f'attachment; filename="{vault_file.filename}"'
            return response

    except System.DoesNotExist:
        return JsonResponse({"error": "System not found"}, status=404)
    except VaultFile.DoesNotExist:
        return JsonResponse({"error": "File not found"}, status=404)
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)
