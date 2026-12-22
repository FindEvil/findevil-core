"""CrowdStrike Falcon Real Time Response (RTR) API helpers."""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Tuple

import requests

logger = logging.getLogger(__name__)


def _falcon_error_message(response: requests.Response) -> str:
    """Extract a user-facing message from a Falcon error response."""
    extra = ""
    try:
        payload = response.json()
        err_list = payload.get("errors") or []
        if err_list:
            first = err_list[0]
            if isinstance(first, dict):
                bit = first.get("message") or first.get("code") or ""
                if bit:
                    extra = str(bit)
            elif isinstance(first, str) and first:
                extra = first
    except Exception:
        pass
    if extra:
        return f"Falcon HTTP {response.status_code}: {extra}"
    return f"Falcon HTTP {response.status_code}"


class CrowdStrikeRTRMixin:
    """RTR operations for CrowdStrikeConnector."""

    def _rtr_json_request(
        self, method: str, endpoint: str, **kwargs
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """
        Make an authenticated RTR request and parse JSON.

        Returns (body_dict, None) on success or (None, error_message) on failure.
        """
        if not self.authenticated and not self.authenticate():
            detail = getattr(self, "last_auth_error", None) or "OAuth failed."
            return None, detail

        if endpoint.startswith("http://") or endpoint.startswith("https://"):
            url = endpoint
        else:
            url = f"{self.base_url}/{endpoint.lstrip('/')}"

        try:
            response = self.session.request(
                method, url, timeout=kwargs.pop("timeout", 120), **kwargs
            )
        except requests.exceptions.RequestException as exc:
            logger.error("RTR request failed: %s", exc)
            return None, str(exc)

        if response.status_code == 403:
            return None, (
                "Falcon denied access (HTTP 403). Enable Real Time Response — READ and "
                "Real Time Response — WRITE on your API client."
                + (
                    f" {_falcon_error_message(response).split(': ', 1)[-1]}"
                    if response.text
                    else ""
                )
            )

        if not response.ok:
            return None, _falcon_error_message(response)

        try:
            return response.json(), None
        except ValueError:
            return None, "Invalid JSON response from Falcon RTR API."

    def init_rtr_session(self, device_id: str) -> Tuple[Optional[str], Optional[str]]:
        """
        Initialize an RTR session on a host.

        Returns (session_id, None) or (None, error_message).
        """
        body, err = self._rtr_json_request(
            "POST",
            "real-time-response/entities/sessions/v1",
            json={
                "device_id": device_id,
                "queue_offline": False,
                "timeout": 120,
            },
        )
        if err:
            return None, err
        resources = (body or {}).get("resources") or []
        if not resources:
            return None, "Falcon did not return an RTR session ID."
        session_id = resources[0].get("session_id") or resources[0].get("id")
        if not session_id:
            return None, "Falcon RTR session response missing session_id."
        return str(session_id), None

    def rtr_get_file(self, session_id: str, file_path: str) -> Tuple[Optional[str], Optional[str]]:
        """
        Execute the active-responder `get` command.

        Returns (cloud_request_id, None) or (None, error_message).
        """
        command_string = f'get "{file_path}"'
        body, err = self._rtr_json_request(
            "POST",
            "real-time-response/entities/active-responder-command/v1",
            json={
                "session_id": session_id,
                "base_command": "get",
                "command_string": command_string,
            },
        )
        if err:
            return None, err
        resources = (body or {}).get("resources") or []
        if not resources:
            return None, "Falcon did not acknowledge the get command."
        cloud_request_id = resources[0].get("cloud_request_id") or resources[0].get("task_id")
        if not cloud_request_id:
            return None, "Falcon get command response missing cloud_request_id."
        return str(cloud_request_id), None

    def rtr_list_files_v2(
        self, session_id: str
    ) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
        """List files uploaded to the RTR session."""
        body, err = self._rtr_json_request(
            "GET",
            "real-time-response/entities/file/v2",
            params={"session_id": session_id},
        )
        if err:
            return None, err
        return (body or {}).get("resources") or [], None

    def rtr_download_file(
        self, session_id: str, sha256: str, filename: str
    ) -> Tuple[Optional[bytes], Optional[str]]:
        """Download extracted file contents (7z archive) from Falcon cloud."""
        if not self.authenticated and not self.authenticate():
            detail = getattr(self, "last_auth_error", None) or "OAuth failed."
            return None, detail

        url = f"{self.base_url}/real-time-response/entities/extracted-file-contents/v1"
        params = {
            "session_id": session_id,
            "sha256": sha256,
            "filename": filename,
            "stream": "true",
        }
        headers = {"Accept": "*/*"}

        last_error: Optional[str] = None
        for attempt in range(20):
            try:
                response = self.session.get(
                    url,
                    params=params,
                    headers=headers,
                    timeout=300,
                    stream=True,
                )
            except requests.exceptions.RequestException as exc:
                logger.error("RTR file download failed: %s", exc)
                return None, str(exc)

            if response.status_code in (404, 425) or (
                not response.ok and response.status_code >= 500
            ):
                last_error = _falcon_error_message(response)
                response.close()
                time.sleep(3)
                continue

            if not response.ok:
                response.close()
                return None, _falcon_error_message(response)

            chunks: list[bytes] = []
            try:
                for chunk in response.iter_content(chunk_size=65536):
                    if chunk:
                        chunks.append(chunk)
            finally:
                response.close()

            content = b"".join(chunks)
            if content:
                return content, None
            last_error = "Empty download from Falcon."
            time.sleep(3)

        return None, last_error or "Timed out downloading file from Falcon cloud."

    def rtr_delete_file_v2(self, session_id: str, file_id: str) -> None:
        """Best-effort delete of a cloud session file."""
        self._rtr_json_request(
            "DELETE",
            "real-time-response/entities/file/v2",
            params={"session_id": session_id, "ids": file_id},
        )

    def rtr_delete_session(self, session_id: str) -> None:
        """Best-effort delete of an RTR session."""
        self._rtr_json_request(
            "DELETE",
            "real-time-response/entities/sessions/v1",
            params={"session_id": session_id},
        )
