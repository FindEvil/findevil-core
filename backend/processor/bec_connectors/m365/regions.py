"""Microsoft 365 / Entra cloud endpoints (commercial default)."""

from __future__ import annotations

from urllib.parse import urlparse

M365_CLOUD_COMMERCIAL = "commercial"
M365_CLOUD_GCC = "gcc"
M365_CLOUD_GCC_HIGH = "gcc_high"
M365_CLOUD_DOD = "dod"
M365_CLOUD_CUSTOM = "custom"

M365_CLOUD_CHOICES = [
    (M365_CLOUD_COMMERCIAL, "Microsoft 365 (Worldwide / Commercial)"),
    (M365_CLOUD_GCC, "GCC"),
    (M365_CLOUD_GCC_HIGH, "GCC High"),
    (M365_CLOUD_DOD, "DoD"),
    (M365_CLOUD_CUSTOM, "Custom (advanced)"),
]

_GRAPH_HOSTS: dict[str, str] = {
    M365_CLOUD_COMMERCIAL: "https://graph.microsoft.com",
    M365_CLOUD_GCC: "https://graph.microsoft.com",
    M365_CLOUD_GCC_HIGH: "https://graph.microsoft.us",
    M365_CLOUD_DOD: "https://dod-graph.microsoft.us",
}

_LOGIN_HOSTS: dict[str, str] = {
    M365_CLOUD_COMMERCIAL: "https://login.microsoftonline.com",
    M365_CLOUD_GCC: "https://login.microsoftonline.com",
    M365_CLOUD_GCC_HIGH: "https://login.microsoftonline.us",
    M365_CLOUD_DOD: "https://login.microsoftonline.us",
}

_MANAGE_API_HOSTS: dict[str, str] = {
    M365_CLOUD_COMMERCIAL: "https://manage.office.com",
    M365_CLOUD_GCC: "https://manage.office.com",
    M365_CLOUD_GCC_HIGH: "https://manage.office365.us",
    M365_CLOUD_DOD: "https://manage.protection.office365.us",
}


def graph_base_url(cloud: str, *, custom_graph_url: str = "") -> str:
    code = (cloud or M365_CLOUD_COMMERCIAL).strip().lower()
    if code == M365_CLOUD_CUSTOM:
        url = (custom_graph_url or "").strip().rstrip("/")
        if not url:
            raise ValueError("custom_graph_url is required for Custom cloud")
        return url
    return _GRAPH_HOSTS.get(code, _GRAPH_HOSTS[M365_CLOUD_COMMERCIAL])


def login_base_url(cloud: str, *, custom_login_url: str = "") -> str:
    code = (cloud or M365_CLOUD_COMMERCIAL).strip().lower()
    if code == M365_CLOUD_CUSTOM:
        url = (custom_login_url or "").strip().rstrip("/")
        if not url:
            raise ValueError("custom_login_url is required for Custom cloud")
        return url
    return _LOGIN_HOSTS.get(code, _LOGIN_HOSTS[M365_CLOUD_COMMERCIAL])


def management_api_base_url(cloud: str, *, custom_manage_url: str = "") -> str:
    code = (cloud or M365_CLOUD_COMMERCIAL).strip().lower()
    if code == M365_CLOUD_CUSTOM:
        url = (custom_manage_url or "").strip().rstrip("/")
        if not url:
            raise ValueError("custom_manage_url is required for Custom cloud")
        return url
    return _MANAGE_API_HOSTS.get(code, _MANAGE_API_HOSTS[M365_CLOUD_COMMERCIAL])


def admin_consent_url(
    *,
    cloud: str,
    tenant: str,
    client_id: str,
    redirect_uri: str,
    state: str,
) -> str:
    login = login_base_url(cloud)
    tenant_part = tenant.strip() or "organizations"
    from urllib.parse import quote

    return (
        f"{login}/{tenant_part}/v2.0/adminconsent"
        f"?client_id={quote(client_id)}"
        f"&scope={quote('https://graph.microsoft.com/.default')}"
        f"&redirect_uri={quote(redirect_uri)}"
        f"&state={quote(state)}"
    )


def entra_app_registration_console_url(cloud: str) -> str:
    """Deep link for client's admin to review enterprise apps (not Find Evil app registration)."""
    if cloud in (M365_CLOUD_GCC_HIGH, M365_CLOUD_DOD):
        return "https://portal.azure.us/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/RegisteredApps"
    return "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/RegisteredApps"


def cloud_from_graph_url(url: str) -> str:
    host = (urlparse(url).hostname or "").lower()
    if "microsoft.us" in host or "office365.us" in host:
        return M365_CLOUD_GCC_HIGH
    return M365_CLOUD_COMMERCIAL


def region_label(cloud: str) -> str:
    for code, label in M365_CLOUD_CHOICES:
        if code == cloud:
            return label
    return cloud or M365_CLOUD_COMMERCIAL
