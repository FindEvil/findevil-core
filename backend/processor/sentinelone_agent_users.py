"""Derive Windows usernames from SentinelOne agent inventory payloads."""

from __future__ import annotations

from typing import Any

# Documented on SentinelOne Management API v2.1 agent objects; consoles may
# populate one or more of these keys (see agents list / single-agent responses).
_AGENT_WINDOWS_USER_KEYS: tuple[str, ...] = (
    "lastLoggedInUserName",
    "lastLoggedInUser",
    "loggedInUserName",
    "activeUser",
    "osUsername",
)


def normalize_windows_account_name(value: str) -> str:
    """Return the local account segment (no DOMAIN\\ prefix or UPN domain)."""
    text = (value or "").strip()
    if not text:
        return ""
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip()


def windows_usernames_from_agent(agent: dict[str, Any]) -> tuple[list[str], str | None]:
    """
    Extract Windows usernames from a SentinelOne agent dict.

    Returns (unique_usernames, primary_username). ``primary_username`` is taken
    from the first populated field in priority order (``lastLoggedInUserName`` first).
    """
    found: list[str] = []
    primary: str | None = None
    for key in _AGENT_WINDOWS_USER_KEYS:
        raw = agent.get(key)
        if not isinstance(raw, str) or not raw.strip():
            continue
        name = normalize_windows_account_name(raw)
        if not name:
            continue
        if primary is None:
            primary = name
        lowered = {item.lower() for item in found}
        if name.lower() not in lowered:
            found.append(name)
    return found, primary
