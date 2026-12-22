"""Dial target from ``api_connection_string`` (Gate 1 / AC 9).

First connect reads host and port from the uploaded ``api_client.yaml``.
Optional form address and port override that target when staff or a test
sends them. A missing port defaults to 8001.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

_HOST_PORT_RE = re.compile(
    r"^(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<host>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?))(?::(?P<port>\d{1,5}))?$"
)


def prefill_host_port_from_connection_string(
    connection_string: str,
) -> tuple[str | None, int | None]:
    """Extract host and optional port from ``api_connection_string``.

    Accepts ``host:port``, ``[ipv6]:port``, or a URL-like value. Returns
    ``(None, None)`` when the string cannot be parsed. Never dials.
    """
    raw = (connection_string or "").strip()
    if not raw:
        return None, None

    # URL form (rare but seen in some configs).
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname
        port = parsed.port
        return (host or None), (int(port) if port else None)

    match = _HOST_PORT_RE.match(raw)
    if not match:
        return None, None
    host = match.group("v6") or match.group("host")
    port_s = match.group("port")
    if not host:
        return None, None
    port = int(port_s) if port_s else None
    if port is not None and not (1 <= port <= 65535):
        return host, None
    return host, port
