"""Named read-only VQL allowlist (AC 4).

Only these query names may be sent through the Velociraptor client.
User-supplied values belong in VQLEnv; never paste them into query text.
VFSGetBuffer is a separate gRPC RPC (not VQL) and is allowlisted by name
on the client method surface.
"""

from __future__ import annotations

from typing import Final

# Write / mutation plugins that must never appear in this module's query text.
# A unit test fails if any of these substrings appear in ALLOWED_QUERIES values.
# Matched as plugin-style tokens (name followed by '(') so read-only
# `uploads(...)` is not confused with a write `upload(...)`.
FORBIDDEN_WRITE_PLUGINS: Final[tuple[str, ...]] = (
    "collect_client",
    "cancel_flow",
    "hunt",
    "label",
    "create_flow_download",
    "create_hunt_download",
    "artifact_set",
    "execve",
    "rm",
    "upload",
    "http_client",
    "notebook_create",
)

# Named queries only. Values use VQL env placeholders (ClientId, FlowId, …).
ALLOWED_QUERIES: Final[dict[str, str]] = {
    "info": "SELECT * FROM info()",
    "clients": "SELECT * FROM clients()",
    "alerts_source": (
        "SELECT * FROM source(artifact=Artifact, start_time=StartTime, end_time=EndTime)"
    ),
    "flows": "SELECT * FROM flows(client_id=ClientId)",
    "uploads": "SELECT * FROM uploads(client_id=ClientId, flow_id=FlowId)",
}

ALLOWED_QUERY_NAMES: Final[frozenset[str]] = frozenset(ALLOWED_QUERIES)


def get_query_vql(name: str) -> str:
    """Return allowlisted VQL for ``name`` or raise KeyError."""
    return ALLOWED_QUERIES[name]
