"""Named write and probe VQL allowlists (Spec v3 ticket B / ADR 0019).

WRITE_QUERIES may only be sent through ``VelociraptorClient.run_write`` with a
``CapabilityGrant``. PROBE_QUERIES may only be sent through ``run_probe``.
``run_query`` rejects both sets. User-supplied values belong in VQLEnv; never
paste them into query text.
"""

from __future__ import annotations

from typing import Final

# Plugins / tokens that must never appear in this module (write allowlist).
# collect_client / cancel_flow are the only permitted write plugins and appear
# intentionally in WRITE_QUERIES — they are not listed here.
FORBIDDEN_WRITE_MODULE_PLUGINS: Final[tuple[str, ...]] = (
    "hunt",
    "hunt_update",
    "label",
    "execve",
    "upload",
    "http_client",
    "artifact_set",
    "rm",
    "notebook_create",
    "notebook_update",
    "notebook_delete",
    "Generic.Client.VQL",
)

# Named write queries only. Env placeholders: ClientId, FlowId, ArtifactsJson,
# EnvJson (collector parameters), MaxBytes, TimeoutSeconds. User values never
# appear in query text — only as VQLEnv keys consumed via parse_json / atoi.
WRITE_QUERIES: Final[dict[str, str]] = {
    "collect_client": (
        "LET _artifacts <= parse_json(data=ArtifactsJson) "
        "LET _env <= parse_json(data=EnvJson) "
        "SELECT * FROM collect_client("
        "client_id=ClientId, artifacts=_artifacts, env=_env, "
        "timeout=atoi(string=TimeoutSeconds), max_bytes=atoi(string=MaxBytes))"
    ),
    "cancel_flow": ("SELECT * FROM cancel_flow(client_id=ClientId, flow_id=FlowId)"),
}

WRITE_QUERY_NAMES: Final[frozenset[str]] = frozenset(WRITE_QUERIES)

# Probe reads — not part of the product read allowlist in queries.py.
PROBE_QUERIES: Final[dict[str, str]] = {
    "self_user": "SELECT * FROM user(user=whoami())",
    "artifact_defs": "SELECT name FROM artifact_definitions()",
}

PROBE_QUERY_NAMES: Final[frozenset[str]] = frozenset(PROBE_QUERIES)


def get_write_query_vql(name: str) -> str:
    """Return allowlisted write VQL for ``name`` or raise KeyError."""
    return WRITE_QUERIES[name]


def get_probe_query_vql(name: str) -> str:
    """Return allowlisted probe VQL for ``name`` or raise KeyError."""
    return PROBE_QUERIES[name]
