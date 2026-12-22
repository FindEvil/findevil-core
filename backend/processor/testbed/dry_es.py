"""Network-free Elasticsearch sink so parsers can count records offline.

The dry client is intentionally strict: any method a parser calls that we have
not implemented raises ``DryEsUnimplementedError`` with a clear message so the
scorecard shows a harness bug, not a generic ``parse`` failure.
"""

from __future__ import annotations

import json
from contextlib import ExitStack, contextmanager
from typing import Any, Iterator
from unittest.mock import patch


class DryEsUnimplementedError(AttributeError):
    """Raised when a parser calls a dry-ES API we have not shimmed yet."""


def _unimplemented(owner: str, name: str) -> None:
    raise DryEsUnimplementedError(
        f"testbed dry ES sink: unimplemented {owner}.{name} — "
        "extend processor.testbed.dry_es (harness bug, not a corpus parse failure)"
    )


def _approx_action_bytes(action: Any) -> int:
    """Approximate bulk-action size for dry-sink scorecards.

    For the FE ``ocsf-bulk`` path, ``_source`` is already a serialized JSON
    string. Counting ``len(_source)`` plus a cheap dump of the remaining
    action metadata avoids re-serializing every document — that
    ``json.dumps(action)`` path dominated dry-sink py-spy samples (#433 /
    #432). Dict ``_source`` (CSV / other parsers) still falls back to a full
    ``json.dumps``.
    """
    if isinstance(action, dict):
        source = action.get("_source")
        if isinstance(source, (str, bytes)):
            source_len = (
                len(source)
                if isinstance(source, (bytes, bytearray))
                else len(source.encode("utf-8"))
            )
            envelope = {key: value for key, value in action.items() if key != "_source"}
            try:
                meta_len = len(json.dumps(envelope, default=str).encode("utf-8"))
            except (TypeError, ValueError):
                meta_len = 0
            # Account for the "_source" key wrapper without dumping the body.
            return source_len + meta_len + len('"_source":')
    try:
        return len(json.dumps(action, default=str).encode("utf-8"))
    except (TypeError, ValueError):
        return 0


def _validate_action(action: Any) -> bool:
    """Return True when action looks like an ES bulk index/create/update/delete op."""
    if not isinstance(action, dict):
        return False
    if "_source" in action or "doc" in action:
        return True
    # helpers also accept { "index": {...}, ... } style — rare in Find Evil Core
    return any(k in action for k in ("_index", "index", "create", "update", "delete"))


def _as_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _iter_ndjson_bulk_pairs(body: Any) -> list[tuple[Any, Any]]:
    """Split a bulk body into (meta, source) pairs.

    List bodies are treated as alternating meta/source entries (elasticsearch-py
    helpers shape). String/bytes bodies are split on newlines; trailing empties
    from a final newline are ignored.
    """
    if body is None:
        return []
    if isinstance(body, (list, tuple)):
        pairs: list[tuple[Any, Any]] = []
        for i in range(0, len(body) - 1, 2):
            pairs.append((body[i], body[i + 1]))
        return pairs
    if isinstance(body, (bytes, bytearray)):
        text = bytes(body).decode("utf-8", errors="replace")
    elif isinstance(body, str):
        text = body
    else:
        return []
    lines = text.split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    pairs = []
    for i in range(0, len(lines) - 1, 2):
        pairs.append((lines[i], lines[i + 1]))
    return pairs


class _StrictAttr:
    """Mixin: unknown attributes fail loudly."""

    _owner_name = "object"

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        _unimplemented(self._owner_name, name)


class _FakeIndices(_StrictAttr):
    _owner_name = "indices"

    def __init__(self, sink: "DryElasticsearch") -> None:
        self._sink = sink
        self._created: set[str] = set()

    def exists(self, *args: Any, **kwargs: Any) -> bool:
        index = kwargs.get("index") or (args[0] if args else None)
        if index is None:
            return False
        return str(index) in self._created

    def create(self, *args: Any, **kwargs: Any) -> dict:
        index = kwargs.get("index") or (args[0] if args else None)
        if index is not None:
            self._created.add(str(index))
        return {"acknowledged": True, "index": index}

    def put_mapping(self, *args: Any, **kwargs: Any) -> dict:
        return {"acknowledged": True}

    def get_mapping(self, *args: Any, **kwargs: Any) -> dict:
        index = kwargs.get("index") or (args[0] if args else "")
        return {str(index): {"mappings": {}}} if index else {}

    def put_settings(self, *args: Any, **kwargs: Any) -> dict:
        return {"acknowledged": True}

    def refresh(self, *args: Any, **kwargs: Any) -> dict:
        return {"_shards": {"successful": 1, "failed": 0, "total": 1}}

    def put_alias(self, *args: Any, **kwargs: Any) -> dict:
        return {"acknowledged": True}

    def update_aliases(self, *args: Any, **kwargs: Any) -> dict:
        return {"acknowledged": True}

    def exists_alias(self, *args: Any, **kwargs: Any) -> bool:
        return False

    def get_alias(self, *args: Any, **kwargs: Any) -> dict:
        return {}

    def delete(self, *args: Any, **kwargs: Any) -> dict:
        index = kwargs.get("index") or (args[0] if args else None)
        if index is not None:
            self._created.discard(str(index))
        return {"acknowledged": True}


class DryElasticsearch(_StrictAttr):
    """Counting sink: no sockets; validates bulk action shape."""

    _owner_name = "client"

    def __init__(self) -> None:
        self.indices = _FakeIndices(self)
        self.records_indexed = 0
        self.records_failed = 0
        self.bytes_indexed = 0

    def ping(self, *args: Any, **kwargs: Any) -> bool:
        return True

    def info(self, *args: Any, **kwargs: Any) -> dict:
        return {"cluster_name": "testbed-dry", "version": {"number": "0.0.0-dry"}}

    def search(self, *args: Any, **kwargs: Any) -> dict:
        # Parsers that enrich from sibling indices get empty hits offline.
        return {"hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}

    def delete_by_query(self, *args: Any, **kwargs: Any) -> dict:
        return {"deleted": 0}

    def index(self, *args: Any, **kwargs: Any) -> dict:
        body = kwargs.get("body") or kwargs.get("document") or {}
        self.records_indexed += 1
        self.bytes_indexed += _approx_action_bytes(body)
        return {"result": "created", "_id": "dry"}

    def bulk(self, *args: Any, **kwargs: Any) -> dict:
        """Count NDJSON bulk bodies (list or string) for the raw ocsf-bulk path (#434).

        Accepts the same shapes elasticsearch-py ``_bulk_body`` does: a list of
        alternating action-meta / source lines, or a single NDJSON string/bytes.
        Avoids re-serializing string sources. Returns ``errors=False`` with an
        empty ``items`` list on the success path so scorecard runs stay cheap;
        partial-failure unit tests mock ``es.bulk`` with a full ``items[]``.
        """
        body = kwargs.get("body")
        if body is None and args:
            body = args[0]
        pairs = _iter_ndjson_bulk_pairs(body)
        for meta_line, source_line in pairs:
            meta_text = _as_text(meta_line)
            source_text = _as_text(source_line)
            self.records_indexed += 1
            self.bytes_indexed += len(meta_text.encode("utf-8")) + len(source_text.encode("utf-8"))
        # Empty items + errors=False → MFT raw consumer counts the whole chunk
        # without walking a synthetic items[] list (#434 scorecard hot path).
        return {"errors": False, "items": []}

    def ingest_action(self, action: Any) -> bool:
        if not _validate_action(action):
            self.records_failed += 1
            return False
        self.records_indexed += 1
        self.bytes_indexed += _approx_action_bytes(action)
        return True


def _dry_index_action_stream(es: Any, actions: Any, **kwargs: Any) -> tuple[int, int]:
    """Dry stand-in for ``index_action_stream`` (same per-chunk map/bulk boundaries)."""
    chunk_size = int(kwargs.get("chunk_size") or 500)
    max_chunk_bytes = int(kwargs.get("max_chunk_bytes") or 8 * 1024 * 1024)
    from processor.parsers.stage_timing import time_block
    from processor.parsers.stream_index import _ChunkMapActions

    ok = 0
    fail = 0
    sink = es if isinstance(es, DryElasticsearch) else None
    mapped = _ChunkMapActions(
        actions, chunk_size=chunk_size, max_chunk_bytes=max_chunk_bytes, attach=True
    )
    with time_block("bulk"):
        for action in mapped:
            if sink is not None:
                if sink.ingest_action(action):
                    ok += 1
                else:
                    fail += 1
            elif _validate_action(action):
                ok += 1
            else:
                fail += 1
    return ok, fail


def _dry_streaming_bulk(client: Any, actions: Any, **kwargs: Any):
    """Dry ``streaming_bulk``.

    Map/bulk timing stays at the call sites (``index_action_stream``, mft/evtx
    ``_index_action_stream``) so the dry sink matches production boundaries
    without adding extra clock reads per record.
    """
    del kwargs
    sink = client if isinstance(client, DryElasticsearch) else None
    for action in actions:
        if sink is not None:
            ok = sink.ingest_action(action)
        else:
            ok = _validate_action(action)
        if ok:
            yield True, {"index": {"_id": "dry", "result": "created"}}
        else:
            yield False, {"index": {"_id": "dry", "error": "invalid action shape"}}


def _dry_bulk(client: Any, actions: Any, **kwargs: Any) -> tuple[int, list]:
    """Dry ``helpers.bulk``. ``BaseParser`` supplies the bulk ``time_block``."""
    stats_only = bool(kwargs.get("stats_only"))
    sink = client if isinstance(client, DryElasticsearch) else None
    ok = 0
    errors: list = []
    for action in actions:
        good = sink.ingest_action(action) if sink is not None else _validate_action(action)
        if good:
            ok += 1
        else:
            errors.append({"index": {"error": "invalid action shape"}})
    if stats_only:
        return ok, len(errors)
    return ok, errors


def _dry_parallel_bulk(client: Any, actions: Any, **kwargs: Any):
    # Same contract as streaming_bulk for offline counting.
    yield from _dry_streaming_bulk(client, actions, **kwargs)


def _noop_create(self: Any, *args: Any, **kwargs: Any) -> None:
    return None


def _noop_aliases(self: Any, *args: Any, **kwargs: Any) -> None:
    return None


@contextmanager
def dry_parse_environment() -> Iterator[DryElasticsearch]:
    """Patch ES helpers used by parsers for offline testbed runs.

    Yields the shared ``DryElasticsearch`` sink so callers can read counters.
    """
    dry = DryElasticsearch()
    with ExitStack() as stack:
        stack.enter_context(
            patch(
                "processor.parsers.base_parser.elasticsearch_client_from_settings",
                return_value=dry,
            )
        )
        stack.enter_context(
            patch(
                "processor.parsers.stream_index.index_action_stream",
                side_effect=_dry_index_action_stream,
            )
        )
        stack.enter_context(
            patch("elasticsearch.helpers.streaming_bulk", side_effect=_dry_streaming_bulk)
        )
        stack.enter_context(
            patch("elasticsearch.helpers.parallel_bulk", side_effect=_dry_parallel_bulk)
        )
        stack.enter_context(patch("elasticsearch.helpers.bulk", side_effect=_dry_bulk))
        stack.enter_context(
            patch("processor.parsers.base_parser.helpers.bulk", side_effect=_dry_bulk)
        )
        stack.enter_context(
            patch.dict(
                "os.environ",
                {
                    "FE_TESTBED_DRY": "1",
                    "TESTBED_SINK": "dry",
                    "ELASTICSEARCH_HOSTS": "http://127.0.0.1:9",
                },
            )
        )

        from processor.parsers.base_parser import BaseParser

        original_create = BaseParser.create_index_if_not_exists
        original_aliases = getattr(BaseParser, "create_aliases", None)
        BaseParser.create_index_if_not_exists = _noop_create  # type: ignore[method-assign]
        if original_aliases is not None:
            BaseParser.create_aliases = _noop_aliases  # type: ignore[method-assign]

        subclass_restores: list[tuple[type, str, Any]] = []
        for cls in list(BaseParser.__subclasses__()):
            for attr in ("create_index_if_not_exists", "create_aliases"):
                if attr not in cls.__dict__:
                    continue
                subclass_restores.append((cls, attr, cls.__dict__[attr]))
                setattr(cls, attr, _noop_create if attr.endswith("exists") else _noop_aliases)

        def _restore() -> None:
            BaseParser.create_index_if_not_exists = original_create  # type: ignore[method-assign]
            if original_aliases is not None:
                BaseParser.create_aliases = original_aliases  # type: ignore[method-assign]
            for cls, attr, original in subclass_restores:
                setattr(cls, attr, original)

        stack.callback(_restore)
        yield dry
