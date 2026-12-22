"""USN full-path enrichment via indexed MFT join (design a / #553).

Post-parse, idempotent enrichment for one system + volume. Joins each USN
parent ref to the ``mft`` index with a bounded LRU cache. Trigger orchestration
(``run_usn_path_enrichment_for_system`` / Celery task) is ticket 3/4 (#554).
"""

from __future__ import annotations

import logging
import resource
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    Any,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    MutableMapping,
    Optional,
    Sequence,
    Tuple,
)

from elasticsearch import helpers

from ..search_blob import build_search_blob

logger = logging.getLogger(__name__)

USN_INDEX = "usnjrnl"
MFT_INDEX = "mft"

PATH_STATUS_RESOLVED = "resolved"
PATH_STATUS_STALE = "stale"
PATH_STATUS_PARENT_NOT_FOUND = "parent_not_found"
PATH_STATUS_NO_MFT = "no_mft"

PATH_NOTE_STALE = "path may be stale"
PATH_AS_OF_MFT = "path as of MFT collection"

DEFAULT_LRU_CAPACITY = 256
DEFAULT_BATCH_SIZE = 500
DEFAULT_SCROLL_SIZE = 500
DEFAULT_TIME_LIMIT_S = 300.0
DEFAULT_SCROLL_KEEPALIVE = "2m"

# Parent path markers that are not real directory paths (amendment 5).
_UNUSABLE_PATH_PREFIXES = (
    "orphaned/",
    "orphaned\\",
    "[orphaned]/",
    "[orphaned]\\",
    "[unknown]",
    "[unknown]/",
    "[unknown]\\",
)

_CACHE_MISS = object()


def peak_rss_kb() -> int:
    """Process peak RSS in KiB (Linux ``ru_maxrss``)."""
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


@dataclass(frozen=True)
class MftParentDoc:
    """Minimal MFT parent view used for path join."""

    entry: int
    sequence: int
    path: Optional[str]
    type_id: Optional[int] = None
    name: Optional[str] = None


@dataclass(frozen=True)
class PathResolveResult:
    status: str
    file_path: Optional[str]
    path_note: Optional[str] = None

    @property
    def writes_full_path(self) -> bool:
        return self.status == PATH_STATUS_RESOLVED and bool(self.file_path)


@dataclass
class EnrichmentStats:
    statuses: Dict[str, int] = field(
        default_factory=lambda: {
            PATH_STATUS_RESOLVED: 0,
            PATH_STATUS_STALE: 0,
            PATH_STATUS_PARENT_NOT_FOUND: 0,
            PATH_STATUS_NO_MFT: 0,
        }
    )
    updated: int = 0
    skipped_unchanged: int = 0
    scanned: int = 0
    timed_out: bool = False
    peak_rss_kb: int = 0
    peak_rss_kb_delta: int = 0
    lru_capacity: int = DEFAULT_LRU_CAPACITY
    lru_hits: int = 0
    lru_misses: int = 0
    volume_key: str = ""
    elapsed_s: float = 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "statuses": dict(self.statuses),
            "updated": self.updated,
            "skipped_unchanged": self.skipped_unchanged,
            "scanned": self.scanned,
            "timed_out": self.timed_out,
            "peak_rss_kb": self.peak_rss_kb,
            "peak_rss_kb_delta": self.peak_rss_kb_delta,
            "lru_capacity": self.lru_capacity,
            "lru_hits": self.lru_hits,
            "lru_misses": self.lru_misses,
            "volume_key": self.volume_key,
            "elapsed_s": round(self.elapsed_s, 6),
            "path_semantics": PATH_AS_OF_MFT,
        }


class LruPathCache:
    """Bounded LRU: parent ``(entry, seq)`` → resolved full path or None."""

    def __init__(self, capacity: int) -> None:
        self.capacity = max(1, int(capacity))
        self._data: OrderedDict[Tuple[int, int], Optional[str]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key: Tuple[int, int]) -> Any:
        if key not in self._data:
            self.misses += 1
            return _CACHE_MISS
        self.hits += 1
        self._data.move_to_end(key)
        return self._data[key]

    def put(self, key: Tuple[int, int], value: Optional[str]) -> None:
        if key in self._data:
            self._data.move_to_end(key)
        self._data[key] = value
        while len(self._data) > self.capacity:
            self._data.popitem(last=False)


def usnjrnl_path_mapping_properties() -> Dict[str, Any]:
    """Additive properties for ``path_status`` / ``path_note`` (amendment 4)."""
    return {
        "properties": {
            "unmapped": {
                "properties": {
                    "path_status": {"type": "keyword"},
                    "path_note": {"type": "keyword"},
                }
            }
        }
    }


def ensure_usnjrnl_path_mapping(es) -> bool:
    """``put_mapping`` path fields on an existing ``usnjrnl`` index.

    Safe no-op when the index is missing. Returns True when put_mapping ran
    (or was unnecessary because the index does not exist yet — create mapping
    will include the fields via :func:`merge_path_fields_into_mapping`).
    """
    try:
        if not es.indices.exists(index=USN_INDEX):
            return True
        es.indices.put_mapping(index=USN_INDEX, body=usnjrnl_path_mapping_properties())
        return True
    except Exception as exc:
        logger.warning("Could not update usnjrnl path mapping: %s", exc)
        return False


def merge_path_fields_into_mapping(mapping: MutableMapping[str, Any]) -> None:
    """Merge path enrichment fields into a create-index mapping body.

    Keeps ``unmapped.dynamic: true`` so other USN-native unmapped keys remain
    indexable under a root mapping with ``dynamic: false``.
    """
    mappings = mapping.setdefault("mappings", {})
    props = mappings.setdefault("properties", {})
    unmapped = props.setdefault("unmapped", {"type": "object", "enabled": True})
    if not isinstance(unmapped, dict):
        return
    unmapped.setdefault("type", "object")
    unmapped.setdefault("enabled", True)
    unmapped["dynamic"] = True
    nested = unmapped.setdefault("properties", {})
    nested.setdefault("path_status", {"type": "keyword"})
    nested.setdefault("path_note", {"type": "keyword"})


def normalize_path_separators(path: str) -> str:
    return path.replace("\\", "/")


def is_usable_parent_path(path: Optional[str], parent_entry: int) -> bool:
    """Return False for orphan / unknown-parent markers (amendment 5)."""
    if parent_entry == 5:
        # Root: empty or "." are usable (child path becomes basename only).
        if path is None or path == "" or path == ".":
            return True
    if path is None or path == "":
        return False
    lowered = path.strip().lower()
    for prefix in _UNUSABLE_PATH_PREFIXES:
        if lowered == prefix.rstrip("/\\") or lowered.startswith(prefix):
            return False
    return True


def join_parent_and_name(parent_path: Optional[str], name: str, parent_entry: int) -> str:
    """Build ``file.path`` as parent + '/' + name; root yields basename."""
    name = name or ""
    if parent_entry == 5 or parent_path in (None, "", "."):
        return name
    parent = normalize_path_separators(parent_path).rstrip("/")
    if not parent:
        return name
    return f"{parent}/{name}"


def resolve_usn_path(
    *,
    file_name: str,
    parent_entry: Optional[int],
    parent_sequence: Optional[int],
    mft_by_ref: Mapping[Tuple[int, int], MftParentDoc],
    entry_sequences: Mapping[int, Sequence[int] | set[int]],
    mft_available: bool = True,
    pairing_ambiguous: bool = False,
) -> PathResolveResult:
    """Pure join rules from the approved spec + skeptic amendments."""
    if pairing_ambiguous or not mft_available:
        return PathResolveResult(
            status=PATH_STATUS_NO_MFT,
            file_path=None,
            path_note=None,
        )
    if parent_entry is None or parent_sequence is None:
        return PathResolveResult(
            status=PATH_STATUS_PARENT_NOT_FOUND,
            file_path=None,
        )

    key = (int(parent_entry), int(parent_sequence))
    doc = mft_by_ref.get(key)
    if doc is None:
        known = entry_sequences.get(int(parent_entry))
        if known and int(parent_sequence) not in {int(s) for s in known}:
            return PathResolveResult(
                status=PATH_STATUS_STALE,
                file_path=None,
                path_note=PATH_NOTE_STALE,
            )
        return PathResolveResult(
            status=PATH_STATUS_PARENT_NOT_FOUND,
            file_path=None,
        )

    # Exact ref hit but sequence already matched by key; still guard type/path.
    if doc.sequence != int(parent_sequence):
        return PathResolveResult(
            status=PATH_STATUS_STALE,
            file_path=None,
            path_note=PATH_NOTE_STALE,
        )

    # Non-directory parents (except root) are not usable path prefixes.
    if doc.type_id is not None and doc.type_id != 2 and int(parent_entry) != 5:
        return PathResolveResult(
            status=PATH_STATUS_PARENT_NOT_FOUND,
            file_path=None,
        )

    if not is_usable_parent_path(doc.path, int(parent_entry)):
        return PathResolveResult(
            status=PATH_STATUS_PARENT_NOT_FOUND,
            file_path=None,
        )

    full = join_parent_and_name(doc.path, file_name, int(parent_entry))
    return PathResolveResult(status=PATH_STATUS_RESOLVED, file_path=full)


def volume_prefix_from_evidence_path(path: str) -> Optional[str]:
    """Shared folder / volume prefix for pairing (decision note amendment 2).

    Examples:
    - ``.../C/$MFT`` and ``.../C/$Extend/$UsnJrnl_$J`` → ``.../C``
    - ``.../volume/MFT`` and ``.../volume/UsnJrnl_J`` → ``.../volume``
    """
    if not path:
        return None
    p = Path(path.replace("\\", "/"))
    parts = list(p.parts)
    # Drop the leaf artifact name.
    if not parts:
        return None
    parent = p.parent
    # Common NTFS layout: $Extend/$UsnJrnl* → go up one more for volume root.
    if parent.name.lower() in {"$extend", "extend"}:
        parent = parent.parent
    return str(parent) if str(parent) not in {".", ""} else None


@dataclass(frozen=True)
class VolumePair:
    volume_key: str
    mft_path: str
    usn_path: str


def pair_mft_usn_volumes(
    mft_paths: Sequence[str],
    usn_paths: Sequence[str],
) -> Tuple[List[VolumePair], bool]:
    """Pair MFT and USN evidence paths per the decision-note rule.

    Returns ``(pairs, ambiguous)``. When ``ambiguous`` is True, callers must
    not join (enrichment sets ``no_mft``). Never cross-joins volumes.
    """
    mfts = [p for p in mft_paths if p]
    usns = [p for p in usn_paths if p]
    if not mfts or not usns:
        return [], False

    if len(mfts) == 1 and len(usns) == 1:
        key = (
            volume_prefix_from_evidence_path(mfts[0])
            or volume_prefix_from_evidence_path(usns[0])
            or "default"
        )
        return [VolumePair(volume_key=key, mft_path=mfts[0], usn_path=usns[0])], False

    mft_by_prefix: Dict[str, List[str]] = {}
    for path in mfts:
        prefix = volume_prefix_from_evidence_path(path)
        if not prefix:
            return [], True
        mft_by_prefix.setdefault(prefix, []).append(path)

    usn_by_prefix: Dict[str, List[str]] = {}
    for path in usns:
        prefix = volume_prefix_from_evidence_path(path)
        if not prefix:
            return [], True
        usn_by_prefix.setdefault(prefix, []).append(path)

    pairs: List[VolumePair] = []
    for prefix, mft_list in mft_by_prefix.items():
        usn_list = usn_by_prefix.get(prefix) or []
        if len(mft_list) != 1 or len(usn_list) != 1:
            # Multiple artifacts under one prefix, or missing counterpart.
            if not usn_list:
                continue
            return [], True
        pairs.append(VolumePair(volume_key=prefix, mft_path=mft_list[0], usn_path=usn_list[0]))

    # Any USN left without an MFT counterpart → those volumes are unpaired;
    # overall multi-volume with leftovers is treated as non-ambiguous for the
    # paired ones, but unpaired USNs get no_mft at trigger time.
    unpaired_usn = [
        p for prefix, paths in usn_by_prefix.items() if prefix not in mft_by_prefix for p in paths
    ]
    if not pairs and (mfts or usns):
        return [], True
    if unpaired_usn and not pairs:
        return [], True
    return pairs, False


def _parse_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parent_ref_from_usn_source(source: Mapping[str, Any]) -> Tuple[Optional[int], Optional[int]]:
    unmapped = source.get("unmapped") or {}
    entry = _parse_int(unmapped.get("pMftEntryNumber"))
    seq = _parse_int(unmapped.get("pMftSeqNumber"))
    return entry, seq


def _basename_from_usn_source(source: Mapping[str, Any]) -> str:
    file_obj = source.get("file") or {}
    name = file_obj.get("name")
    if name:
        return str(name)
    path = file_obj.get("path")
    if path:
        return Path(normalize_path_separators(str(path))).name
    return ""


def build_update_doc(
    result: PathResolveResult,
    basename: str,
    *,
    source: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Partial update body for one USN doc. Never writes a guessed path on stale."""
    unmapped: Dict[str, Any] = {"path_status": result.status}
    if result.status == PATH_STATUS_STALE:
        unmapped["path_note"] = PATH_NOTE_STALE
        file_path = basename
    elif result.status == PATH_STATUS_RESOLVED and result.file_path is not None:
        file_path = result.file_path
        # Empty string clears a prior stale note on heal / re-run.
        unmapped["path_note"] = ""
    else:
        file_path = basename
        unmapped["path_note"] = ""

    update_doc: Dict[str, Any] = {
        "file": {"path": file_path},
        "unmapped": unmapped,
    }
    if source is not None:
        merged: Dict[str, Any] = dict(source)
        existing_file = source.get("file")
        merged["file"] = {
            **(existing_file if isinstance(existing_file, Mapping) else {}),
            "path": file_path,
        }
        existing_unmapped = source.get("unmapped")
        merged["unmapped"] = {
            **(existing_unmapped if isinstance(existing_unmapped, Mapping) else {}),
            **unmapped,
        }
        update_doc["search_blob"] = build_search_blob(merged)
    return update_doc


def enrichment_needed(
    source: Mapping[str, Any],
    result: PathResolveResult,
    basename: str,
) -> bool:
    """Return True when the indexed doc differs from the resolved outcome."""
    desired = build_update_doc(result, basename)
    file_obj = source.get("file") or {}
    unmapped = source.get("unmapped") or {}
    current_path = file_obj.get("path")
    current_status = unmapped.get("path_status")
    current_note = unmapped.get("path_note")
    desired_path = desired["file"]["path"]
    desired_status = desired["unmapped"]["path_status"]
    desired_note = desired["unmapped"].get("path_note") or ""
    if current_path != desired_path:
        return True
    if current_status != desired_status:
        return True
    # Treat missing / empty note as equivalent.
    if (current_note or "") != desired_note:
        return True
    return False


def lookup_mft_parent(
    es,
    *,
    case_name: str,
    system_name: str,
    parent_entry: int,
    parent_sequence: int,
) -> Tuple[Optional[MftParentDoc], set[int]]:
    """Fetch parent MFT doc for exact ref; also return sequences seen for entry."""
    ref = f"{parent_entry}-{parent_sequence}"
    sequences: set[int] = set()
    exact: Optional[MftParentDoc] = None

    query = {
        "size": 8,
        "query": {
            "bool": {
                "must": [
                    {"term": {"case_name": case_name}},
                    {"term": {"system_name": system_name}},
                    {"term": {"type": "mft"}},
                ],
                "should": [
                    {"term": {"reference_number": ref}},
                    {"term": {"unmapped.reference_number.keyword": ref}},
                    {
                        "bool": {
                            "must": [
                                {
                                    "wildcard": {
                                        "reference_number": {
                                            "value": f"{parent_entry}-*",
                                        }
                                    }
                                }
                            ]
                        }
                    },
                    {
                        "bool": {
                            "must": [
                                {
                                    "wildcard": {
                                        "unmapped.reference_number.keyword": {
                                            "value": f"{parent_entry}-*",
                                        }
                                    }
                                }
                            ]
                        }
                    },
                ],
                "minimum_should_match": 1,
            }
        },
        "_source": [
            "reference_number",
            "file.path",
            "file.name",
            "file.type_id",
            "unmapped.reference_number",
        ],
    }
    try:
        resp = es.search(index=MFT_INDEX, body=query, timeout="30s")
    except Exception as exc:
        logger.warning("MFT parent lookup failed for %s: %s", ref, exc)
        return None, sequences

    for hit in resp.get("hits", {}).get("hits") or []:
        src = hit.get("_source") or {}
        unmapped = src.get("unmapped") or {}
        ref_val = str(unmapped.get("reference_number") or src.get("reference_number") or "")
        if "-" not in ref_val:
            continue
        entry_s, seq_s = ref_val.split("-", 1)
        try:
            entry_i, seq_i = int(entry_s), int(seq_s)
        except ValueError:
            continue
        if entry_i != parent_entry:
            continue
        sequences.add(seq_i)
        file_obj = src.get("file") or {}
        doc = MftParentDoc(
            entry=entry_i,
            sequence=seq_i,
            path=file_obj.get("path"),
            type_id=_parse_int(file_obj.get("type_id")),
            name=file_obj.get("name"),
        )
        if seq_i == parent_sequence and exact is None:
            exact = doc
    return exact, sequences


class _MftLookupCache:
    """LRU of *parent directory* paths plus per-entry sequence sets.

    Cache values are the MFT parent ``file.path`` (not joined with the USN
    basename), so siblings under the same parent share one entry.
    """

    def __init__(self, es, case_name: str, system_name: str, capacity: int) -> None:
        self.es = es
        self.case_name = case_name
        self.system_name = system_name
        self.path_cache = LruPathCache(capacity)
        self.docs: Dict[Tuple[int, int], MftParentDoc] = {}
        self.entry_sequences: Dict[int, set[int]] = {}
        # Negative cache: parent ref looked up and not resolvable.
        # Value is the status string (stale / parent_not_found).
        self._negative: Dict[Tuple[int, int], str] = {}

    @property
    def hits(self) -> int:
        return self.path_cache.hits

    @property
    def misses(self) -> int:
        return self.path_cache.misses

    def resolve(
        self,
        file_name: str,
        parent_entry: Optional[int],
        parent_sequence: Optional[int],
        *,
        mft_available: bool,
        pairing_ambiguous: bool,
    ) -> PathResolveResult:
        if pairing_ambiguous or not mft_available:
            return resolve_usn_path(
                file_name=file_name,
                parent_entry=parent_entry,
                parent_sequence=parent_sequence,
                mft_by_ref={},
                entry_sequences={},
                mft_available=mft_available,
                pairing_ambiguous=pairing_ambiguous,
            )
        if parent_entry is None or parent_sequence is None:
            return resolve_usn_path(
                file_name=file_name,
                parent_entry=parent_entry,
                parent_sequence=parent_sequence,
                mft_by_ref={},
                entry_sequences={},
            )

        key = (int(parent_entry), int(parent_sequence))
        cached = self.path_cache.get(key)
        if cached is not _CACHE_MISS:
            if cached is None:
                status = self._negative.get(key, PATH_STATUS_PARENT_NOT_FOUND)
                if status == PATH_STATUS_STALE:
                    return PathResolveResult(
                        status=PATH_STATUS_STALE,
                        file_path=None,
                        path_note=PATH_NOTE_STALE,
                    )
                return PathResolveResult(
                    status=PATH_STATUS_PARENT_NOT_FOUND,
                    file_path=None,
                )
            # cached = parent directory path (may be "" / "." for root).
            full = join_parent_and_name(str(cached), file_name, int(parent_entry))
            return PathResolveResult(status=PATH_STATUS_RESOLVED, file_path=full)

        # Cache miss: query ES once for this parent entry family.
        exact, sequences = lookup_mft_parent(
            self.es,
            case_name=self.case_name,
            system_name=self.system_name,
            parent_entry=int(parent_entry),
            parent_sequence=int(parent_sequence),
        )
        if sequences:
            self.entry_sequences.setdefault(int(parent_entry), set()).update(sequences)
        if exact is not None:
            self.docs[key] = exact

        result = resolve_usn_path(
            file_name=file_name,
            parent_entry=parent_entry,
            parent_sequence=parent_sequence,
            mft_by_ref=self.docs,
            entry_sequences=self.entry_sequences,
        )
        if result.status == PATH_STATUS_RESOLVED:
            # Store parent directory path only; join happens per USN basename.
            parent_path = ""
            if exact is not None and exact.path is not None:
                parent_path = exact.path
            self.path_cache.put(key, parent_path)
        else:
            self.path_cache.put(key, None)
            self._negative[key] = result.status
        return result


def _scroll_usn_docs(
    es,
    *,
    case_name: str,
    system_name: str,
    scroll_size: int,
    scroll_keepalive: str,
) -> Iterator[Dict[str, Any]]:
    query = {
        "size": scroll_size,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"case_name": case_name}},
                    {"term": {"system_name": system_name}},
                    {"term": {"type": "usnjrnl"}},
                ]
            }
        },
        "_source": {"excludes": ["search_blob"]},
    }
    resp = es.search(
        index=USN_INDEX,
        body=query,
        scroll=scroll_keepalive,
        timeout="60s",
    )
    scroll_id = resp.get("_scroll_id")
    try:
        while True:
            hits = resp.get("hits", {}).get("hits") or []
            if not hits:
                break
            for hit in hits:
                yield hit
            if not scroll_id:
                break
            resp = es.scroll(scroll_id=scroll_id, scroll=scroll_keepalive)
            scroll_id = resp.get("_scroll_id")
    finally:
        if scroll_id:
            try:
                es.clear_scroll(scroll_id=scroll_id)
            except Exception:
                pass


def mft_docs_present(es, case_name: str, system_name: str) -> bool:
    """True when at least one MFT doc exists for the system."""
    query = {
        "size": 0,
        "track_total_hits": True,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"case_name": case_name}},
                    {"term": {"system_name": system_name}},
                    {"term": {"type": "mft"}},
                ]
            }
        },
    }
    try:
        resp = es.search(index=MFT_INDEX, body=query, timeout="15s")
    except Exception as exc:
        logger.warning("MFT presence check failed: %s", exc)
        return False
    total = resp.get("hits", {}).get("total", 0)
    if isinstance(total, dict):
        return int(total.get("value") or 0) > 0
    return int(total or 0) > 0


def enrich_usn_full_paths(
    es,
    case_name: str,
    system_name: str,
    *,
    volume_key: str = "",
    mft_available: Optional[bool] = None,
    pairing_ambiguous: bool = False,
    lru_capacity: int = DEFAULT_LRU_CAPACITY,
    batch_size: int = DEFAULT_BATCH_SIZE,
    time_limit_s: float = DEFAULT_TIME_LIMIT_S,
    scroll_size: int = DEFAULT_SCROLL_SIZE,
) -> Dict[str, Any]:
    """Enrich USN docs for one system (+ optional volume key) with MFT paths.

    Idempotent: a second run with the same MFT data writes nothing. Updates are
    batched with a wall-clock time limit and progress logging (amendment 7).
    Peak RSS is reported in the returned stats dict.
    """
    t0 = time.perf_counter()
    rss0 = peak_rss_kb()
    stats = EnrichmentStats(lru_capacity=lru_capacity, volume_key=volume_key or "")

    ensure_usnjrnl_path_mapping(es)

    if mft_available is None:
        mft_available = False if pairing_ambiguous else mft_docs_present(es, case_name, system_name)

    cache = _MftLookupCache(es, case_name, system_name, lru_capacity)
    actions: List[Dict[str, Any]] = []
    deadline = t0 + max(1.0, float(time_limit_s))

    def flush() -> None:
        nonlocal actions
        if not actions:
            return
        try:
            success, _failed = helpers.bulk(
                es,
                actions,
                raise_on_error=False,
                stats_only=True,
                request_timeout=120,
            )
            stats.updated += int(success)
            logger.info(
                "USN path enrichment progress case=%s system=%s volume=%s "
                "updated=%s scanned=%s statuses=%s",
                case_name,
                system_name,
                volume_key or "-",
                stats.updated,
                stats.scanned,
                stats.statuses,
            )
        except Exception as exc:
            logger.warning("USN path enrichment bulk update failed: %s", exc)
        actions = []

    try:
        for hit in _scroll_usn_docs(
            es,
            case_name=case_name,
            system_name=system_name,
            scroll_size=scroll_size,
            scroll_keepalive=DEFAULT_SCROLL_KEEPALIVE,
        ):
            if time.perf_counter() >= deadline:
                stats.timed_out = True
                logger.warning(
                    "USN path enrichment hit time limit (%.1fs) for %s/%s after %s docs",
                    time_limit_s,
                    case_name,
                    system_name,
                    stats.scanned,
                )
                break

            doc_id = hit.get("_id")
            source = hit.get("_source") or {}
            if not doc_id:
                continue
            stats.scanned += 1
            basename = _basename_from_usn_source(source)
            parent_entry, parent_seq = _parent_ref_from_usn_source(source)
            result = cache.resolve(
                basename,
                parent_entry,
                parent_seq,
                mft_available=bool(mft_available),
                pairing_ambiguous=pairing_ambiguous,
            )
            stats.statuses[result.status] = stats.statuses.get(result.status, 0) + 1

            if not enrichment_needed(source, result, basename):
                stats.skipped_unchanged += 1
                continue

            update_body = build_update_doc(result, basename, source=source)
            # ES update with doc + doc_as_upsert false; nested unmapped merge:
            # use script-free partial doc (ES merges object keys at top level of
            # ``unmapped`` when using doc update).
            actions.append(
                {
                    "_op_type": "update",
                    "_index": USN_INDEX,
                    "_id": doc_id,
                    "doc": update_body,
                }
            )
            if len(actions) >= batch_size:
                flush()
        flush()
    finally:
        stats.lru_hits = cache.hits
        stats.lru_misses = cache.misses
        stats.elapsed_s = time.perf_counter() - t0
        rss1 = peak_rss_kb()
        stats.peak_rss_kb = rss1
        stats.peak_rss_kb_delta = max(0, rss1 - rss0)

    logger.info(
        "USN path enrichment done case=%s system=%s volume=%s stats=%s",
        case_name,
        system_name,
        volume_key or "-",
        stats.as_dict(),
    )
    return stats.as_dict()


USN_PARSER_NAMES: Tuple[str, ...] = ("usn",)
MFT_PARSER_NAMES: Tuple[str, ...] = ("mft", "mft2es")
PARSE_SUCCESS_STATUSES: Tuple[str, ...] = ("COMPLETED", "PARTIAL")
PARSE_IN_FLIGHT_STATUSES: Tuple[str, ...] = ("PENDING", "PARSING")


def usn_path_enrichment_ready(system) -> Tuple[bool, str]:
    """Return whether enrichment may run (both sides quiescent; USN succeeded).

    No-ops while USN or MFT parser rows are still ``PENDING`` / ``PARSING``.
    When there are no MFT artifacts for the system, USN success alone is enough
    (enrichment applies ``no_mft``).
    """
    from processor.models import ProcessedFile

    usn_qs = ProcessedFile.objects.filter(system=system, parser_name__in=USN_PARSER_NAMES)
    if not usn_qs.exists():
        return False, "no_usn_artifacts"
    if usn_qs.filter(status__in=PARSE_IN_FLIGHT_STATUSES).exists():
        return False, "usn_in_progress"
    if not usn_qs.filter(status__in=PARSE_SUCCESS_STATUSES).exists():
        return False, "usn_not_parsed"

    mft_qs = ProcessedFile.objects.filter(system=system, parser_name__in=MFT_PARSER_NAMES)
    if mft_qs.exists() and mft_qs.filter(status__in=PARSE_IN_FLIGHT_STATUSES).exists():
        return False, "mft_in_progress"
    return True, "ready"


def _completed_evidence_paths(system, parser_names: Sequence[str]) -> List[str]:
    from processor.models import ProcessedFile

    return [
        path
        for path in ProcessedFile.objects.filter(
            system=system,
            parser_name__in=parser_names,
            status__in=PARSE_SUCCESS_STATUSES,
        ).values_list("file_path", flat=True)
        if path
    ]


def run_usn_path_enrichment_for_system(es, system) -> Dict[str, Any]:
    """Run path enrichment for one system when USN (+ optional MFT) parses are done."""
    from processor.identity_artifacts import get_system_name_for_es

    case_name = system.organization.folder_path
    system_name = get_system_name_for_es(system)
    ready, reason = usn_path_enrichment_ready(system)
    if not ready:
        logger.info(
            "Skipping USN path enrichment for %s/%s: %s",
            case_name,
            system_name,
            reason,
        )
        return {"skipped": True, "reason": reason}

    usn_paths = _completed_evidence_paths(system, USN_PARSER_NAMES)
    if not usn_paths:
        return {"skipped": True, "reason": "no_usn_paths"}

    mft_paths = _completed_evidence_paths(system, MFT_PARSER_NAMES)
    pairs, ambiguous = pair_mft_usn_volumes(mft_paths, usn_paths)
    volume_results: List[Dict[str, Any]] = []

    if ambiguous:
        stats = enrich_usn_full_paths(
            es,
            case_name,
            system_name,
            pairing_ambiguous=True,
            mft_available=False,
        )
        volume_results.append({"volume_key": "", "ambiguous": True, "stats": stats})
    elif not mft_paths:
        stats = enrich_usn_full_paths(
            es,
            case_name,
            system_name,
            mft_available=False,
        )
        volume_results.append({"volume_key": "", "mft_absent": True, "stats": stats})
    elif len(pairs) == 1:
        pair = pairs[0]
        stats = enrich_usn_full_paths(
            es,
            case_name,
            system_name,
            volume_key=pair.volume_key,
        )
        volume_results.append({"volume_key": pair.volume_key, "stats": stats})
    else:
        for pair in pairs:
            stats = enrich_usn_full_paths(
                es,
                case_name,
                system_name,
                volume_key=pair.volume_key,
            )
            volume_results.append({"volume_key": pair.volume_key, "stats": stats})

    return {"skipped": False, "volumes": volume_results}


def resolve_many(
    usn_records: Iterable[Mapping[str, Any]],
    mft_docs: Mapping[Tuple[int, int], MftParentDoc],
    *,
    mft_available: bool = True,
    pairing_ambiguous: bool = False,
    lru_capacity: int = DEFAULT_LRU_CAPACITY,
) -> Tuple[List[PathResolveResult], EnrichmentStats]:
    """In-memory resolve for unit / public-pair tests (no Elasticsearch).

    LRU caches parent directory paths only (same contract as production).
    """
    t0 = time.perf_counter()
    rss0 = peak_rss_kb()
    stats = EnrichmentStats(lru_capacity=lru_capacity)
    entry_sequences: Dict[int, set[int]] = {}
    for entry, seq in mft_docs:
        entry_sequences.setdefault(entry, set()).add(seq)

    cache = LruPathCache(lru_capacity)
    negative: Dict[Tuple[int, int], str] = {}
    results: List[PathResolveResult] = []
    for rec in usn_records:
        name = str(rec.get("name") or rec.get("file_name") or "")
        parent_entry = _parse_int(rec.get("parent_entry") or rec.get("pMftEntryNumber"))
        parent_seq = _parse_int(rec.get("parent_sequence") or rec.get("pMftSeqNumber"))
        if parent_entry is None or parent_seq is None:
            result = resolve_usn_path(
                file_name=name,
                parent_entry=parent_entry,
                parent_sequence=parent_seq,
                mft_by_ref=mft_docs,
                entry_sequences=entry_sequences,
                mft_available=mft_available,
                pairing_ambiguous=pairing_ambiguous,
            )
        else:
            key = (parent_entry, parent_seq)
            cached = cache.get(key)
            if cached is not _CACHE_MISS:
                if cached is None:
                    status = negative.get(key, PATH_STATUS_PARENT_NOT_FOUND)
                    if status == PATH_STATUS_STALE:
                        result = PathResolveResult(
                            status=PATH_STATUS_STALE,
                            file_path=None,
                            path_note=PATH_NOTE_STALE,
                        )
                    else:
                        result = PathResolveResult(
                            status=PATH_STATUS_PARENT_NOT_FOUND,
                            file_path=None,
                        )
                else:
                    full = join_parent_and_name(str(cached), name, parent_entry)
                    result = PathResolveResult(
                        status=PATH_STATUS_RESOLVED,
                        file_path=full,
                    )
            else:
                result = resolve_usn_path(
                    file_name=name,
                    parent_entry=parent_entry,
                    parent_sequence=parent_seq,
                    mft_by_ref=mft_docs,
                    entry_sequences=entry_sequences,
                    mft_available=mft_available,
                    pairing_ambiguous=pairing_ambiguous,
                )
                if result.status == PATH_STATUS_RESOLVED:
                    parent_doc = mft_docs.get(key)
                    parent_path = parent_doc.path if parent_doc else ""
                    cache.put(key, parent_path if parent_path is not None else "")
                else:
                    cache.put(key, None)
                    negative[key] = result.status
        results.append(result)
        stats.statuses[result.status] = stats.statuses.get(result.status, 0) + 1
        stats.scanned += 1

    stats.lru_hits = cache.hits
    stats.lru_misses = cache.misses
    stats.elapsed_s = time.perf_counter() - t0
    rss1 = peak_rss_kb()
    stats.peak_rss_kb = rss1
    stats.peak_rss_kb_delta = max(0, rss1 - rss0)
    return results, stats
