"""Strip evidence-like content from error text; keep structural notes only.

Notes and cluster descriptions are restricted to an allowlisted structural
vocabulary. Exception *messages* (which may contain paths or evidence strings)
are never copied into output — only the exception class name and matched tokens.
"""

from __future__ import annotations

import re
from typing import Optional

# Absolute / home / Windows paths (defense in depth before allowlist)
_PATH_RE = re.compile(
    r"(?i)(?:/Users/[^\s'\"]+|/home/[^\s'\"]+|/Volumes/[^\s'\"]+|"
    r"/corpus/[^\s'\"]+|/tmp/[^\s'\"]+|/var/[^\s'\"]+|"
    r"[A-Za-z]:\\[^\s'\"]+|\\\\[^\s'\"]+)"
)
_OFFSET_RE = re.compile(r"(?i)\b(?:byte\s+)?(?:offset|at\s+offset|pos(?:ition)?)\s*[:=]?\s*(\d+)\b")
_CHUNK_RE = re.compile(r"(?i)\bchunk\s+(\d+)\b")
_CHECKSUM_RE = re.compile(r"(?i)\b(checksum|crc|hash)\s+(mismatch|failed|invalid|error)\b")
_RECORD_RE = re.compile(r"(?i)\b(?:record|entry|page)\s+(\d+)\b")

_MAX_NOTE_LEN = 160
_MAX_FAILURE_DETAIL_LEN = 200
_MAX_STDERR_TAIL_LEN = 240

# Closed vocabulary for structural_notes / signatures / cluster descriptions.
# Exception *text* is never admitted — only exception=<ClassName>.
_ALLOWED_NOTE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^exception=[A-Za-z][A-Za-z0-9_]+$"),
    re.compile(r"^checksum mismatch$"),
    re.compile(r"^checksum mismatch at chunk \d+$"),
    re.compile(r"^chunk \d+$"),
    re.compile(r"^record \d+$"),
    re.compile(r"^offset \d+$"),
    re.compile(r"^exit_code \d+$"),
    re.compile(r"^truncated$"),
    re.compile(r"^corrupt$"),
    re.compile(r"^invalid header$"),
    re.compile(r"^invalid signature$"),
    re.compile(r"^unexpected eof$"),
    re.compile(r"^unsupported$"),
    re.compile(r"^timeout$"),
    re.compile(r"^no parser for detected type$"),
    re.compile(r"^no parser routed$"),
    re.compile(r"^unknown parser name$"),
    re.compile(r"^type inferred from extension$"),
    re.compile(r"^type inferred from name$"),
    re.compile(r"^index setup failed$"),
    re.compile(r"^dry es shim$"),
    re.compile(r"^unknown$"),
)

# Filenames / NTFS special names — never keep evidence basenames in details.
_BASENAME_RE = re.compile(
    r"(?i)\b(?:\$?[A-Za-z0-9._-]+\.(?:mft|evtx|pf|dat|hive|log|csv|json|jsonl|bin|exe|dll)"
    r"|\$MFT|\$LogFile|\$UsnJrnl(?:\:\$J)?|\$Extend)\b"
)
_QUOTED_RE = re.compile(r"['\"][^'\"]{1,200}['\"]")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_DOMAIN_USER_RE = re.compile(r"\b[A-Za-z0-9._-]{1,64}\\[A-Za-z0-9._-]{1,64}\b")
_ERROR_CLASSES = frozenset({"parse", "unsupported", "timeout", "io", "transient", "unknown"})

_GENERIC_TOKENS = (
    "truncated",
    "corrupt",
    "invalid header",
    "invalid signature",
    "unexpected eof",
    "unsupported",
    "timeout",
)


def extract_failure_byte_offset(text: str) -> Optional[int]:
    match = _OFFSET_RE.search(text or "")
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def is_allowed_structural_note(note: str) -> bool:
    """True when note is exactly one allowlisted structural phrase."""
    if not note or len(note) > _MAX_NOTE_LEN:
        return False
    if "\\" in note or "\n" in note or "\r" in note:
        return False
    if _PATH_RE.search(note):
        return False
    return any(pat.fullmatch(note) for pat in _ALLOWED_NOTE_PATTERNS)


def is_allowed_cluster_description(description: str) -> bool:
    """Validate ``parser error_class: note [/ note ...]`` against the vocabulary."""
    if not description or len(description) > _MAX_NOTE_LEN:
        return False
    if "\\" in description or "\n" in description or "\r" in description:
        return False
    if _PATH_RE.search(description):
        return False
    if ": " not in description:
        return False
    head, _, tail = description.partition(": ")
    parts = head.split(" ", 1)
    if len(parts) != 2:
        return False
    parser_label, ec = parts
    if not re.fullmatch(r"[a-z0-9_-]+", parser_label):
        return False
    if ec not in _ERROR_CLASSES:
        return False
    for token in tail.split(" / "):
        token = token.strip()
        if token in _ERROR_CLASSES:
            continue
        if not is_allowed_structural_note(token):
            return False
    return True


def structural_notes_from_exception(exc: BaseException) -> list[str]:
    """Build allowlisted notes from an exception (class + structural tokens only).

    Scans ``str(exc)`` for known structural patterns but never copies the
    message itself into the notes list.
    """
    notes: list[str] = []
    class_name = type(exc).__name__
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]+", class_name):
        notes.append(f"exception={class_name}")

    # Scan message for structural tokens only — never append the message.
    message = str(exc)
    # Redact paths before scanning so path segments cannot become false tokens
    scan = _PATH_RE.sub(" ", message)

    if _CHECKSUM_RE.search(scan):
        chunk = _CHUNK_RE.search(scan)
        if chunk:
            notes.append(f"checksum mismatch at chunk {chunk.group(1)}")
        else:
            notes.append("checksum mismatch")

    chunk = _CHUNK_RE.search(scan)
    if chunk and not any(n.startswith("checksum mismatch") for n in notes):
        notes.append(f"chunk {chunk.group(1)}")

    record = _RECORD_RE.search(scan)
    if record:
        notes.append(f"record {record.group(1)}")

    offset = extract_failure_byte_offset(scan)
    if offset is not None:
        notes.append(f"offset {offset}")

    lower = scan.lower()
    for token in _GENERIC_TOKENS:
        if token in lower:
            notes.append(token)
            break

    if "index setup" in lower or "put_mapping" in lower:
        notes.append("index setup failed")
    if "dry" in lower and (
        "elasticsearch" in lower or "es shim" in lower or "fakeindices" in lower
    ):
        notes.append("dry es shim")

    exit_match = re.search(r"(?i)\bexit(?:[_ ]?code)?\s*[:=]?\s*(\d+)\b", scan)
    if exit_match:
        notes.append(f"exit_code {exit_match.group(1)}")

    return [n for n in notes if is_allowed_structural_note(n)][:8]


def structural_signature(notes: list[str], error_class: str) -> str:
    """Stable clustering key from allowlisted notes only."""
    ec = error_class if error_class in _ERROR_CLASSES or error_class == "" else "unknown"
    parts: list[str] = []
    if ec:
        parts.append(ec)
    for note in notes:
        if not is_allowed_structural_note(note):
            continue
        # Drop volatile offsets for the signature when chunk/record present
        if note.startswith("offset ") and any(
            n.startswith("chunk ") or n.startswith("record ") or n.startswith("checksum")
            for n in notes
        ):
            continue
        parts.append(note)
    if not parts:
        return "unknown"
    sig = " / ".join(parts)
    return sig if is_allowed_structural_note(sig) or _signature_parts_ok(parts) else "unknown"


def _signature_parts_ok(parts: list[str]) -> bool:
    return all(p in _ERROR_CLASSES or is_allowed_structural_note(p) for p in parts)


def sanitize_failure_text(text: str | None, *, max_len: int = _MAX_FAILURE_DETAIL_LEN) -> str:
    """Redact paths/filenames from an error or stderr snippet; keep class + tokens.

    Used for scorecard ``failure_detail`` / ``sanitized_stderr_tail`` so the next
    run shows *why* a cluster failed without admitting evidence strings.
    """
    if not text:
        return ""
    cleaned = str(text)
    cleaned = _PATH_RE.sub("<path>", cleaned)
    cleaned = _QUOTED_RE.sub("<quoted>", cleaned)
    cleaned = _BASENAME_RE.sub("<file>", cleaned)
    cleaned = _EMAIL_RE.sub("<email>", cleaned)
    cleaned = _DOMAIN_USER_RE.sub("<user>", cleaned)
    # Collapse whitespace / newlines into a single line
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned)
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    # Drop residual absolute-looking fragments
    cleaned = re.sub(r"(?i)\b(?:/|\\\\)[^\s]{2,}", "<path>", cleaned)
    # Strip traceback markers — leak_check rejects "Traceback (most recent..." even
    # after path redaction, and that blocked finalize of otherwise usable dry runs.
    cleaned = re.sub(r"(?i)traceback \(most recent call last\):\s*", "", cleaned)
    cleaned = re.sub(r'(?i)file (?:<quoted>|"[^"]*"), line \d+[^\s]*', "<frame>", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    # Final gate: never return path-like leftovers or traceback-shaped text
    if (
        _PATH_RE.search(cleaned)
        or "\\" in cleaned
        or re.search(r"(?i)traceback \(most recent|File \".+\", line \d+", cleaned)
    ):
        # Fall back to exception-class-only extraction
        match = re.search(r"\b([A-Za-z][A-Za-z0-9_]{0,60}(?:Error|Exception|Failed)?)\b", cleaned)
        return match.group(1) if match else "error"
    return cleaned


def is_allowed_failure_detail(detail: str) -> bool:
    if not detail:
        return True
    if len(detail) > _MAX_FAILURE_DETAIL_LEN:
        return False
    if "\n" in detail or "\r" in detail or "\\" in detail:
        return False
    if _PATH_RE.search(detail):
        return False
    if _BASENAME_RE.search(detail):
        return False
    return True


def stderr_tail_sanitized(text: str | None, *, max_len: int = _MAX_STDERR_TAIL_LEN) -> str:
    if not text:
        return ""
    # Keep the last portion — dump tools often put the useful error at the end.
    raw = str(text)
    if len(raw) > max_len * 4:
        raw = raw[-(max_len * 4) :]
    return sanitize_failure_text(raw, max_len=max_len)


def cluster_description(
    *,
    parser: str | None,
    error_class: str,
    notes: list[str] | None = None,
    signature: str | None = None,
) -> str:
    """Content-free cluster blurb using only allowlisted vocabulary.

    Never includes exception message text — only parser, error class, and
    allowlisted structural notes (or a pre-validated signature built from them).
    """
    parser_label = parser if parser and re.fullmatch(r"[a-z0-9_-]+", parser) else "none"
    ec = error_class if error_class in _ERROR_CLASSES else "unknown"

    tokens: list[str] = []
    if notes:
        for note in notes:
            if is_allowed_structural_note(note):
                tokens.append(note)
    elif signature:
        # Only accept signature pieces that are individually allowlisted / error classes
        for part in signature.split(" / "):
            part = part.strip()
            if part in _ERROR_CLASSES:
                if part != ec:
                    tokens.append(part)
            elif is_allowed_structural_note(part):
                tokens.append(part)

    if not tokens:
        tokens = [ec]

    # Dedupe while preserving order
    seen: set[str] = set()
    ordered: list[str] = []
    for t in tokens:
        if t not in seen:
            seen.add(t)
            ordered.append(t)

    desc = f"{parser_label} {ec}: " + " / ".join(ordered)
    if len(desc) > _MAX_NOTE_LEN:
        # Truncating mid-token could admit garbage; fall back instead.
        desc = f"{parser_label} {ec}: {ec}"
    if not is_allowed_cluster_description(desc):
        fallback = f"{parser_label} {ec}: {ec}"
        return fallback if is_allowed_cluster_description(fallback) else "none unknown: unknown"
    return desc
