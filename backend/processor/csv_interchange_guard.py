"""AST scan for CSV interchange under ``backend/processor/`` (#400 / #366).

Fails CI when non-allowlisted code *reads* CSV as interchange or asks a
subprocess for CSV output. Writing CSV in a CLI opt-in branch
(``csv.writer`` / ``csv.DictWriter``) is allowed.

Allowlisted MFT legacy paths stay until #339 removes them; stale entries
(no longer matching) must be dropped from the allowlist.

Known limits: only string constants and interpolation-free f-string
literals inside list/tuple argv are detected. Variable-built argv,
append-built argv, and shell command strings are not detected.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

# Paths relative to ``backend/processor/``. Each entry is MFT legacy until #339.
CSV_INTERCHANGE_ALLOWLIST: frozenset[str] = frozenset(
    {
        "parsers/mft/mft.py",  # #339 — csv.DictReader on ES path
        "parsers/mft/mft2es.py",  # #339 — product CSV interchange argv (-o csv)
        "parsers/mft/csv2json2es.py",  # #339 — deprecated DictReader path
    }
)

_PROCESSOR_ROOT = Path(__file__).resolve().parent


@dataclass(frozen=True)
class CsvInterchangeHit:
    """One forbidden CSV interchange pattern at a source location."""

    path: str
    lineno: int
    message: str


def is_skipped_source_file(path: Path) -> bool:
    """Return True for test modules and the testbed harness (not product code)."""
    name = path.name
    if name.startswith("test_") or name.endswith("_test.py") or name == "tests.py":
        return True
    # MFT parity/testbed harnesses still dump and read CSV for scorecards.
    if "testbed" in path.parts:
        return True
    return False


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            else:
                return None
        return "".join(parts)
    return None


class _CsvInterchangeVisitor(ast.NodeVisitor):
    """Collect CSV-read and CSV-output-command hits in one module."""

    def __init__(self) -> None:
        self.hits: list[tuple[int, str]] = []
        self._csv_modules: set[str] = set()
        self._pandas_modules: set[str] = set()
        self._dict_reader_names: set[str] = set()
        self._reader_names: set[str] = set()
        self._read_csv_names: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "csv":
                self._csv_modules.add(alias.asname or "csv")
            elif alias.name == "pandas":
                self._pandas_modules.add(alias.asname or "pandas")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "csv":
            for alias in node.names:
                if alias.name == "DictReader":
                    self._dict_reader_names.add(alias.asname or "DictReader")
                elif alias.name == "reader":
                    self._reader_names.add(alias.asname or "reader")
        elif node.module == "pandas":
            for alias in node.names:
                if alias.name == "read_csv":
                    self._read_csv_names.add(alias.asname or "read_csv")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            mod = func.value.id
            if mod in self._csv_modules and func.attr in ("DictReader", "reader"):
                self.hits.append(
                    (
                        node.lineno,
                        f"CSV interchange read via csv.{func.attr}",
                    )
                )
            elif mod in self._pandas_modules and func.attr == "read_csv":
                self.hits.append((node.lineno, "CSV interchange read via pandas.read_csv"))
        elif isinstance(func, ast.Name):
            if func.id in self._dict_reader_names:
                self.hits.append((node.lineno, "CSV interchange read via DictReader"))
            elif func.id in self._reader_names:
                self.hits.append((node.lineno, "CSV interchange read via csv.reader"))
            elif func.id in self._read_csv_names:
                self.hits.append((node.lineno, "CSV interchange read via read_csv"))
        self.generic_visit(node)

    def visit_List(self, node: ast.List) -> None:
        self._scan_argv_elements(node.elts)
        self.generic_visit(node)

    def visit_Tuple(self, node: ast.Tuple) -> None:
        self._scan_argv_elements(node.elts)
        self.generic_visit(node)

    def _scan_argv_elements(self, elts: list[ast.expr]) -> None:
        values: list[str | None] = [_const_str(elt) for elt in elts]
        for i, value in enumerate(values):
            if value is None:
                continue
            if value == "--csv":
                self.hits.append(
                    (
                        elts[i].lineno,
                        'subprocess/tool argv requests CSV via "--csv"',
                    )
                )
            elif value == "-o csv":
                self.hits.append(
                    (
                        elts[i].lineno,
                        'subprocess/tool argv requests CSV via "-o csv"',
                    )
                )
            elif value == "-o" and i + 1 < len(values) and values[i + 1] == "csv":
                self.hits.append(
                    (
                        elts[i].lineno,
                        'subprocess/tool argv requests CSV via "-o", "csv"',
                    )
                )


def scan_source(source: str, *, path: str = "<snippet>") -> list[CsvInterchangeHit]:
    """Scan Python source text; return hits (empty if clean or unparsable)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    visitor = _CsvInterchangeVisitor()
    visitor.visit(tree)
    return [
        CsvInterchangeHit(path=path, lineno=lineno, message=msg) for lineno, msg in visitor.hits
    ]


def scan_file(path: Path, *, rel_path: str) -> list[CsvInterchangeHit]:
    """Scan one ``.py`` file on disk."""
    try:
        source = path.read_text(encoding="utf-8")
    except OSError:
        return []
    return scan_source(source, path=rel_path)


def iter_processor_py_files(
    root: Path | None = None,
) -> list[tuple[Path, str]]:
    """Yield ``(absolute_path, posix_rel_to_processor)`` for scannable modules."""
    base = root if root is not None else _PROCESSOR_ROOT
    out: list[tuple[Path, str]] = []
    for path in sorted(base.rglob("*.py")):
        if is_skipped_source_file(path):
            continue
        rel = path.relative_to(base).as_posix()
        out.append((path, rel))
    return out


def scan_processor_tree(
    root: Path | None = None,
    *,
    allowlist: frozenset[str] | None = None,
) -> tuple[list[CsvInterchangeHit], list[str]]:
    """Scan ``backend/processor/``.

    Returns ``(forbidden_hits, stale_allowlist_entries)``.
    Stale means an allowlisted path no longer matches a forbidden pattern
    (or the file is gone) — drop it so #339 cleans up after itself.
    """
    allowed = CSV_INTERCHANGE_ALLOWLIST if allowlist is None else allowlist
    base = root if root is not None else _PROCESSOR_ROOT
    forbidden: list[CsvInterchangeHit] = []
    allowlisted_with_hits: set[str] = set()

    for path, rel in iter_processor_py_files(base):
        hits = scan_file(path, rel_path=rel)
        if not hits:
            continue
        if rel in allowed:
            allowlisted_with_hits.add(rel)
            continue
        forbidden.extend(hits)

    stale = sorted(allowed - allowlisted_with_hits)
    return forbidden, stale
