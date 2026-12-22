"""Local parser testbed: mass-test parsers against a private corpus (#320)."""

from __future__ import annotations

# 20% slower p50 wall time vs previous run counts as a speed regression.
# Aligns with parse-KPI throughput tracking (spec-design-acquisition-parse-kpis §12).
SPEED_REGRESSION_THRESHOLD = 1.20

SCHEMA_VERSION = "1.4.0"
HASH_ALGORITHM = "hmac-sha256"
DEFAULT_CORES_SPEC = "1,all"
DEFAULT_TIMING_REPEATS = 3
# Offline counting sink (default) vs real ES on an internal compose network.
SINK_DRY = "dry"
SINK_ES_LOCAL = "es-local"
DEFAULT_SINK = SINK_DRY
VALID_SINKS = frozenset({SINK_DRY, SINK_ES_LOCAL})

RESULTS_FILENAME = "testbed-results.json"
SCORECARD_FILENAME = "testbed-scorecard.md"
PREVIOUS_RESULTS_FILENAME = "testbed-results.previous.json"
SALT_FILENAME = "testbed-hash.salt"
PASS_FILENAME_TEMPLATE = "testbed-pass-{cores}.json"
# Pinned baseline files live only under the gitignored results dir (#373):
# testbed-baseline-{sink}-{corpus_fp}.json

__all__ = [
    "SPEED_REGRESSION_THRESHOLD",
    "SCHEMA_VERSION",
    "HASH_ALGORITHM",
    "DEFAULT_CORES_SPEC",
    "DEFAULT_TIMING_REPEATS",
    "RESULTS_FILENAME",
    "SCORECARD_FILENAME",
    "PREVIOUS_RESULTS_FILENAME",
    "SALT_FILENAME",
    "PASS_FILENAME_TEMPLATE",
]
