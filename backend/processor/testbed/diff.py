"""Compare current summaries to a previous results file (per core count)."""

from __future__ import annotations

from typing import Any, Optional

from processor.testbed import SPEED_REGRESSION_THRESHOLD


def build_diff(
    current_summaries: list[dict[str, Any]],
    previous: Optional[dict[str, Any]],
    *,
    threshold: float = SPEED_REGRESSION_THRESHOLD,
) -> Optional[dict[str, Any]]:
    if previous is None:
        return None

    prev_summaries = previous.get("summaries") or []
    prev_map = {
        (row.get("detected_type"), row.get("parser"), int(row.get("cores") or 1)): row
        for row in prev_summaries
    }
    cur_map = {
        (row.get("detected_type"), row.get("parser"), int(row.get("cores") or 1)): row
        for row in current_summaries
    }

    keys = sorted(
        set(prev_map) | set(cur_map),
        key=lambda k: (k[0] or "", k[1] or "", k[2]),
    )
    parsers: list[dict[str, Any]] = []
    for key in keys:
        cur = cur_map.get(key)
        prev = prev_map.get(key)
        detected_type, parser, cores = key
        if cur is None and prev is not None:
            parsers.append(
                {
                    "parser": parser,
                    "detected_type": detected_type,
                    "cores": cores,
                    "status_delta": {
                        "completed": -int(prev.get("completed") or 0),
                        "partial": -int(prev.get("partial") or 0),
                        "failed": -int(prev.get("failed") or 0),
                        "unsupported": -int(prev.get("unsupported") or 0),
                    },
                    "p50_ratio": None,
                    "speed_regression": False,
                    "verdict": "missing",
                }
            )
            continue
        if cur is not None and prev is None:
            parsers.append(
                {
                    "parser": parser,
                    "detected_type": detected_type,
                    "cores": cores,
                    "status_delta": {
                        "completed": int(cur.get("completed") or 0),
                        "partial": int(cur.get("partial") or 0),
                        "failed": int(cur.get("failed") or 0),
                        "unsupported": int(cur.get("unsupported") or 0),
                    },
                    "p50_ratio": None,
                    "speed_regression": False,
                    "verdict": "new",
                }
            )
            continue

        assert cur is not None and prev is not None
        status_delta = {
            "completed": int(cur.get("completed") or 0) - int(prev.get("completed") or 0),
            "partial": int(cur.get("partial") or 0) - int(prev.get("partial") or 0),
            "failed": int(cur.get("failed") or 0) - int(prev.get("failed") or 0),
            "unsupported": int(cur.get("unsupported") or 0) - int(prev.get("unsupported") or 0),
        }
        prev_p50 = float(prev.get("p50_wall_time_ms") or 0.0)
        cur_p50 = float(cur.get("p50_wall_time_ms") or 0.0)
        p50_ratio = (cur_p50 / prev_p50) if prev_p50 > 0 else None
        speed_regression = bool(prev_p50 > 0 and cur_p50 > 0 and (cur_p50 / prev_p50) > threshold)

        fail_worse = status_delta["failed"] > 0 or status_delta["unsupported"] > 0
        fail_better = status_delta["failed"] < 0 or status_delta["completed"] > 0
        if speed_regression or fail_worse:
            verdict = "worse"
        elif fail_better or (p50_ratio is not None and p50_ratio < 1.0 / threshold):
            verdict = "better"
        else:
            verdict = "same"

        parsers.append(
            {
                "parser": parser,
                "detected_type": detected_type,
                "cores": cores,
                "status_delta": status_delta,
                "p50_ratio": None if p50_ratio is None else round(p50_ratio, 4),
                "speed_regression": speed_regression,
                "verdict": verdict,
            }
        )

    return {
        "previous_generated_at": previous.get("generated_at"),
        "parsers": parsers,
    }
