"""Tests for cgroup-aware parser thread auto-sizing and subprocess priority."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.fe_env import (
    container_cpu_limit,
    effective_parser_threads,
    lower_subprocess_priority,
)


class ContainerCpuLimitTests(SimpleTestCase):
    def test_reads_cgroup_v2_quota(self):
        with tempfile.TemporaryDirectory() as tmp:
            v2 = Path(tmp) / "cpu.max"
            v2.write_text("200000 100000\n", encoding="utf-8")
            missing = Path(tmp) / "missing"
            with (
                patch("processor.fe_env.os.cpu_count", return_value=16),
                patch(
                    "processor.fe_env.os.sched_getaffinity",
                    side_effect=AttributeError,
                    create=True,
                ),
            ):
                self.assertEqual(
                    container_cpu_limit(
                        cgroup_v2_path=v2,
                        cgroup_v1_quota_path=missing,
                        cgroup_v1_period_path=missing,
                    ),
                    2.0,
                )

    def test_cgroup_v2_max_falls_back_to_host_cpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            v2 = Path(tmp) / "cpu.max"
            v2.write_text("max 100000\n", encoding="utf-8")
            missing = Path(tmp) / "missing"
            with (
                patch("processor.fe_env.os.cpu_count", return_value=12),
                patch(
                    "processor.fe_env.os.sched_getaffinity",
                    side_effect=AttributeError,
                    create=True,
                ),
            ):
                self.assertEqual(
                    container_cpu_limit(
                        cgroup_v2_path=v2,
                        cgroup_v1_quota_path=missing,
                        cgroup_v1_period_path=missing,
                    ),
                    12.0,
                )

    def test_reads_cgroup_v1_quota_and_caps_by_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing"
            q = Path(tmp) / "cpu.cfs_quota_us"
            p = Path(tmp) / "cpu.cfs_period_us"
            q.write_text("400000\n", encoding="utf-8")
            p.write_text("100000\n", encoding="utf-8")
            with (
                patch("processor.fe_env.os.cpu_count", return_value=16),
                patch(
                    "processor.fe_env.os.sched_getaffinity",
                    side_effect=AttributeError,
                    create=True,
                ),
            ):
                self.assertEqual(
                    container_cpu_limit(
                        cgroup_v2_path=missing,
                        cgroup_v1_quota_path=q,
                        cgroup_v1_period_path=p,
                    ),
                    4.0,
                )
            with (
                patch("processor.fe_env.os.cpu_count", return_value=2),
                patch(
                    "processor.fe_env.os.sched_getaffinity",
                    side_effect=AttributeError,
                    create=True,
                ),
            ):
                self.assertEqual(
                    container_cpu_limit(
                        cgroup_v2_path=missing,
                        cgroup_v1_quota_path=q,
                        cgroup_v1_period_path=p,
                    ),
                    2.0,
                )


class EffectiveParserThreadsTests(SimpleTestCase):
    def test_explicit_override_wins(self):
        with (
            patch.dict(os.environ, {"FE_PARSER_THREADS": "6", "FE_SMALL": "1"}),
            patch("processor.fe_env.container_cpu_limit", return_value=2.0),
        ):
            self.assertEqual(effective_parser_threads(), 6)

    def test_fe_small_forces_one_thread(self):
        with (
            patch.dict(os.environ, {"FE_SMALL": "1"}, clear=False),
            patch("processor.fe_env.container_cpu_limit", return_value=16.0),
        ):
            os.environ.pop("FE_PARSER_THREADS", None)
            self.assertEqual(effective_parser_threads(), 1)

    def test_small_box_defaults_to_one_thread(self):
        with (
            patch.dict(os.environ, {}, clear=False),
            patch("processor.fe_env.container_cpu_limit", return_value=4.0),
        ):
            os.environ.pop("FE_PARSER_THREADS", None)
            os.environ.pop("FE_SMALL", None)
            self.assertEqual(effective_parser_threads(), 1)

    def test_scales_with_cpus_and_concurrency_with_headroom_and_cap(self):
        cases = [
            (6.0, 1, 4),
            (6.0, 2, 2),
            (8.0, 2, 3),
            (12.0, 2, 4),
            (16.0, 1, 4),
        ]
        for cpus, conc, expected in cases:
            with (
                patch.dict(os.environ, {}, clear=False),
                patch("processor.fe_env.container_cpu_limit", return_value=cpus),
            ):
                os.environ.pop("FE_PARSER_THREADS", None)
                os.environ.pop("FE_SMALL", None)
                self.assertEqual(
                    effective_parser_threads(worker_concurrency=conc),
                    expected,
                    f"cpus={cpus} conc={conc}",
                )


class LowerSubprocessPriorityTests(SimpleTestCase):
    def test_sets_nice_and_ignores_oserror(self):
        with patch("processor.fe_env.os.setpriority") as mock_prio:
            lower_subprocess_priority(4321)
            mock_prio.assert_called_once_with(os.PRIO_PROCESS, 4321, 10)

        with patch("processor.fe_env.os.setpriority", side_effect=OSError("nope")):
            lower_subprocess_priority(4321)
