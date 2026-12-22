"""Regression tests for Speakeasy sandbox wall-clock enforcement."""

from __future__ import annotations

import importlib.util
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch


def _load_speakeasy_app():
    path = Path(__file__).resolve().parents[1] / "services" / "sandbox_speakeasy" / "app.py"
    spec = importlib.util.spec_from_file_location("speakeasy_sandbox_app", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class SpeakeasySandboxTimeoutTests(unittest.TestCase):
    def test_emulate_timeout_returns_without_blocking_on_executor_shutdown(self):
        app = _load_speakeasy_app()

        def slow_run(*_args, **_kwargs):
            time.sleep(30)
            return {"status": "success", "error": None}

        with patch.object(app, "_run_emulation", side_effect=slow_run):
            result_box: dict[str, object] = {}

            def run_emulate() -> None:
                result_box["result"] = app.emulate(b"\x90", "x64", 100)

            worker = threading.Thread(target=run_emulate)
            start = time.time()
            worker.start()
            worker.join(timeout=30)
            elapsed = time.time() - start
            result = result_box.get("result")
            self.assertIsNotNone(result)

        self.assertEqual(result["error"], "max_wall_clock_exceeded")
        self.assertLess(elapsed, app.WALL_CLOCK_SECONDS + 5)


if __name__ == "__main__":
    unittest.main()
