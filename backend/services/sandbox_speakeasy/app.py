"""Speakeasy HTTP sandbox — no egress, no secrets. Spec §4.2."""

from __future__ import annotations

import base64
import concurrent.futures
import json
import logging
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

logger = logging.getLogger("speakeasy_sandbox")
logging.basicConfig(level=logging.INFO)

MAX_STEPS_DEFAULT = 500_000
MAX_STEPS_CAP = 500_000
WALL_CLOCK_SECONDS = 15
MAX_PAYLOAD_BYTES = 262_144
HOST = "0.0.0.0"
PORT = 8080


class _Timeout(Exception):
    pass


def _alarm_handler(signum: int, frame: Any) -> None:
    raise _Timeout("emulation wall-clock exceeded")


def _extract_report(se: Any) -> dict[str, Any]:
    apis: list[str] = []
    network_events: list[dict[str, Any]] = []
    memory_strings: list[str] = []
    steps = 0
    try:
        report = se.get_report() if hasattr(se, "get_report") else {}
        if isinstance(report, str):
            report = json.loads(report)
        if not isinstance(report, dict):
            report = {}
        entrypoints = report.get("entry_points") or report.get("entrypoints") or []
        for ep in entrypoints if isinstance(entrypoints, list) else []:
            if not isinstance(ep, dict):
                continue
            apis_called = ep.get("apis") or ep.get("api_hash") or []
            if isinstance(apis_called, list):
                for api in apis_called:
                    if isinstance(api, dict):
                        name = api.get("api_name") or api.get("name") or api.get("api")
                        if name:
                            apis.append(str(name))
                    elif api:
                        apis.append(str(api))
            for net in ep.get("network_events") or ep.get("network") or []:
                if isinstance(net, dict):
                    network_events.append(
                        {
                            "type": net.get("type") or net.get("event") or "connect",
                            "dst": net.get("dst") or net.get("server") or net.get("ip"),
                            "port": net.get("port"),
                            "user_agent": net.get("user_agent") or net.get("ua"),
                        }
                    )
            for s in ep.get("strings") or ep.get("memory_strings") or []:
                if isinstance(s, str) and s.strip():
                    memory_strings.append(s[:256])
                elif isinstance(s, dict):
                    val = s.get("string") or s.get("value")
                    if val:
                        memory_strings.append(str(val)[:256])
            steps = max(steps, int(ep.get("instr_count") or ep.get("steps") or 0))
    except Exception:
        logger.exception("failed to parse speakeasy report")

    # Dedupe preserve order
    seen: set[str] = set()
    apis_u = []
    for a in apis:
        if a not in seen:
            seen.add(a)
            apis_u.append(a)
    str_seen: set[str] = set()
    strings_u = []
    for s in memory_strings:
        if s not in str_seen:
            str_seen.add(s)
            strings_u.append(s)
    return {
        "apis_called": apis_u[:200],
        "network_events": network_events[:100],
        "memory_strings": strings_u[:200],
        "steps_executed": steps,
    }


def _run_emulation(payload: bytes, arch: str, max_steps: int) -> dict[str, Any]:
    try:
        import speakeasy  # type: ignore
    except ImportError as exc:
        return {
            "status": "failed",
            "arch": arch,
            "steps_executed": 0,
            "apis_called": [],
            "network_events": [],
            "memory_strings": [],
            "error": f"speakeasy_unavailable: {exc}",
        }

    resolved_arch = arch if arch in ("x86", "x64") else "x64"
    # PE MZ → load as module when possible
    is_pe = len(payload) >= 2 and payload[:2] == b"MZ"

    # Wall-clock via SIGALRM when available (main thread only — direct calls)
    use_alarm = hasattr(signal, "SIGALRM") and threading.current_thread() is threading.main_thread()
    if use_alarm:
        signal.signal(signal.SIGALRM, _alarm_handler)
        signal.alarm(WALL_CLOCK_SECONDS)

    try:
        se = speakeasy.Speakeasy()
        if is_pe:
            # Speakeasy expects a path for PE; write to /tmp (tmpfs)
            import tempfile

            with tempfile.NamedTemporaryFile(prefix="emu_", suffix=".bin", delete=False) as fh:
                fh.write(payload)
                path = fh.name
            try:
                module = se.load_module(path)
            finally:
                try:
                    import os

                    os.unlink(path)
                except OSError:
                    pass
        else:
            module = se.load_shellcode(payload, resolved_arch)
        se.run_module(module, max_instructions=max_steps)
        extracted = _extract_report(se)
        return {
            "status": "success",
            "arch": resolved_arch,
            "error": None,
            **extracted,
        }
    except _Timeout:
        return {
            "status": "failed",
            "arch": resolved_arch,
            "steps_executed": 0,
            "apis_called": [],
            "network_events": [],
            "memory_strings": [],
            "error": "max_wall_clock_exceeded",
        }
    except Exception as exc:
        logger.exception("emulation failed")
        return {
            "status": "failed",
            "arch": resolved_arch,
            "steps_executed": 0,
            "apis_called": [],
            "network_events": [],
            "memory_strings": [],
            "error": str(exc)[:500],
        }
    finally:
        if use_alarm:
            signal.alarm(0)


def _timeout_result(arch: str) -> dict[str, Any]:
    return {
        "status": "failed",
        "arch": arch if arch in ("x86", "x64") else "x64",
        "steps_executed": 0,
        "apis_called": [],
        "network_events": [],
        "memory_strings": [],
        "error": "max_wall_clock_exceeded",
    }


def emulate(payload: bytes, arch: str, max_steps: int) -> dict[str, Any]:
    """Run emulation with a wall-clock cap that works from HTTP worker threads."""
    if threading.current_thread() is threading.main_thread() and hasattr(signal, "SIGALRM"):
        return _run_emulation(payload, arch, max_steps)

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(_run_emulation, payload, arch, max_steps)
    try:
        result = future.result(timeout=WALL_CLOCK_SECONDS + 2)
    except concurrent.futures.TimeoutError:
        pool.shutdown(wait=False, cancel_futures=True)
        return _timeout_result(arch)
    pool.shutdown(wait=True)
    return result


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        logger.info("%s - %s", self.address_string(), fmt % args)

    def _send(self, code: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.rstrip("/") == "/healthz":
            self._send(200, {"ok": True})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.rstrip("/") != "/v1/emulate":
            self._send(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_PAYLOAD_BYTES * 2:
            self._send(400, {"status": "failed", "error": "invalid_content_length"})
            return
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send(400, {"status": "failed", "error": "invalid_json"})
            return
        payload_b64 = data.get("payload_b64") or ""
        arch = str(data.get("arch") or "auto")
        max_steps = int(data.get("max_steps") or MAX_STEPS_DEFAULT)
        max_steps = max(1, min(max_steps, MAX_STEPS_CAP))
        try:
            payload = base64.b64decode(payload_b64, validate=False)
        except Exception:
            self._send(400, {"status": "failed", "error": "invalid_base64"})
            return
        if not payload:
            self._send(400, {"status": "failed", "error": "empty_payload"})
            return
        if len(payload) > MAX_PAYLOAD_BYTES:
            self._send(400, {"status": "failed", "error": "blob_too_large"})
            return
        result = emulate(payload, arch, max_steps)
        self._send(200, result)


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    logger.info("speakeasy sandbox listening on %s:%s", HOST, PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
