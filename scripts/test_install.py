"""Public install script: one Compose command, generated secrets, loopback app.

Seam: run scripts/install.sh with stand-in docker, uname, and health checks.
Tests do not start containers or write the repo .env.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL = REPO_ROOT / "scripts" / "install.sh"

PLACEHOLDERS = (
    "change-me-in-production",
    "change-me-to-a-long-random-string",
    "django-insecure-dev-only",
)


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _install_fakes(
    bin_dir: Path,
    *,
    info_exit: int = 0,
    compose_version_exit: int = 0,
    health_exit: int = 0,
) -> Path:
    log = bin_dir / "docker.log"
    log_quoted = repr(str(log))
    _write_executable(
        bin_dir / "docker",
        "\n".join(
            [
                "#!/usr/bin/env bash",
                f"printf '%s\\n' \"$*\" >> {log_quoted}",
                'if [[ "$1" == "info" ]]; then',
                f"  exit {info_exit}",
                "fi",
                'if [[ "$1" == "compose" && "$2" == "version" ]]; then',
                '  echo "Docker Compose version v2.29.7"',
                f"  exit {compose_version_exit}",
                "fi",
                'if [[ "$1" == "compose" ]]; then',
                f'  printf "pwd=%s\\n" "$PWD" >> {log_quoted}',
                f'  printf "TARGETARCH=%s\\n" "${{TARGETARCH:-}}" >> {log_quoted}',
                "  exit 0",
                "fi",
                "exit 0",
                "",
            ]
        ),
    )
    _write_executable(
        bin_dir / "curl",
        "#!/usr/bin/env bash\n" f"exit {health_exit}\n",
    )
    _write_executable(
        bin_dir / "uname",
        "#!/usr/bin/env bash\n"
        'if [[ "$1" == "-m" ]]; then printf "%s\\n" "${FAKE_UNAME_M:-x86_64}"; exit 0; fi\n'
        'if [[ "$1" == "-s" ]]; then printf "%s\\n" "${FAKE_UNAME_S:-Linux}"; exit 0; fi\n'
        'echo "unexpected uname $*" >&2\n'
        "exit 1\n",
    )
    _write_executable(
        bin_dir / "sysctl",
        "#!/usr/bin/env bash\n"
        'if [[ "$1" == "-n" && "$2" == "hw.memsize" ]]; then\n'
        '  printf "%s\\n" "${FAKE_MEMSIZE:-17179869184}"\n'
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
    )
    browser_log = repr(str(bin_dir / "browser.log"))
    browser_body = "#!/usr/bin/env bash\n" f"printf '%s\\n' \"$1\" >> {browser_log}\n"
    _write_executable(bin_dir / "xdg-open", browser_body)
    _write_executable(bin_dir / "open", browser_body)
    return log


def _env(**extra: str) -> dict[str, str]:
    env = os.environ.copy()
    env.update(extra)
    return env


class InstallScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.bin_dir = root / "bin"
        self.bin_dir.mkdir()
        self.env_file = root / "fe.env"
        self.map_count = root / "max_map_count"
        self.map_count.write_text("262144\n")
        self.meminfo = root / "meminfo"
        self.meminfo.write_text("MemTotal:       33554432 kB\n")
        self.log = _install_fakes(self.bin_dir)

    def _run(
        self,
        *,
        extra_env: dict[str, str] | None = None,
        extra_args: list[str] | None = None,
        info_exit: int = 0,
    ) -> subprocess.CompletedProcess[str]:
        if info_exit != 0:
            _install_fakes(self.bin_dir, info_exit=info_exit)
        env = _env(
            PATH=f"{self.bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            FE_ENV_FILE=str(self.env_file),
            FE_MAP_COUNT_FILE=str(self.map_count),
            FE_MEMINFO_FILE=str(self.meminfo),
            FE_OPEN_BROWSER="0",
            FE_DEMO_PROMPT="0",
            FE_HEALTH_ATTEMPTS="2",
            FE_HEALTH_SLEEP_SECONDS="0",
            FAKE_UNAME_S="Linux",
            FAKE_UNAME_M="x86_64",
        )
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(INSTALL), *(extra_args or [])],
            cwd=self.tmp.name,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_help(self) -> None:
        result = subprocess.run(
            ["bash", str(INSTALL), "--help"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Usage:", result.stdout)

    def test_refuses_when_docker_is_missing(self) -> None:
        # GitHub runners keep Docker on /usr/bin, and /bin is often the same
        # directory. Give the script dirname only, so it cannot find docker.
        shim = Path(self.tmp.name) / "no-docker"
        shim.mkdir()
        os.symlink(shutil.which("dirname"), shim / "dirname")
        env = _env(PATH=str(shim), FE_ENV_FILE=str(self.env_file))
        result = subprocess.run(
            ["/bin/bash", str(INSTALL)],
            cwd=self.tmp.name,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Docker is not installed", result.stderr)
        self.assertFalse(self.env_file.exists())

    def test_refuses_when_docker_is_not_running(self) -> None:
        result = self._run(info_exit=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not running", result.stderr)

    def test_refuses_on_pilot(self) -> None:
        self.env_file.write_text("POSTGRES_PASSWORD=keep-me\n")
        result = self._run(extra_env={"FE_ENVIRONMENT": "pilot"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("deploy-pilot.sh", result.stderr)
        self.assertEqual(self.env_file.read_text(), "POSTGRES_PASSWORD=keep-me\n")
        if self.log.exists():
            self.assertNotIn("up --build -d", self.log.read_text())

    def test_linux_map_count_too_low_prints_the_fix(self) -> None:
        self.map_count.write_text("65530\n")
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sudo sysctl -w vm.max_map_count=262144", result.stderr)
        self.assertIn("/etc/sysctl.d/99-findevil-elasticsearch.conf", result.stderr)
        self.assertFalse(self.env_file.exists())

    def test_apple_silicon_sets_targetarch_and_skips_map_count(self) -> None:
        self.map_count.write_text("65530\n")
        result = self._run(
            extra_env={
                "FAKE_UNAME_S": "Darwin",
                "FAKE_UNAME_M": "arm64",
                "FAKE_MEMSIZE": str(8 * 1024 * 1024 * 1024),
                "FE_OPEN_BROWSER": "1",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("TARGETARCH=arm64", result.stdout)
        log = self.log.read_text()
        self.assertIn("TARGETARCH=arm64", log)
        self.assertNotIn("vm.max_map_count", result.stderr)
        self.assertIn("under 16 GB", result.stderr)
        browser = (self.bin_dir / "browser.log").read_text().strip()
        self.assertEqual(browser, "http://127.0.0.1/setup")

    def test_one_prod_compose_command_and_generated_secrets(self) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("http://127.0.0.1/", result.stdout)
        log = self.log.read_text()
        up_lines = [line for line in log.splitlines() if "up --build -d" in line]
        self.assertEqual(len(up_lines), 1)
        command = up_lines[0]
        self.assertIn("--profile prod", command)
        self.assertIn(f"--env-file {self.env_file}", command)
        self.assertNotIn("dev-host-ports", command)
        self.assertNotIn("COMPOSE_PROFILES=dev", command)
        self.assertIn(f"pwd={REPO_ROOT}", log)
        text = self.env_file.read_text()
        for placeholder in PLACEHOLDERS:
            self.assertNotIn(placeholder, text)
        values = dict(
            line.split("=", 1)
            for line in text.splitlines()
            if line and not line.startswith("#") and "=" in line
        )
        self.assertGreaterEqual(len(values["POSTGRES_PASSWORD"]), 32)
        self.assertGreaterEqual(len(values["DJANGO_SECRET_KEY"]), 64)
        self.assertNotEqual(values["POSTGRES_PASSWORD"], values["DJANGO_SECRET_KEY"])
        self.assertEqual(values["PUBLIC_DEMO_HOSTS"], "localhost,127.0.0.1")
        self.assertEqual(values["CORS_ALLOWED_ORIGINS"], "http://127.0.0.1,http://localhost")
        self.assertEqual(values["CSRF_TRUSTED_ORIGINS"], "http://127.0.0.1,http://localhost")
        self.assertEqual(values["USE_CLOUDFLARE_PROXY"], "false")
        self.assertEqual(values["TARGETARCH"], "amd64")
        self.assertEqual(stat.S_IMODE(self.env_file.stat().st_mode), 0o600)
        self.assertNotIn("under 16 GB", result.stderr)
        self.assertNotIn("load_demo_case", log)
        self.assertNotIn("FE_SMALL", self.env_file.read_text())
        compose = (REPO_ROOT / "docker-compose.yml").read_text()
        self.assertIn("${ES_JAVA_OPTS:--Xms2g -Xmx2g}", compose)
        self.assertIn("${ELASTICSEARCH_MEM_LIMIT:-6g}", compose)
        self.assertIn("${ES_INDEX_BUFFER_SIZE:-20%}", compose)

    def test_small_mode_is_labeled_demo_only_and_can_be_turned_off(self) -> None:
        result = self._run(extra_args=["--small"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("DEMO ONLY", result.stderr)
        self.assertIn("Do not use this for a real investigation.", result.stderr)
        text = self.env_file.read_text()
        self.assertIn("FE_SMALL=1", text)
        self.assertIn("ES_JAVA_OPTS=-Xms1g -Xmx1g", text)
        self.assertIn("ELASTICSEARCH_MEM_LIMIT=2g", text)
        self.assertIn("ES_INDEX_BUFFER_SIZE=10%", text)
        self.assertIn("ES_QUERY_CACHE_SIZE=5%", text)
        self.assertIn("ES_FIELDDATA_CACHE_SIZE=5%", text)
        self.assertIn("ES_WRITE_QUEUE_SIZE=200", text)
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.env_file.read_text()
        self.assertNotIn("FE_SMALL", text)
        self.assertNotIn("ES_JAVA_OPTS", text)
        self.assertNotIn("ELASTICSEARCH_MEM_LIMIT", text)
        self.assertNotIn("ES_INDEX_BUFFER_SIZE", text)
        self.assertNotIn("ES_WRITE_QUEUE_SIZE", text)
        self.assertIn("Small demo mode is off", result.stderr)

    def test_demo_flag_loads_fake_case_after_health(self) -> None:
        result = self._run(extra_env={"FE_DEMO_PROMPT": "0"}, extra_args=["--demo"])
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.log.read_text()
        self.assertIn("exec -T backend python manage.py load_demo_case", log)
        self.assertIn("not real evidence", result.stdout)
        up_at = log.find("up --build -d")
        demo_at = log.find("load_demo_case")
        self.assertGreater(demo_at, up_at)

    def test_does_not_replace_existing_secrets_or_real_hostname(self) -> None:
        self.env_file.write_text(
            "\n".join(
                [
                    "POSTGRES_PASSWORD=already-set-db-password",
                    "DJANGO_SECRET_KEY=already-set-django-secret",
                    "PUBLIC_DEMO_HOSTS=pilot.example.com",
                    "CORS_ALLOWED_ORIGINS=https://pilot.example.com",
                    "CSRF_TRUSTED_ORIGINS=https://pilot.example.com",
                    "USE_CLOUDFLARE_PROXY=true",
                    "",
                ]
            )
        )
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.env_file.read_text()
        self.assertIn("POSTGRES_PASSWORD=already-set-db-password", text)
        self.assertIn("DJANGO_SECRET_KEY=already-set-django-secret", text)
        self.assertIn("PUBLIC_DEMO_HOSTS=pilot.example.com", text)
        self.assertIn("USE_CLOUDFLARE_PROXY=true", text)
        for placeholder in PLACEHOLDERS:
            self.assertNotIn(placeholder, text)

    def test_replaces_example_placeholders(self) -> None:
        self.env_file.write_text(
            "\n".join(
                [
                    "POSTGRES_PASSWORD=change-me-in-production",
                    "DJANGO_SECRET_KEY=change-me-to-a-long-random-string",
                    "PUBLIC_DEMO_HOSTS=demo.example.com",
                    "CORS_ALLOWED_ORIGINS=https://demo.example.com",
                    "CSRF_TRUSTED_ORIGINS=https://demo.example.com",
                    "",
                ]
            )
        )
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.env_file.read_text()
        for placeholder in PLACEHOLDERS:
            self.assertNotIn(placeholder, text)
        self.assertIn("PUBLIC_DEMO_HOSTS=localhost,127.0.0.1", text)
        self.assertIn("USE_CLOUDFLARE_PROXY=false", text)

    def test_warns_under_16gb_and_still_starts(self) -> None:
        self.meminfo.write_text("MemTotal:        8388608 kB\n")
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("under 16 GB", result.stderr)

    def test_health_timeout_message(self) -> None:
        _install_fakes(self.bin_dir, health_exit=1)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not become ready", result.stderr)
        self.assertIn("logs --tail 80", result.stderr)
