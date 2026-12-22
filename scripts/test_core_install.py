"""Root install.sh (Core release): POSIX sh, docker-compose.core.yml, secret generation."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from cryptography.fernet import Fernet
except ImportError:  # pragma: no cover - dev env has cryptography via backend deps
    Fernet = None  # type: ignore[misc, assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL = REPO_ROOT / "install.sh"
COMPOSE = REPO_ROOT / "docker-compose.core.yml"


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _core_install_fakes(bin_dir: Path) -> Path:
    log = bin_dir / "docker.log"
    log_quoted = repr(str(log))
    _write_executable(
        bin_dir / "docker",
        "\n".join(
            [
                "#!/bin/sh",
                f"printf '%s\\n' \"$*\" >> {log_quoted}",
                'if [ "$1" = "info" ]; then exit 0; fi',
                'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then',
                '  echo "Docker Compose version v2.29.7"',
                "  exit 0",
                "fi",
                'if [ "$1" = "compose" ]; then',
                f'  printf "pwd=%s\\n" "$PWD" >> {log_quoted}',
                "  exit 0",
                "fi",
                "exit 0",
                "",
            ]
        ),
    )
    _write_executable(
        bin_dir / "curl",
        "#!/bin/sh\n"
        'dest=""\n'
        'for arg in "$@"; do\n'
        '  case "$arg" in\n'
        "    -o) shift; dest=\"$1\"; break ;;\n"
        "  esac\n"
        "  shift || true\n"
        "done\n"
        'if [ -z "$dest" ]; then exit 1; fi\n'
        'case "$dest" in\n'
        '  *docker-compose.core.yml)\n'
        f'    cp {repr(str(COMPOSE))} "$dest"\n'
        "    ;;\n"
        "  *VERSION)\n"
        f'    cp {repr(str(REPO_ROOT / "VERSION"))} "$dest"\n'
        "    ;;\n"
        "  *) exit 1 ;;\n"
        "esac\n",
    )
    _write_executable(
        bin_dir / "uname",
        "#!/bin/sh\n"
        'if [ "$1" = "-s" ]; then printf "%s\\n" "${FAKE_UNAME_S:-Linux}"; exit 0; fi\n'
        "exit 1\n",
    )
    return log


def _env(**extra: str) -> dict[str, str]:
    env = os.environ.copy()
    env.update(extra)
    return env


class CoreInstallScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.bin_dir = self.work / "bin"
        self.bin_dir.mkdir()
        self.log = _core_install_fakes(self.bin_dir)
        self.meminfo = self.work / "meminfo"
        self.meminfo.write_text("MemTotal:       33554432 kB\n")
        (self.work / "max_map_count").write_text("262144\n")

    def _run(
        self,
        *,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
        info_fail: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        if info_fail:
            _core_install_fakes(self.bin_dir)
            _write_executable(
                self.bin_dir / "docker",
                "#!/bin/sh\nif [ \"$1\" = \"info\" ]; then exit 1; fi\nexit 0\n",
            )
        env = _env(
            PATH=f"{self.bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            FAKE_UNAME_S="Linux",
            FINDEVIL_DIR=str(self.work / "core"),
        )
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["sh", str(INSTALL)],
            cwd=cwd or self.work,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_syntax_check(self) -> None:
        result = subprocess.run(
            ["sh", "-n", str(INSTALL)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        shellcheck = shutil.which("shellcheck")
        if shellcheck:
            sc = subprocess.run(
                [shellcheck, "-s", "sh", str(INSTALL)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sc.returncode, 0, sc.stdout + sc.stderr)

    def test_generates_env_and_runs_core_compose(self) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        core_dir = self.work / "core"
        env_file = core_dir / ".env"
        self.assertTrue(env_file.is_file())
        text = env_file.read_text(encoding="utf-8")
        self.assertIn("FINDEVIL_VERSION=v", text)
        values = dict(
            line.split("=", 1)
            for line in text.splitlines()
            if line and not line.startswith("#") and "=" in line
        )
        self.assertGreaterEqual(len(values["POSTGRES_PASSWORD"]), 32)
        self.assertGreaterEqual(len(values["DJANGO_SECRET_KEY"]), 64)
        self.assertNotEqual(values["POSTGRES_PASSWORD"], values["DJANGO_SECRET_KEY"])
        self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o600)
        if Fernet is not None:
            Fernet(values["INTEGRATION_CREDENTIALS_KEY"].strip().encode("ascii"))
        log = self.log.read_text()
        self.assertIn("docker-compose.core.yml", log)
        self.assertIn("pull", log)
        self.assertIn("up -d", log)
        self.assertIn("http://127.0.0.1/", result.stdout)

    def test_does_not_overwrite_existing_env(self) -> None:
        core_dir = self.work / "core"
        core_dir.mkdir(parents=True)
        env_file = core_dir / ".env"
        env_file.write_text("POSTGRES_PASSWORD=keep-secret\nDJANGO_SECRET_KEY=keep\n")
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(env_file.read_text(), "POSTGRES_PASSWORD=keep-secret\nDJANGO_SECRET_KEY=keep\n")

    def test_uses_cwd_when_compose_present(self) -> None:
        nested = self.work / "existing"
        nested.mkdir()
        shutil.copy2(COMPOSE, nested / "docker-compose.core.yml")
        env = _env(
            PATH=f"{self.bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            FAKE_UNAME_S="Linux",
        )
        result = subprocess.run(
            ["sh", str(INSTALL)],
            cwd=nested,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((nested / ".env").is_file())
        self.assertFalse((self.work / "findevil-core").exists())


if __name__ == "__main__":
    unittest.main()