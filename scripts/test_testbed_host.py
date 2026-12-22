"""Host-script tests for ./scripts/testbed CPU capping (#322 follow-up).

Uses a fake ``docker`` on PATH so CI can assert the real wrapper never passes
``docker compose run --cpus`` (rejected on Compose v5.8.1 / Desktop with
``unknown flag: --cpus``) and instead applies a temporary compose override
with service ``cpus:`` + ``deploy.resources.limits.cpus``.
Synthetic fixtures only — never real evidence.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTBED = REPO_ROOT / "scripts" / "testbed"
OVERRIDE_HELPER = REPO_ROOT / "scripts" / "testbed-cpu-override.sh"
SYNTH_PREFETCH = (
    REPO_ROOT / "tests" / "fixtures" / "synthetic" / "prefetch2es" / "not_prefetch.pf"
)


FAKE_DOCKER = r"""#!/usr/bin/env bash
set -euo pipefail
LOG="${TESTBED_FAKE_DOCKER_LOG:?}"
# Log each invocation as a single line (shell-escaped-ish).
{
  printf 'ARGV'
  printf ' %q' "$@"
  printf '\n'
} >>"$LOG"

for arg in "$@"; do
  if [[ "$arg" == "--cpus" || "$arg" == --cpus=* ]]; then
    echo "unknown flag: --cpus" >&2
    exit 125
  fi
done

if [[ "${1:-}" == "compose" && "${2:-}" == "version" ]]; then
  echo "Docker Compose version v5.8.1"
  exit 0
fi

if [[ "${1:-}" == "info" ]]; then
  # Host script caps the core plan to Docker engine NCPU.
  echo "8"
  exit 0
fi

if [[ "${1:-}" != "compose" ]]; then
  echo "fake docker: expected compose, got: $*" >&2
  exit 1
fi
shift

files=()
action=""
action_args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -f)
      files+=("$2")
      shift 2
      ;;
    --profile)
      shift 2
      ;;
    -e|--env)
      shift 2
      ;;
    --rm|--no-deps|-T|--build)
      shift
      ;;
    config|run|build|up|stop|ps|logs)
      action="$1"
      shift
      action_args=("$@")
      break
      ;;
    *)
      # service name or unknown flag — keep scanning for config|run|build
      shift
      ;;
  esac
done

if [[ "$action" == "config" ]]; then
  for f in "${files[@]}"; do
    base="$(basename "$f")"
    if [[ "$base" == testbed-cpus-* ]]; then
      if ! grep -q '^[[:space:]]*cpus:' "$f"; then
        echo "Additional property cpus is not allowed" >&2
        exit 1
      fi
    fi
  done
  echo "name: findevil-core"
  echo "services:"
  echo "  testbed: {}"
  exit 0
fi

if [[ "$action" == "build" ]]; then
  echo "fake docker compose build ok"
  exit 0
fi

if [[ "$action" == "up" || "$action" == "stop" || "$action" == "ps" || "$action" == "logs" ]]; then
  echo "fake docker compose $action ok"
  exit 0
fi

if [[ "$action" != "run" ]]; then
  echo "fake docker: unhandled compose action='$action' args=${action_args[*]-}" >&2
  exit 1
fi

has_cpus_override=0
for f in "${files[@]}"; do
  base="$(basename "$f")"
  if [[ "$base" == testbed-cpus-*.yml ]]; then
    has_cpus_override=1
    if ! grep -q '^[[:space:]]*cpus:' "$f"; then
      echo "missing cpus in override $f" >&2
      exit 1
    fi
  fi
done

joined="${action_args[*]}"
results_dir="${TESTBED_RESULTS_DIR:-}"
# Honour --run-dir (relative under results) when the host script passes it (#476).
run_dir=""
prev=""
for arg in "${action_args[@]}"; do
  if [[ "$prev" == "--run-dir" ]]; then
    run_dir="$arg"
  fi
  prev="$arg"
done
out_dir="$results_dir"
if [[ -n "$run_dir" ]]; then
  out_dir="$results_dir/$run_dir"
fi

if [[ "$joined" == *"--accumulate"* ]]; then
  if [[ $has_cpus_override -eq 0 ]]; then
    echo "error: accumulate pass missing cpus override" >&2
    exit 1
  fi
  pass=1
  prev=""
  for arg in "${action_args[@]}"; do
    if [[ "$prev" == "--cores" ]]; then
      pass="$arg"
    fi
    prev="$arg"
  done
  mkdir -p "$out_dir"
  cat >"$out_dir/testbed-pass-${pass}.json" <<JSON
{
  "schema_version": "1.4.0",
  "generated_at": "2026-12-11T00:00:00Z",
  "git_sha": "abc1234dead",
  "machine_cores": 8,
  "core_counts": [1, 4],
  "timing_repeats": 1,
  "warmup": false,
  "sink": "dry",
  "corpus_file_count": 1,
  "pass_cores": ${pass},
  "files": [],
  "skipped": []
}
JSON
  echo "Accumulate pass written. rows=0 cores=${pass}"
  exit 0
fi

if [[ "$joined" == *"--finalize-only"* ]]; then
  mkdir -p "$out_dir"
  cat >"$out_dir/testbed-results.json" <<'JSON'
{
  "schema_version": "1.4.0",
  "generated_at": "2026-12-11T00:00:00Z",
  "git_sha": "abc1234dead",
  "hash_algorithm": "hmac-sha256",
  "speed_regression_threshold": 1.2,
  "machine_cores": 8,
  "core_counts": [1, 4],
  "timing_repeats": 1,
  "warmup": false,
  "sink": "dry",
  "corpus_file_count": 1,
  "files": [],
  "summaries": [],
  "speedups": [],
  "clusters": [],
  "skipped": [],
  "diff": null
}
JSON
  cat >"$out_dir/testbed-scorecard.md" <<'MD'
# Parser testbed scorecard
- Sink: **dry**
- Machine cores: **8**
| Type | Parser | Cores | Mode |
MD
  echo "Done. files=1 failed=0 clusters=0 speed_regressions=0"
  exit 0
fi

echo "fake docker compose run ok"
exit 0
"""


class TestbedHostScriptTests(unittest.TestCase):
    def test_override_helper_writes_cpus_and_cpuset(self):
        self.assertTrue(OVERRIDE_HELPER.is_file())
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "override.yml"
            script = f"""
set -euo pipefail
source "{OVERRIDE_HELPER}"
testbed_write_cpu_override 4 "{out}" --with-cpuset
"""
            subprocess.run(["bash", "-c", script], check=True)
            text = out.read_text(encoding="utf-8")
            self.assertIn("cpus: 4.0", text)
            self.assertIn('cpuset: "0-3"', text)
            self.assertIn("deploy:", text)
            self.assertIn("cpus: '4.0'", text)

            out2 = Path(tmp) / "override2.yml"
            script2 = f"""
set -euo pipefail
source "{OVERRIDE_HELPER}"
testbed_write_cpu_override 1 "{out2}" --without-cpuset
"""
            subprocess.run(["bash", "-c", script2], check=True)
            text2 = out2.read_text(encoding="utf-8")
            self.assertIn("cpus: 1.0", text2)
            self.assertNotIn("cpuset:", text2)
            self.assertIn("cpus: '1.0'", text2)

    def test_unsupported_message_detects_unknown_cpus_flag(self):
        script = f"""
set -euo pipefail
source "{OVERRIDE_HELPER}"
testbed_cpu_limit_unsupported_message "unknown flag: --cpus"
"""
        subprocess.run(["bash", "-c", script], check=True)

    def test_scripts_testbed_uses_override_not_run_cpus(self):
        if not SYNTH_PREFETCH.is_file():
            self.skipTest("synthetic prefetch fixture missing")
        self.assertTrue(TESTBED.is_file())

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            fake = bin_dir / "docker"
            fake.write_text(FAKE_DOCKER, encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

            corpus = tmp_path / "corpus"
            corpus.mkdir()
            shutil.copy(SYNTH_PREFETCH, corpus / "not_prefetch.pf")
            results = tmp_path / "results"
            results.mkdir()
            log = tmp_path / "docker.log"

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["TESTBED_CORPUS"] = str(corpus)
            env["TESTBED_RESULTS_DIR"] = str(results)
            env["TESTBED_MACHINE_CORES"] = "8"
            env["TESTBED_FAKE_DOCKER_LOG"] = str(log)
            env["GIT_SHA"] = "abc1234deadbee"

            proc = subprocess.run(
                [
                    "bash",
                    str(TESTBED),
                    "--cores",
                    "1,4",
                    "--repeats",
                    "1",
                    "--limit",
                    "1",
                    "--quiet",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                self.fail(
                    f"scripts/testbed failed rc={proc.returncode}\n"
                    f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}\n"
                    f"docker log:\n{log.read_text(encoding='utf-8') if log.is_file() else ''}"
                )

            docker_log = log.read_text(encoding="utf-8")
            # Compose v5.8.1 rejects run --cpus=…; wrapper must never pass it.
            self.assertNotIn("--cpus", docker_log)
            self.assertNotIn("--cpus=", docker_log)
            self.assertIn("testbed-cpus-1.yml", docker_log)
            self.assertIn("testbed-cpus-4.yml", docker_log)
            self.assertIn("TESTBED_DOCKER_CPUS", docker_log)
            # Stale-image guard: always compose build before timed passes.
            self.assertRegex(docker_log, r"(?m)^ARGV.*\bbuild\b")
            self.assertIn("--run-dir", docker_log)
            self.assertIn("Run log:", proc.stdout)
            self.assertIn("Run folder:", proc.stdout)
            # Successful runs delete override ymls; paths in the docker log prove they were used.
            self.assertIn("-f", docker_log)

            latest = results / "latest"
            self.assertTrue(
                latest.is_symlink() or (results / "latest.txt").is_file(),
                "expected latest symlink or latest.txt",
            )
            if latest.is_symlink():
                run_rel = os.readlink(latest)
            else:
                run_rel = (results / "latest.txt").read_text(encoding="utf-8").strip()
            run_dir = results / run_rel
            self.assertTrue(run_dir.is_dir(), f"missing run folder {run_dir}")
            self.assertTrue(run_rel.startswith("runs/"))
            self.assertIn("_dry_", run_dir.name)
            self.assertTrue(
                run_dir.name.endswith("abc1234deadb") or "abc1234deadb" in run_dir.name,
                run_dir.name,
            )
            run_logs = list(run_dir.glob("testbed-run-*.log"))
            self.assertTrue(run_logs, "expected a kept testbed-run-*.log in the run folder")
            self.assertTrue((run_dir / "testbed-scorecard.md").is_file())
            self.assertTrue((run_dir / "testbed-results.json").is_file())
            # Pass JSON kept after finalize (#476).
            self.assertTrue((run_dir / "testbed-pass-1.json").is_file())
            self.assertTrue((run_dir / "testbed-pass-4.json").is_file())
            scorecard = (run_dir / "testbed-scorecard.md").read_text(encoding="utf-8")
            self.assertIn("Cores", scorecard)
            self.assertIn("Machine cores", scorecard)
            # Flat root files must stay untouched (none written by this run).
            self.assertFalse((results / "testbed-results.json").is_file())
            self.assertFalse((results / "testbed-scorecard.md").is_file())

    def _run_testbed_with_fake_docker(
        self,
        *,
        results: Path,
        corpus: Path,
        log: Path,
        bin_dir: Path,
        extra_env: dict[str, str] | None = None,
        expect_ok: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["TESTBED_CORPUS"] = str(corpus)
        env["TESTBED_RESULTS_DIR"] = str(results)
        env["TESTBED_MACHINE_CORES"] = "8"
        env["TESTBED_FAKE_DOCKER_LOG"] = str(log)
        env["GIT_SHA"] = "abc1234deadbee"
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [
                "bash",
                str(TESTBED),
                "--cores",
                "1",
                "--repeats",
                "1",
                "--limit",
                "1",
                "--quiet",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if expect_ok and proc.returncode != 0:
            self.fail(
                f"scripts/testbed failed rc={proc.returncode}\n"
                f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}\n"
                f"docker log:\n{log.read_text(encoding='utf-8') if log.is_file() else ''}"
            )
        return proc

    def test_two_runs_get_separate_folders_and_latest_moves(self):
        if not SYNTH_PREFETCH.is_file():
            self.skipTest("synthetic prefetch fixture missing")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            fake = bin_dir / "docker"
            fake.write_text(FAKE_DOCKER, encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            corpus = tmp_path / "corpus"
            corpus.mkdir()
            shutil.copy(SYNTH_PREFETCH, corpus / "not_prefetch.pf")
            results = tmp_path / "results"
            results.mkdir()
            # Pre-existing flat files must remain byte-identical.
            flat_json = results / "testbed-results.json"
            flat_json.write_text('{"legacy": true}\n', encoding="utf-8")
            flat_bytes = flat_json.read_bytes()
            salt = results / "testbed-hash.salt"
            salt.write_bytes(b"x" * 32)
            salt_bytes = salt.read_bytes()

            log1 = tmp_path / "docker1.log"
            self._run_testbed_with_fake_docker(
                results=results, corpus=corpus, log=log1, bin_dir=bin_dir
            )
            runs = sorted((results / "runs").iterdir())
            self.assertEqual(len(runs), 1)
            first = runs[0]

            log2 = tmp_path / "docker2.log"
            # Force a collision by creating the would-be name is hard without
            # freezing time; instead assert a second run adds another folder.
            self._run_testbed_with_fake_docker(
                results=results, corpus=corpus, log=log2, bin_dir=bin_dir
            )
            runs2 = sorted((results / "runs").iterdir())
            self.assertEqual(len(runs2), 2)
            self.assertTrue(first.is_dir(), "first run folder must survive")
            latest = results / "latest"
            if latest.is_symlink():
                target = Path(os.readlink(latest)).name
            else:
                target = Path((results / "latest.txt").read_text(encoding="utf-8").strip()).name
            self.assertIn(target, {p.name for p in runs2})
            self.assertEqual(flat_json.read_bytes(), flat_bytes)
            self.assertEqual(salt.read_bytes(), salt_bytes)

    def test_latest_refuses_real_directory(self):
        if not SYNTH_PREFETCH.is_file():
            self.skipTest("synthetic prefetch fixture missing")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            fake = bin_dir / "docker"
            fake.write_text(FAKE_DOCKER, encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            corpus = tmp_path / "corpus"
            corpus.mkdir()
            shutil.copy(SYNTH_PREFETCH, corpus / "not_prefetch.pf")
            results = tmp_path / "results"
            results.mkdir()
            (results / "latest").mkdir()
            log = tmp_path / "docker.log"
            proc = self._run_testbed_with_fake_docker(
                results=results,
                corpus=corpus,
                log=log,
                bin_dir=bin_dir,
                expect_ok=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("not a symlink", proc.stderr + proc.stdout)

    def test_failed_host_run_keeps_folder_and_prints_path(self):
        if not SYNTH_PREFETCH.is_file():
            self.skipTest("synthetic prefetch fixture missing")
        failing_docker = FAKE_DOCKER.replace(
            'echo "Done. files=1 failed=0 clusters=0 speed_regressions=0"\n  exit 0',
            'echo "Done. files=1 failed=0 clusters=0 speed_regressions=0"\n  exit 1',
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            fake = bin_dir / "docker"
            fake.write_text(failing_docker, encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            corpus = tmp_path / "corpus"
            corpus.mkdir()
            shutil.copy(SYNTH_PREFETCH, corpus / "not_prefetch.pf")
            results = tmp_path / "results"
            results.mkdir()
            log = tmp_path / "docker.log"
            proc = self._run_testbed_with_fake_docker(
                results=results,
                corpus=corpus,
                log=log,
                bin_dir=bin_dir,
                expect_ok=False,
            )
            self.assertEqual(proc.returncode, 1)
            runs = list((results / "runs").iterdir())
            self.assertEqual(len(runs), 1)
            self.assertIn(str(runs[0]), proc.stdout)
            self.assertIn("Run folder:", proc.stdout)


if __name__ == "__main__":
    unittest.main()
