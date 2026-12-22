#!/usr/bin/env bash
# On-demand harness: stage public samples, run yarp + fe-registry + notatin,
# compare JSONL, and benchmark with /usr/bin/time -v (median of N≥5).
#
# Output defaults to the gitignored registry-spike/output/ folder.
# Does NOT run as part of make check (needs network once for sample fetch).
#
# Usage:
#   ./scripts/run-harness.sh
#   ./scripts/run-harness.sh --skip-fetch --repeats 5
#   ./scripts/run-harness.sh --keep-going   # continue after reader failures
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# registry-spike → rust-parsers → experiments → repo root
REPO="$(cd "${ROOT}/../../.." && pwd)"
MANIFEST="${ROOT}/samples/manifest.json"
CACHE="${ROOT}/cache"
STAGED="${ROOT}/cache/staged"
OUT="${ROOT}/output"
REPEATS=5
SKIP_FETCH=0
SKIP_BENCH=0
SKIP_TRUNCATE=0
KEEP_GOING=0
FAILURES=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cache-dir) shift; CACHE="${1:?}"; STAGED="${CACHE}/staged"; shift ;;
    --out-dir) shift; OUT="${1:?}"; shift ;;
    --repeats) shift; REPEATS="${1:?}"; shift ;;
    --skip-fetch) SKIP_FETCH=1; shift ;;
    --skip-bench) SKIP_BENCH=1; shift ;;
    --skip-truncate) SKIP_TRUNCATE=1; shift ;;
    --keep-going) KEEP_GOING=1; shift ;;
    -h|--help) sed -n '1,20p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "${CACHE}" "${STAGED}" "${OUT}"

if [[ "${SKIP_FETCH}" -eq 0 ]]; then
  "${ROOT}/scripts/fetch-samples.sh" --cache-dir "${CACHE}"
fi

if [[ "${SKIP_TRUNCATE}" -eq 0 ]]; then
  # Fail loudly if truncations cannot be built (source missing / script error).
  "${ROOT}/scripts/truncate-samples.sh" --cache-dir "${CACHE}"
  if ! compgen -G "${CACHE}/truncated/"'*.bin' >/dev/null; then
    echo "error: expected truncated samples under ${CACHE}/truncated/" >&2
    exit 1
  fi
fi

# Stage hive groups with sibling .LOG1/.LOG2 basenames so YARP DiscoverLogFiles works.
# Missing role=hive cache entries fail the harness unless --keep-going.
if ! KEEP_GOING="${KEEP_GOING}" python3 - "${MANIFEST}" "${CACHE}" "${STAGED}" <<'PY'
import json, os, pathlib, shutil, sys
manifest, cache, staged = map(pathlib.Path, sys.argv[1:])
keep_going = os.environ.get("KEEP_GOING", "0") == "1"
doc = json.loads(manifest.read_text())
by_group = {}
for s in doc["samples"]:
    by_group.setdefault(s["group"], []).append(s)

missing_hives = []
for group, samples in by_group.items():
    gdir = staged / group
    gdir.mkdir(parents=True, exist_ok=True)
    hive = next((s for s in samples if s["role"] == "hive"), None)
    if not hive:
        continue
    # Prefer upstream basename so log siblings match.
    hive_name = pathlib.Path(hive["repo_path"]).name
    src = cache / hive["id"]
    if not src.is_file():
        print(f"missing cache for {hive['id']} (group={group})", file=sys.stderr)
        missing_hives.append(hive["id"])
        if keep_going:
            continue
        raise SystemExit(1)
    dest_hive = gdir / hive_name
    shutil.copy2(src, dest_hive)
    for s in samples:
        if s["role"] != "log":
            continue
        log_name = pathlib.Path(s["repo_path"]).name
        log_src = cache / s["id"]
        if log_src.is_file():
            shutil.copy2(log_src, gdir / log_name)
    # Windows-recovered reference (for replay pass/fail)
    for s in samples:
        if s["role"] == "windows_recovered_reference":
            ref_src = cache / s["id"]
            if ref_src.is_file():
                shutil.copy2(ref_src, gdir / pathlib.Path(s["repo_path"]).name)
    print(f"staged {group} -> {dest_hive}")

if missing_hives:
    print(
        f"error: {len(missing_hives)} required hive cache id(s) missing: "
        + ", ".join(missing_hives),
        file=sys.stderr,
    )
    raise SystemExit(1)
PY
then
  echo "missing required hive cache id(s) during staging" >&2
  FAILURES=$((FAILURES + 1))
  if [[ "${KEEP_GOING}" -eq 0 ]]; then
    echo "harness aborting after failure (pass --keep-going to continue)" >&2
    exit 1
  fi
fi

# Stage synthetic truncations as their own groups (must run when truncate produced them).
if [[ -d "${CACHE}/truncated" ]]; then
  shopt -s nullglob
  trunc_bins=("${CACHE}/truncated/"*.bin)
  shopt -u nullglob
  if [[ "${#trunc_bins[@]}" -eq 0 && "${SKIP_TRUNCATE}" -eq 0 ]]; then
    echo "error: ${CACHE}/truncated has no .bin files" >&2
    exit 1
  fi
  for src in "${trunc_bins[@]+"${trunc_bins[@]}"}"; do
    [[ -f "${src}" ]] || continue
    base="$(basename "${src}" .bin)"
    gdir="${STAGED}/synthetic-trunc-${base}"
    mkdir -p "${gdir}"
    cp -a "${src}" "${gdir}/${base}.bin"
    echo "staged synthetic-trunc-${base} -> ${gdir}/${base}.bin"
  done
elif [[ "${SKIP_TRUNCATE}" -eq 0 ]]; then
  echo "error: missing ${CACHE}/truncated after truncate-samples.sh" >&2
  exit 1
fi

build_bins() {
  (
    cd "${ROOT}"
    cargo build -p fe-registry -p registry-compare --release
  )
}
build_bins

FE_REG="${ROOT}/target/release/fe-registry"
COMPARE="${REGISTRY_SPIKE_COMPARE:-${ROOT}/target/release/registry-compare}"
YARP_PY="${REGISTRY_SPIKE_YARP:-${ROOT}/scripts/yarp_baseline.py}"
export PYTHONPATH="${REPO}/backend${PYTHONPATH:+:$PYTHONPATH}"
export DJANGO_SETTINGS_MODULE="${DJANGO_SETTINGS_MODULE:-file_processor.settings}"
export DJANGO_USE_SQLITE_TESTS=1
export ELASTICSEARCH_HOSTS="${ELASTICSEARCH_HOSTS:-http://127.0.0.1:9}"

record_failure() {
  local msg="$1"
  echo "${msg}" >&2
  FAILURES=$((FAILURES + 1))
  if [[ "${KEEP_GOING}" -eq 0 ]]; then
    echo "harness aborting after failure (pass --keep-going to continue)" >&2
    exit 1
  fi
}

run_group() {
  local group="$1"
  local hive="$2"
  local log1="${3:-}"
  local log2="${4:-}"
  echo "==> group=${group} hive=$(basename "${hive}")"

  # YARP (discovers sibling logs by basename)
  if ! python3 "${YARP_PY}" "${hive}" \
    -o "${OUT}/${group}.yarp.jsonl" \
    --meta "${OUT}/${group}.yarp.meta.json"; then
    echo "yarp failed for ${group}" >&2
    return 1
  fi

  # Rust readers
  local args=(--reader both --hive "${hive}" --out-dir "${OUT}" --group "${group}")
  if [[ -n "${log1}" && -f "${log1}" ]]; then
    args+=(--log1 "${log1}")
  fi
  if [[ -n "${log2}" && -f "${log2}" ]]; then
    args+=(--log2 "${log2}")
  fi
  if ! "${COMPARE}" "${args[@]}"; then
    echo "registry-compare failed for ${group}" >&2
    return 1
  fi
  return 0
}

# Primary manifest hive groups + synthetic truncations
python3 - "${STAGED}" <<'PY' > "${OUT}/groups.tsv"
import pathlib, sys
staged = pathlib.Path(sys.argv[1])
for gdir in sorted(p for p in staged.iterdir() if p.is_dir()):
    hives = [
        p
        for p in gdir.iterdir()
        if p.is_file() and not any(p.name.lower().endswith(s) for s in (".log", ".log1", ".log2"))
    ]
    # Prefer non-Recovered hive
    hives = [h for h in hives if "Recovered" not in h.name]
    if not hives:
        continue
    hive = hives[0]
    logs = sorted(gdir.glob(hive.name + ".*"))
    log1 = next((str(p) for p in logs if p.name.lower().endswith(".log1")), "")
    log2 = next((str(p) for p in logs if p.name.lower().endswith(".log2")), "")
    print(f"{gdir.name}\t{hive}\t{log1}\t{log2}")
PY

# Require at least one synthetic-trunc group unless truncate was skipped.
if [[ "${SKIP_TRUNCATE}" -eq 0 ]]; then
  if ! grep -q '^synthetic-trunc-' "${OUT}/groups.tsv"; then
    echo "error: synthetic truncations missing from groups.tsv" >&2
    exit 1
  fi
fi

while IFS=$'\t' read -r group hive log1 log2; do
  [[ -z "${group}" ]] && continue
  if ! run_group "${group}" "${hive}" "${log1}" "${log2}"; then
    record_failure "reader failure for group=${group}"
  fi
done < "${OUT}/groups.tsv"

# Replay pass/fail vs Windows-recovered reference (NewDirtyHive1 required; OldDirtyHive if present)
python3 - "${STAGED}" "${OUT}" "${COMPARE}" "${ROOT}/scripts" <<'PY'
import json, pathlib, subprocess, sys

staged, out, compare_bin, scripts_dir = map(pathlib.Path, sys.argv[1:])
sys.path.insert(0, str(scripts_dir))
from compare_jsonl import compare_key  # noqa: E402

results = []


def active_sha_set(jsonl: pathlib.Path):
    """Active-record keys using compare_jsonl.compare_key, minus deleted fields."""
    keys = set()
    if not jsonl.is_file():
        return keys
    for line in jsonl.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("is_deleted"):
            continue
        path, value_name, typ, sha256, _is_del, _kind = compare_key(r)
        keys.add((path, value_name, typ, sha256))
    return keys


for group in ("NewDirtyHive1", "OldDirtyHive"):
    gdir = staged / group
    if not gdir.is_dir():
        results.append({"group": group, "status": "missing_stage"})
        continue
    refs = list(gdir.glob("RecoveredHive_*"))
    if not refs:
        results.append({"group": group, "status": "no_reference"})
        continue
    ref = refs[0]
    # Parse reference with fe-registry (clean hive, no logs)
    ref_jsonl = out / f"{group}.reference.fe-registry.jsonl"
    try:
        subprocess.run(
            [
                str(compare_bin),
                "--reader",
                "fe-registry",
                "--hive",
                str(ref),
                "--out-dir",
                str(out),
                "--group",
                f"{group}.reference",
            ],
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise SystemExit(
            f"Windows-reference parse failed for {group} ({ref.name}): rc={exc.returncode}"
        ) from exc
    produced = out / f"{group}.reference.fe-registry.jsonl"
    if not produced.is_file():
        raise SystemExit(
            f"Windows-reference parse produced no JSONL for {group} "
            f"(expected {produced.name})"
        )
    produced.rename(ref_jsonl)
    if not ref_jsonl.is_file():
        raise SystemExit(f"missing reference JSONL after rename: {ref_jsonl}")
    ref_keys = active_sha_set(ref_jsonl)
    row = {"group": group, "reference": ref.name, "reference_active": len(ref_keys), "readers": {}}
    for reader in ("yarp", "fe-registry", "notatin"):
        keys = active_sha_set(out / f"{group}.{reader}.jsonl")
        if not keys and not (out / f"{group}.{reader}.jsonl").is_file():
            row["readers"][reader] = {"status": "missing"}
            continue
        if not ref_keys:
            ok = len(keys) == 0
            inter = 0
        else:
            inter = len(keys & ref_keys)
            ok = inter / max(len(ref_keys), 1) >= 0.99
        row["readers"][reader] = {
            "status": "pass" if ok else "fail",
            "active": len(keys),
            "intersection_with_reference": inter if ref_keys else 0,
            "only_reader": len(keys - ref_keys),
            "only_reference": len(ref_keys - keys),
        }
    results.append(row)

(out / "replay_pass_fail.json").write_text(json.dumps(results, indent=2) + "\n")
print("wrote", out / "replay_pass_fail.json")
PY

# Compare tables
COMPARE_ARGS=(
  --out-dir "${OUT}"
  --report-json "${OUT}/compare_report.json"
  --report-md "${OUT}/compare_tables.md"
)
if [[ "${KEEP_GOING}" -eq 1 ]]; then
  COMPARE_ARGS+=(--allow-partial)
fi
python3 "${ROOT}/scripts/compare_jsonl.py" "${COMPARE_ARGS[@]}"

# Benchmarks: cold + warm, median of N, peak RSS via /usr/bin/time -v
if [[ "${SKIP_BENCH}" -eq 0 ]]; then
  python3 - "${OUT}" "${REPEATS}" "${YARP_PY}" "${COMPARE}" "${OUT}/groups.tsv" <<'PY'
import json, os, pathlib, re, shutil, statistics, subprocess, sys, time

out, repeats_s, yarp_py, compare_bin, groups_tsv = sys.argv[1:]
repeats = max(5, int(repeats_s))
out = pathlib.Path(out)
compare_bin = pathlib.Path(compare_bin)

rss_re = re.compile(r"Maximum resident set size \(kbytes\):\s*(\d+)")
elapsed_re = re.compile(r"Elapsed \(wall clock\) time \(h:mm:ss or m:ss\):\s*([0-9:.]+)")


def parse_time_output(text: str):
    rss = None
    m = rss_re.search(text)
    if m:
        rss = int(m.group(1)) * 1024
    elapsed = None
    m = elapsed_re.search(text)
    if m:
        parts = m.group(1).split(":")
        if len(parts) == 3:
            elapsed = int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
        elif len(parts) == 2:
            elapsed = int(parts[0]) * 60 + float(parts[1])
    return elapsed, rss


def time_cmd(cmd, env=None):
    # Wall clock from perf_counter (GNU time rounds sub-second runs to 0:00.00).
    # Peak RSS from /usr/bin/time -v when available.
    time_bin = "/usr/bin/time"
    t0 = time.perf_counter()
    if os.path.isfile(time_bin):
        p = subprocess.run(
            [time_bin, "-v", *cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        wall = time.perf_counter() - t0
        _, rss = parse_time_output(p.stderr)
        return wall, rss, p.returncode
    p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    return time.perf_counter() - t0, None, p.returncode


def median(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def posix_fadvise_dontneed(path: pathlib.Path) -> None:
    """Best-effort hint to drop page cache for path before a cold timing run."""
    if not hasattr(os, "posix_fadvise") or not hasattr(os, "POSIX_FADV_DONTNEED"):
        return
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except OSError:
        pass
    finally:
        os.close(fd)


def stage_trial_hive(hive: pathlib.Path, log1: str, log2: str, trial_dir: pathlib.Path):
    """Fresh copy path per cold trial (new inode); sibling logs for YARP discovery."""
    if trial_dir.exists():
        shutil.rmtree(trial_dir)
    trial_dir.mkdir(parents=True)
    trial_hive = trial_dir / hive.name
    shutil.copy2(hive, trial_hive)
    if log1:
        shutil.copy2(log1, trial_dir / pathlib.Path(log1).name)
    if log2:
        shutil.copy2(log2, trial_dir / pathlib.Path(log2).name)
    # Advise kernel to drop the fresh copy from page cache before timing (best effort).
    posix_fadvise_dontneed(trial_hive)
    trial_log1 = trial_dir / pathlib.Path(log1).name if log1 else pathlib.Path("")
    trial_log2 = trial_dir / pathlib.Path(log2).name if log2 else pathlib.Path("")
    return trial_hive, (str(trial_log1) if log1 else ""), (str(trial_log2) if log2 else "")


rows = []
for line in pathlib.Path(groups_tsv).read_text().splitlines():
    if not line.strip():
        continue
    group, hive, log1, log2 = (line.split("\t") + ["", "", "", ""])[:4]
    hive = pathlib.Path(hive)
    for reader in ("yarp", "fe-registry", "notatin"):
        for mode in ("cold", "warm"):
            wall, rss = [], []
            if mode == "cold":
                # N independent cold trials: each is a fresh process start on a
                # freshly copied hive path (new inode). Unprivileged hosts cannot
                # drop the OS page cache; this is the documented cold method.
                for i in range(repeats):
                    trial_dir = out / f"_cold_trial_{group}_{reader}_{i}"
                    thive, tlog1, tlog2 = stage_trial_hive(hive, log1, log2, trial_dir)
                    if reader == "yarp":
                        cmd = [
                            "python3",
                            yarp_py,
                            str(thive),
                            "-o",
                            str(out / f"_bench_{group}.yarp.jsonl"),
                        ]
                    else:
                        cmd = [
                            str(compare_bin),
                            "--reader",
                            reader,
                            "--hive",
                            str(thive),
                            "--out-dir",
                            str(out),
                            "--group",
                            f"_bench_{group}",
                        ]
                        if tlog1:
                            cmd += ["--log1", tlog1]
                        if tlog2:
                            cmd += ["--log2", tlog2]
                    e, r, rc = time_cmd(cmd, env=os.environ.copy())
                    shutil.rmtree(trial_dir, ignore_errors=True)
                    if rc != 0:
                        raise SystemExit(
                            f"bench failure: group={group} reader={reader} mode=cold "
                            f"trial={i} rc={rc}"
                        )
                    wall.append(e)
                    rss.append(r)
            else:
                # warm: discard one warm-up, then median of N; fail on non-zero rc
                for i in range(repeats + 1):
                    if reader == "yarp":
                        cmd = [
                            "python3",
                            yarp_py,
                            str(hive),
                            "-o",
                            str(out / f"_bench_{group}.yarp.jsonl"),
                        ]
                    else:
                        cmd = [
                            str(compare_bin),
                            "--reader",
                            reader,
                            "--hive",
                            str(hive),
                            "--out-dir",
                            str(out),
                            "--group",
                            f"_bench_{group}",
                        ]
                        if log1:
                            cmd += ["--log1", log1]
                        if log2:
                            cmd += ["--log2", log2]
                    e, r, rc = time_cmd(cmd, env=os.environ.copy())
                    if rc != 0:
                        raise SystemExit(
                            f"bench failure: group={group} reader={reader} mode=warm "
                            f"trial={i} rc={rc}"
                        )
                    if i == 0:
                        continue  # discard warm-up
                    wall.append(e)
                    rss.append(r)
            rows.append({
                "group": group,
                "reader": reader,
                "mode": mode,
                "repeats": repeats,
                "median_wall_seconds": median(wall),
                "median_peak_rss_bytes": median(rss) if any(x is not None for x in rss) else None,
                "output_work_notes": {
                    "yarp": "JSONL only (no ES index, no firewall/identity enrichment)",
                    "fe-registry": "JSONL value records via parse_hive_with_logs",
                    "notatin": "JSONL via ParserBuilder+ParserIterator; versions counted separately",
                }[reader],
            })
            print(
                f"bench {group} {reader} {mode}: wall={median(wall)} "
                f"rss={median(rss) if rss else None}",
                flush=True,
            )

(out / "benchmarks.json").write_text(
    json.dumps(
        {
            "method": {
                "repeats": repeats,
                "peak_rss": "/usr/bin/time -v Maximum resident set size",
                "wall": "time.perf_counter around the reader process",
                "cold": (
                    "N independent trials; each trial is a new process start reading a "
                    "freshly copied hive path (new inode) with sibling logs. After each "
                    "copy, os.posix_fadvise(POSIX_FADV_DONTNEED) is applied best-effort "
                    "before timing; full page-cache drop still requires root."
                ),
                "warm": "one discarded warm-up then median of N on the staged hive path",
                "failures": "any non-zero reader exit code aborts the harness",
                "output_work": (
                    "all readers emit comparable JSONL only; YARP skips ES/firewall/identity"
                ),
            },
            "rows": rows,
        },
        indent=2,
    )
    + "\n"
)

# Markdown
lines = [
    "### Speed + peak memory (public samples)",
    "",
    "| Group | Reader | Mode | Median wall (s) | Median peak RSS (bytes) |",
    "| --- | --- | --- | ---: | ---: |",
]
for r in rows:
    wall = (
        f"{r['median_wall_seconds']:.6f}"
        if r["median_wall_seconds"] is not None
        else "n/a"
    )
    lines.append(
        f"| {r['group']} | {r['reader']} | {r['mode']} | "
        f"{wall} | "
        f"{r['median_peak_rss_bytes'] if r['median_peak_rss_bytes'] is not None else 'n/a'} |"
    )
lines.append("")
lines.append(
    "Cold method: N independent process starts, each on a freshly copied hive path "
    "(new inode), then best-effort `posix_fadvise(POSIX_FADV_DONTNEED)` before timing "
    "(full page-cache drop still needs root). Warm method: discard one warm-up, then "
    "median of N. Non-zero reader exit codes fail the harness."
)
lines.append("")
lines.append(
    "Output-work differences: YARP baseline emits JSONL only (no Elasticsearch, no "
    "firewall/identity enrichment). fe-registry and notatin emit the same JSONL shape; "
    "notatin key/value versions are counted in meta, not mixed into comparison lines."
)
(out / "benchmark_tables.md").write_text("\n".join(lines) + "\n")
print("wrote", out / "benchmarks.json")
PY
fi

# Combine PR-facing tables
{
  echo "## Registry spike harness tables (public samples only)"
  echo
  echo "Generated by \`scripts/run-harness.sh\`. Binaries stay in gitignored \`cache/\` / \`output/\`."
  echo
  cat "${OUT}/compare_tables.md"
  echo
  if [[ -f "${OUT}/benchmark_tables.md" ]]; then
    cat "${OUT}/benchmark_tables.md"
  fi
  echo
  echo "### Log replay vs Windows-recovered reference"
  echo
  echo '```json'
  cat "${OUT}/replay_pass_fail.json" 2>/dev/null || echo '[]'
  echo '```'
} > "${OUT}/pr_tables.md"

if [[ "${FAILURES}" -gt 0 ]]; then
  echo "Harness finished with ${FAILURES} failure(s). Tables: ${OUT}/pr_tables.md" >&2
  exit 1
fi

echo "Harness complete. Tables: ${OUT}/pr_tables.md"
