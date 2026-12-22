# Forensic harness benchmark

This folder explains how to measure whether a model or harness change makes Find Evil Core’s AI triage / investigation better or worse.

It is the Phase 1 MVP for GitHub issue #306.

## What you get

1. **Scenario + answer key** — YAML/JSON that lists the artifacts an infection left (or says the case is clean), plus root cause, patient zero, and an ordered timeline.
2. **Grader** — compares a triage report to the answer key with deterministic matching (normalized paths/registry keys, timestamp window, ATT&CK ids).
3. **Runner** — `python manage.py run_benchmark …` writes JSON results, a readable Markdown scorecard, and a leaderboard.
4. **Cost / time** — wall time, time to first correct finding, tokens, tool calls, and estimated dollar cost (local models are $0 but tokens are still recorded).

## Score (out of 100)

| Piece | Weight |
|---|---:|
| Must-find (critical) artifact recall | 25 |
| Full artifact recall | 15 |
| Precision | 10 |
| Root cause + patient zero | 15 |
| Timeline correctness | 10 |
| Evidence citation (every claim backed) | 10 |
| No hallucinated / unsupported claims | 5 |
| Speed | 5 |
| Cost | 5 |

**Hard gate (outside the score):** if the report cites evidence that does not exist for the scenario, the run is marked **NOT DEFENSIBLE**.

Each scenario can be repeated (default 3 times). The scorecard shows mean, worst, and whether it was solved every time.

Speed and cost are normalized against the best run in a comparison when `speed_cost_normalization: relative_best` (default). There are no pass/fail time or dollar targets yet.

## Bundled synthetic fixtures

Under `fixtures/benchmark/scenarios/`:

- `synthetic-runkey-persistence` — tiny infected answer key (Run key + optional dropper path).
- `synthetic-clean-control` — no infection; any artifact findings count as false alarms.

These contain **no malware**. Evidence folders are placeholders only.

## Add your own infected test case

Keep real disk images and triage packages **outside git**. Point the runner at a private directory:

```bash
export BENCHMARK_SCENARIOS_DIR=/path/to/private/benchmark-scenarios
```

Layout:

```text
/path/to/private/benchmark-scenarios/
  my-infection-01/
    scenario.yaml          # answer key + evidence pointer
    evidence/              # your disk image / extracted artifacts (not in git)
```

Minimal `scenario.yaml` example (placeholders only):

```yaml
id: my-infection-01
version: "1.0.0"
description: Private infection pack for harness scoring.
clean_control: false
public: false
evidence:
  path: evidence
  notes: Local disk image — do not commit.
known_evidence_ids:
  - doc-evtx-7045-1
  - doc-run-key-1
ground_truth:
  artifacts:
    - id: persistence-run-key
      required: true
      artifact_type: registry
      artifact_path: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil"
      timestamp: "2024-01-15T11:58:00Z"
      attack_technique_id: T1547.001
  root_cause:
    description: User executed a dropper that wrote a Run key.
    host: WS-01
    user: "contoso\\alice"
    match_tokens: [dropper, Run]
  patient_zero:
    host: WS-01
    user: "contoso\\alice"
  ordered_timeline:
    - order: 1
      description: Dropper executed
      artifact_path: "C:\\Users\\alice\\Downloads\\update.exe"
      attack_technique_id: T1204.002
      match_tokens: [dropper]
    - order: 2
      description: Persistence via Run key
      artifact_path: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil"
      attack_technique_id: T1547.001
      match_tokens: [Run]
scoring:
  timestamp_tolerance_seconds: 300
```

JSON Schema: `spec/spec-schema-forensic-benchmark-scenario.schema.json`.

**Tips**

- Mark critical artifacts `required: true` (must-find recall).
- Put alternate path spellings in `aliases`.
- List every real citation id under `known_evidence_ids` so fabricated citations trip the NOT DEFENSIBLE gate.
- Use `clean_control: true` for negative cases.

## Run it

From `backend/` (with Django settings configured):

```bash
# CI / no live model — grades a scripted perfect report against the synthetic fixture
python manage.py run_benchmark \
  --scenario synthetic-runkey-persistence \
  --scripted \
  --repeats 3 \
  --output-dir /tmp/benchmark-results

# Grade a triage report you already have (JSON matching the triage report schema)
python manage.py run_benchmark \
  --scenario my-infection-01 \
  --scenarios-dir "$BENCHMARK_SCENARIOS_DIR" \
  --report-json /path/to/triage-report.json \
  --model llama3.1 \
  --repeats 1 \
  --output-dir /tmp/benchmark-results

# Live baseline (manual / nightly only — costs model time; not part of CI)
python manage.py run_benchmark \
  --live \
  --scenario my-infection-01 \
  --scenarios-dir "$BENCHMARK_SCENARIOS_DIR" \
  --repeats 3 \
  --output-dir /tmp/benchmark-live-results
```

### Live mode evidence layout

Live runs create a **disposable org** (`folder_path` prefix `harness_bench_`), ingest Elasticsearch
seed documents from the scenario's `evidence/` directory, run synchronous triage, grade the report,
then delete the org, triage jobs, and tenant ES rows.

Place one or more bulk NDJSON files under `evidence/` (for example `evidence/seed.ndjson`). Each file
uses the standard two-line Elasticsearch bulk format: an action line followed by a source JSON object.
Every document source gets `case_name` stamped to the harness org at ingest time.

Optional `evidence/manifest.json`:

```json
{
  "systems": [{"name": "WS-01", "hostname": "WS-01"}],
  "es_bulk": ["seed.ndjson"]
}
```

Keep private infection packs outside git; synthetic fixtures in this repo may have empty evidence
folders (live runs will still exercise the pipeline but score poorly without seeded ES docs).

Save baseline scorecards outside git when they reference private scenarios.

Optional cost table (USD per million tokens):

```bash
export INVESTIGATION_AI_MODEL_PRICES='{"llama3.1":{"input_per_mtok":0,"output_per_mtok":0},"gpt-4o":{"input_per_mtok":2.5,"output_per_mtok":10}}'
```

## Read the scorecard

For each scenario the runner writes:

- `<id>.json` — full grade, per-repeat scores, metrics
- `<id>.md` — human-readable scorecard
- `leaderboard.json` / `leaderboard.md` — comparison across scenarios / models in that output directory

Look at:

1. **NOT DEFENSIBLE** — if set, treat the run as failed regardless of the numeric score.
2. **Mean / worst** across repeats.
3. **Component table** — where the model lost points (missed must-find, bad timeline, etc.).
4. **Cost / time** — wall seconds, time to first correct finding, tokens, estimated USD.

## Structured triage report fields

Reports may include optional fields the grader prefers:

- On each top finding: `artifact_type`, `artifact_path`, `timestamp`, `attack_technique_id`
- On the report: `root_cause`, `patient_zero`, `ordered_timeline`

Older free-text-only reports still validate; they just score worse on artifact matching until those fields are filled.

## LLM judge

An optional LLM-as-judge hook exists (`processor.benchmark.llm_judge`) and is **off by default**. Deterministic grading is the MVP path.
