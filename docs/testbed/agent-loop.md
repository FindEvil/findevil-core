# Agent loop: cluster → synthetic repro → fix → confirm

This is the feedback loop for parser failures found by the local testbed (#320). **Never copy bytes from the private corpus into git, issues, or chat.**

## Steps

1. **Read a cluster** from the latest run's `testbed-scorecard.md` / `testbed-results.json`  
   (under `testbed-results/latest/` after a normal `./scripts/testbed`, or a dated folder under  
   `testbed-results/runs/`). Example description (content-free):  
   `prefetch2es parse: exception=ValueError / invalid header`

2. **Generate a synthetic reproducer from the description only.**  
   - Tiny crafted bytes or a minimal structured file that triggers the same *class* of failure.  
   - Placeholders only (`contoso`, `WS-01`, `alice`).  
   - Save under `tests/fixtures/synthetic/<parser>/` (create the folder if needed).

3. **Open a GitHub issue** using the template  
   [`.github/ISSUE_TEMPLATE/parser-testbed-failure.md`](../../.github/ISSUE_TEMPLATE/parser-testbed-failure.md).  
   Paste the cluster id, parser, error class, and structural signature. Do **not** attach evidence or paths.

4. **Fix in a PR** that:
   - Adds the synthetic fixture as a regression test.
   - Fixes the parser (or routing) so the synthetic case moves to the expected status.
   - Passes `./scripts/verify.sh`.

5. **Confirm locally** on the MacBook with the private library:

```bash
export TESTBED_CORPUS="$HOME/Documents/fe-artifact-library"
./scripts/testbed
```

Check that the cluster’s file count dropped (or the scorecard row improved) without needing to name any real files. Compare via `testbed-results/latest/testbed-scorecard.md` or the run folder path printed when the script exits.

## Rules for agents

- Cluster description → synthetic bytes. **No** corpus copies.
- Output and issue text stay inside the content-free vocabulary (hashes, statuses, structural notes).
- Regression fixtures live under `tests/fixtures/synthetic/`, never under a client-named folder.
