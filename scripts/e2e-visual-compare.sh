#!/usr/bin/env bash
# Compare e2e visual screenshots against a baseline directory (usually main).
# Informational only — always exits 0 after writing a report + diff images.
set -euo pipefail

CURRENT="${1:-frontend/findevilanalyzer/test-results/visual}"
BASELINE="${2:-frontend/findevilanalyzer/test-results/visual-baseline}"
OUT="${3:-frontend/findevilanalyzer/test-results/visual-diff}"

mkdir -p "$OUT"
REPORT="$OUT/report.md"
echo "# Visual comparison (informational)" > "$REPORT"
echo >> "$REPORT"
echo "Current: \`$CURRENT\`" >> "$REPORT"
echo "Baseline: \`$BASELINE\`" >> "$REPORT"
echo >> "$REPORT"

if [[ ! -d "$BASELINE" ]]; then
  echo "No baseline at $BASELINE — copying current shots as baseline placeholders." >> "$REPORT"
  mkdir -p "$BASELINE"
  cp -n "$CURRENT"/*.png "$BASELINE"/ 2>/dev/null || true
  echo "status: baseline-seeded" >> "$REPORT"
  exit 0
fi

if ! command -v compare >/dev/null 2>&1 && ! command -v magick >/dev/null 2>&1; then
  echo "ImageMagick not installed; listing file pairs only." >> "$REPORT"
fi

echo "| Page | Status |" >> "$REPORT"
echo "|---|---|" >> "$REPORT"

shopt -s nullglob
for img in "$CURRENT"/*.png; do
  name="$(basename "$img")"
  base="$BASELINE/$name"
  if [[ ! -f "$base" ]]; then
    echo "| $name | missing in baseline |" >> "$REPORT"
    continue
  fi
  if command -v compare >/dev/null 2>&1; then
    # AE metric; ignore failure exit from compare when pixels differ
    set +e
    compare -metric AE "$base" "$img" "$OUT/diff-$name" 2>"$OUT/metric-$name.txt"
    set -e
    metric="$(tr -d ' ' <"$OUT/metric-$name.txt" || echo unknown)"
    if [[ "$metric" == "0" ]]; then
      echo "| $name | identical |" >> "$REPORT"
      rm -f "$OUT/diff-$name"
    else
      echo "| $name | differs (AE=$metric) |" >> "$REPORT"
    fi
  else
    echo "| $name | pair present (no ImageMagick) |" >> "$REPORT"
  fi
done

echo >> "$REPORT"
echo "Not a merge blocker." >> "$REPORT"
echo "Wrote $REPORT"
exit 0
