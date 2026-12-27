#!/usr/bin/env bash
# Scan only the files that changed since a commit. Exit 0 = clean, 1 = problems found.
# Usage: check_pr.sh <repo-folder> <base-commit> <results-folder>
set -euo pipefail
guardian="$(cd "$(dirname "$0")/.." && pwd)"
repo="$1"; base="$2"; results="$(realpath -m "$3")"

files="$(mktemp -d)"
cd "$repo"
git diff --name-only -z --diff-filter=ACMR "$base...HEAD" | xargs -0 -r cp --parents --no-dereference -t "$files" --

code=0
python "$guardian/guardian.py" "$files" --strict --ignore-file="$guardian/.guardianignore" --out="$results" || code=$?
if [[ -f "$results/report.md" && -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat "$results/report.md" >> "$GITHUB_STEP_SUMMARY"
fi
if [[ "$code" -eq 2 ]]; then
  echo "None of the changed files are of a kind the Guardian checks."
  code=0
fi
exit "$code"
