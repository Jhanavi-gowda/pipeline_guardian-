#!/usr/bin/env bash
# Scan a public GitHub repo as a Kubernetes Job, print the result, and exit 0 (APPROVE) or 1 (BLOCK).
# Usage: ./scripts/k8s-scan.sh [repo-url] [branch] [folder]
set -euo pipefail
cd "$(dirname "$0")/.."

repo="${1:-https://github.com/Jhanavi-gowda/pipeline_guardian-}"
ref="${2:-main}"
dir="${3:-.}"

# These values go into a YAML file, so allow only safe characters.
[[ "$repo" =~ ^https://[A-Za-z0-9./_-]+$ ]]                || { echo "Bad repo address: $repo" >&2; exit 2; }
[[ "$ref" =~ ^[A-Za-z0-9][A-Za-z0-9./_-]*$ ]]              || { echo "Bad branch: $ref" >&2; exit 2; }
[[ "$dir" =~ ^[A-Za-z0-9./_-]+$ && "$dir" != *..* ]]       || { echo "Bad folder: $dir" >&2; exit 2; }

job="$(sed -e "s|value: \"https://github.com/.*\"|value: \"$repo\"|" \
           -e "s|value: \"main\"|value: \"$ref\"|" \
           -e "s|value: \"sample_app\"|value: \"$dir\"|" k8s/jobs/scan-job.yaml |
       kubectl create -f - -o name)"
echo "Started $job"

# Wait until the Job is marked as finished, either way.
state=""
for _ in $(seq 1 460); do
  state="$(kubectl -n guardian get "$job" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type} {end}')"
  [[ "$state" == *Complete* || "$state" == *Failed* ]] && break
  sleep 2
done

kubectl -n guardian logs "$job" -c fetch || true
kubectl -n guardian logs "$job" -c scan || true

if [[ "$state" == *Complete* ]]; then
  echo "RESULT: APPROVE"
  exit 0
fi
echo "RESULT: BLOCK (or the scan could not run: read the log above)"
echo "To see why a pod did not start: kubectl -n guardian describe $job"
exit 1
