#!/usr/bin/env bash
# Remove the Guardian and everything it created from the cluster.
set -euo pipefail
kubectl delete namespace guardian --ignore-not-found
kubectl delete clusterrolebinding,clusterrole guardian-runtime-read-pods --ignore-not-found
