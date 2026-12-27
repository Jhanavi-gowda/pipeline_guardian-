#!/usr/bin/env bash
# Build the images and start the Guardian on the Kubernetes cluster kubectl points at.
# Usage: ./scripts/k8s-up.sh
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=2.3.0
IMAGES=("pipeline-guardian:$VERSION" "pipeline-guardian-web:$VERSION")

context="$(kubectl config current-context)"
echo "Cluster: $context"

docker build -t "${IMAGES[0]}" -f Dockerfile .
docker build -t "${IMAGES[1]}" -f Dockerfile.web .

# kind and minikube cannot see images on your laptop, so copy them in.
case "$context" in
  kind-*)   kind load docker-image "${IMAGES[@]}" --name "${context#kind-}" ;;
  minikube) for image in "${IMAGES[@]}"; do minikube image load "$image"; done ;;
esac

kubectl apply -f k8s/00-namespace.yaml

# Random passwords the Watcher, the GitHub agent and the Runtime agent use to talk to the Manager. Made once, then kept.
for secret in guardian-internal guardian-github-door guardian-runtime-door; do
  if ! kubectl -n guardian get secret "$secret" >/dev/null 2>&1; then
    token="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    kubectl -n guardian create secret generic "$secret" --from-literal=token="$token"
  fi
done

# Put the AI key in a Secret if there is a .env file. The key is never printed.
if [[ -f .env ]]; then
  kubectl -n guardian create secret generic guardian-ai --from-env-file=.env \
    --dry-run=client -o yaml | kubectl apply -f -
else
  echo "No .env file: running in practice mode (no AI calls)."
fi

# Restart so the pods pick up a rebuilt image or a changed key.
kubectl apply -f k8s/
kubectl -n guardian rollout restart deployment
for name in guardian-manager guardian-watcher guardian-github guardian-runtime guardian-web; do
  kubectl -n guardian rollout status "deployment/$name" --timeout=180s
done

echo
echo "Ready. Open the dashboard with:"
echo "  kubectl -n guardian port-forward service/guardian-web 8000:80"
echo "then visit http://localhost:8000"
echo "The first time, get the setup code with:"
echo "  kubectl -n guardian logs deployment/guardian-manager"
