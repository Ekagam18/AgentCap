#!/usr/bin/env bash
# Build all images and (for kind) side-load them into the cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
TAG=${TAG:-dev}
for c in broker gateway agent enforcer; do
  docker build -f "deploy/docker/$c.Dockerfile" -t "agentcap/$c:$TAG" .
done
if [ "${LOAD_KIND:-1}" = 1 ] && command -v kind >/dev/null; then
  for c in broker gateway agent enforcer; do
    kind load docker-image "agentcap/$c:$TAG" --name "${KIND_CLUSTER:-agentcap}"
  done
fi
