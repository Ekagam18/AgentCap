#!/usr/bin/env bash
# Create the kind cluster. CNI=calico uses Calico instead of kindnet for NetworkPolicy.
set -euo pipefail
cd "$(dirname "$0")/.."
NAME=${KIND_CLUSTER:-agentcap}
CNI=${CNI:-kindnet}
if kind get clusters | grep -qx "$NAME"; then
  echo "kind cluster $NAME already exists"; exit 0
fi
if [ "$CNI" = calico ]; then
  kind create cluster --name "$NAME" --config deploy/kind/kind-config-calico.yaml
  kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.29.1/manifests/calico.yaml
  kubectl -n kube-system rollout status ds/calico-node --timeout=300s
else
  kind create cluster --name "$NAME" --config deploy/kind/kind-config.yaml
fi
kubectl cluster-info --context "kind-$NAME"
