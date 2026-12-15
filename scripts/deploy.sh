#!/usr/bin/env bash
# Create secrets/config from deploy/.secrets and apply an overlay (kind | eks).
#   OVERLAY=kind ./scripts/deploy.sh
#   OVERLAY=kind USE_REAL_AWS=1 AWS_ROLE_ARN=... ./scripts/deploy.sh   # kind + real AWS
#   OVERLAY=eks AWS_ROLE_ARN=... AWS_DEFAULT_REGION=... ./scripts/deploy.sh
set -euo pipefail
cd "$(dirname "$0")/.."
OVERLAY=${OVERLAY:-kind}
S=deploy/.secrets
SYS=agentcap-system
AG=agentcap-agents
apply() { kubectl apply -f -; }

python3 scripts/gen_secrets.py
kubectl apply -f deploy/k8s/base/namespaces.yaml

kubectl -n $SYS create secret generic agentcap-admin --from-file=admin-api-key=$S/admin-api-key \
  --from-file=user-api-key=$S/user-api-key --dry-run=client -o yaml | apply
kubectl -n $SYS create secret generic agentcap-internal --from-file=gateway-shared-secret=$S/gateway-shared-secret --dry-run=client -o yaml | apply
kubectl -n $SYS create secret generic agentcap-redis --from-file=password=$S/redis-password --dry-run=client -o yaml | apply
kubectl -n $SYS create secret generic agentcap-agent-keyring --from-file=agent-keyring.json=$S/agent-keyring.json --dry-run=client -o yaml | apply
kubectl -n $SYS create secret generic agentcap-lease-signing \
  --from-file=signing.pem=$S/lease-signing.pem --from-file=signing.pub.pem=$S/lease-signing.pub.pem \
  --dry-run=client -o yaml | apply
kubectl -n $SYS create secret tls agentcap-gateway-tls --cert=$S/gateway.crt --key=$S/gateway.key --dry-run=client -o yaml | apply
kubectl -n $AG create secret generic agentcap-agent-key --from-file=api-key=$S/agent-agent-1.key --dry-run=client -o yaml | apply
kubectl -n $AG create configmap agentcap-ca --from-file=ca.crt=$S/ca.crt --dry-run=client -o yaml | apply
kubectl -n $SYS create configmap agentcap-opa-policy --from-file=agentcap.rego=policy/rego/agentcap.rego --dry-run=client -o yaml | apply

REGION=${AWS_DEFAULT_REGION:-us-east-1}
if [ "$OVERLAY" = kind ] && [ "${USE_REAL_AWS:-0}" != 1 ]; then
  ROLE=${AWS_ROLE_ARN:-arn:aws:iam::123456789012:role/agentcap-executor}
  kubectl -n $SYS create configmap agentcap-aws --from-literal=AWS_ROLE_ARN="$ROLE" \
    --from-literal=AWS_DEFAULT_REGION="$REGION" \
    --from-literal=AWS_ENDPOINT_URL=http://fake-aws.agentcap-system.svc:5000 --dry-run=client -o yaml | apply
  kubectl -n $SYS create secret generic agentcap-broker-aws --from-literal=AWS_ACCESS_KEY_ID=fake \
    --from-literal=AWS_SECRET_ACCESS_KEY=fake --dry-run=client -o yaml | apply
else
  : "${AWS_ROLE_ARN:?set AWS_ROLE_ARN to the executor role (see docs/aws-sts-setup.md)}"
  kubectl -n $SYS create configmap agentcap-aws --from-literal=AWS_ROLE_ARN="$AWS_ROLE_ARN" \
    --from-literal=AWS_DEFAULT_REGION="$REGION" --dry-run=client -o yaml | apply
  if [ "$OVERLAY" = kind ]; then
    # kind has no Pod Identity: give the broker (and only the broker) base credentials.
    : "${AWS_ACCESS_KEY_ID:?export the broker base IAM user keys}"
    kubectl -n $SYS create secret generic agentcap-broker-aws --from-literal=AWS_ACCESS_KEY_ID="$AWS_ACCESS_KEY_ID" \
      --from-literal=AWS_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY" --dry-run=client -o yaml | apply
  fi
fi

kubectl apply -k "deploy/k8s/overlays/$OVERLAY"
kubectl -n $SYS rollout status deploy/agentcap-redis --timeout=180s
kubectl -n $SYS rollout status deploy/agentcap-broker --timeout=300s
kubectl -n $SYS rollout status deploy/agentcap-gateway --timeout=300s
kubectl -n $AG rollout status deploy/agent-runner --timeout=180s
kubectl -n agentcap-node rollout status ds/agentcap-enforcer --timeout=300s || \
  echo "WARN: enforcer not ready (see docs/enforcer.md); NetworkPolicy still applies"
if [ "$OVERLAY" = kind ]; then
  kubectl -n $SYS wait --for=condition=complete job/agentcap-seed --timeout=300s || true
fi
echo "AgentCap deployed ($OVERLAY)."
