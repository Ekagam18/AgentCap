#!/usr/bin/env bash
# Run gateway (TLS, :8443) + broker (:8000, or :81xx if 8000 is taken) + OPA (optional) on this machine with
# dev secrets and a local moto server, then print the agent env to use.
#   ./scripts/local_up.sh            # Ctrl-C stops everything
set -euo pipefail
cd "$(dirname "$0")/.."
# Optional settings from .env (LLM provider keys, RISK_* options). Only that safe subset
# is read, so keys and secrets always come from deploy/.secrets/.
eval "$(python3 scripts/load_env.py)"
python3 scripts/gen_secrets.py >/dev/null
S=deploy/.secrets
export ALLOWED_S3_BUCKET=agentcap-demo ALLOWED_S3_PREFIX=reports/ SENSITIVE_S3_PREFIXES=reports/confidential/
export ADMIN_API_KEY=$(cat $S/admin-api-key) GATEWAY_SHARED_SECRET=$(cat $S/gateway-shared-secret)
export USER_API_KEY=$(cat $S/user-api-key) RISK_ENGINE=${RISK_ENGINE:-enforce}
# Demo-friendly rate limit (production default is 60/min, burst 20).
export RATE_LIMIT_PER_MINUTE=${RATE_LIMIT_PER_MINUTE:-300} RATE_LIMIT_BURST=${RATE_LIMIT_BURST:-100}
export AGENT_KEYS_FILE=$S/agent-keyring.json LEASE_SIGNING_KEY_FILE=$S/lease-signing.pem
export LEASE_PUBLIC_KEY_FILE=$S/lease-signing.pub.pem WORKLOAD_IDENTITY_MODE=dev
export WORKLOAD_DEV_SECRET=$(cat $S/workload-dev-secret) BROKER_REQUIRE_GATEWAY=true LEASE_REQUIRE_SIGNED=true
export DATABASE_PATH=${DATABASE_PATH:-/tmp/agentcap-local.db} AUDIT_EXPORT_DIR=/tmp/agentcap-audit
export AWS_ROLE_ARN=${AWS_ROLE_ARN:-arn:aws:iam::123456789012:role/agentcap-executor}
export AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-us-east-1}
export NO_PROXY=127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY} no_proxy=127.0.0.1,localhost${no_proxy:+,$no_proxy}
port_busy() { python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.3); sys.exit(0 if s.connect_ex(('127.0.0.1',int(sys.argv[1])))==0 else 1)" "$1"; }
# Broker port: 8000 unless taken by another app (e.g. an MCP server); then the first free one from 8100.
if [ -z "${BROKER_PORT:-}" ]; then
  BROKER_PORT=8000
  if port_busy 8000; then
    for p in $(seq 8100 8199); do port_busy $p || { BROKER_PORT=$p; break; }; done
    echo "NOTE: port 8000 is used by another program; broker will use port $BROKER_PORT instead." >&2
  fi
fi
export BROKER_PORT
echo "$BROKER_PORT" > /tmp/agentcap-broker-port
for p in 8443 5000; do
  if port_busy $p; then
    echo "ERROR: port $p is already in use (old AgentCap run?). Run:" >&2
    echo '  pkill -f moto.server; pkill -f "python -m broker"; pkill -f "python -m gateway"; pkill -f "opa run"' >&2
    echo "  (check with: ss -ltnp | grep :$p)" >&2
    exit 1
  fi
done
BURL=http://127.0.0.1:$BROKER_PORT
pids=()
trap 'kill ${pids[@]} 2>/dev/null || true' EXIT
if [ "${USE_REAL_AWS:-0}" != 1 ]; then
  export AWS_ENDPOINT_URL=http://127.0.0.1:5000 AWS_ACCESS_KEY_ID=fake AWS_SECRET_ACCESS_KEY=fake
  python -m moto.server -p 5000 >/tmp/agentcap-moto.log 2>&1 & pids+=($!)
  for _ in $(seq 1 40); do port_busy 5000 && break; sleep 0.5; done
  python scripts/seed_demo_bucket.py
fi
if command -v opa >/dev/null; then
  opa run --server --addr=127.0.0.1:8181 policy/rego/agentcap.rego >/tmp/agentcap-opa.log 2>&1 & pids+=($!)
  export OPA_URL=http://127.0.0.1:8181
fi
PORT=$BROKER_PORT python -m broker & pids+=($!)
for _ in $(seq 1 30); do curl -sf $BURL/health >/dev/null 2>&1 && break; sleep 0.5; done
# The gateway never sees AWS credentials.
env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN -u AWS_ENDPOINT_URL \
  BROKER_URL=$BURL TLS_CERT_FILE=$S/gateway.crt TLS_KEY_FILE=$S/gateway.key PORT=8443 \
  python -m gateway & pids+=($!)
sleep 2
cat <<MSG

AgentCap is running. In another shell (no AWS variables set!):

  export AGENTCAP_URL=https://127.0.0.1:8443 AGENTCAP_API_PREFIX=v1/ AGENTCAP_CA_BUNDLE=$S/ca.crt
  export AGENT_DEFAULT_BUCKET=$ALLOWED_S3_BUCKET AGENT_DEFAULT_PREFIX=reports/
  export AGENT_API_KEY=\$(cat $S/agent-agent-1.key)
  export WORKLOAD_DEV_SECRET=\$(cat $S/workload-dev-secret)
  export AGENT_WORKLOAD_TOKEN=\$(python scripts/issue_workload_token.py)
  # user side of the AI Risk Engine (registers the task; in production the chat app holds this key)
  export AGENTCAP_INTENT_URL=$BURL AGENTCAP_USER_KEY=\$(cat $S/user-api-key) AGENT_ID=agent-1
  python -m agent ask "Get q3-report.pdf from S3"
  python -m agent demo-injection
  python -m agent demo-ai            # policy alone vs with AI, live

AI Risk Engine mode: RISK_ENGINE=$RISK_ENGINE (restart with RISK_ENGINE=off or shadow to compare)

Admin: curl -s -H "X-Admin-Key: \$(cat $S/admin-api-key)" $BURL/approvals

LIVE DASHBOARD (open in your browser):
  $BURL/dashboard#key=$ADMIN_API_KEY
MSG
if [ "${OPEN_DASHBOARD:-1}" = 1 ] && command -v xdg-open >/dev/null && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
  xdg-open "$BURL/dashboard#key=$ADMIN_API_KEY" >/dev/null 2>&1 || true
fi
wait
