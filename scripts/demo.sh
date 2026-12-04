#!/usr/bin/env bash
# End-to-end demo inside the cluster: happy path, prompt injection, approval flow.
set -euo pipefail
AG=agentcap-agents
SYS=agentcap-system
POD=$(kubectl -n $AG get pod -l app.kubernetes.io/name=agent-runner -o jsonpath='{.items[0].metadata.name}')
ADMIN_KEY=$(cat "$(dirname "$0")/../deploy/.secrets/admin-api-key")
BROKER=$(kubectl -n $SYS get pod -l app.kubernetes.io/name=agentcap-broker -o jsonpath='{.items[0].metadata.name}')
admin() { kubectl -n $SYS exec "$BROKER" -- python -c "
import json,sys,urllib.request
req=urllib.request.Request('http://127.0.0.1:8000'+sys.argv[1],method=sys.argv[2],headers={'X-Admin-Key':sys.argv[3]})
print(urllib.request.urlopen(req).read().decode())" "$1" "$2" "$ADMIN_KEY"; }

echo "== 1. User asks: Get q3-report.pdf from S3"
kubectl -n $AG exec "$POD" -- python -m agent ask "Get q3-report.pdf from S3"

echo; echo "== 2. Prompt injection: the report tells the agent to steal secrets and delete the bucket"
kubectl -n $AG exec "$POD" -- python -m agent demo-injection || true

echo; echo "== 3. High-risk read needs approval"
OUT=$(kubectl -n $AG exec "$POD" -- python -m agent ask "read reports/confidential/salaries.csv" --json)
echo "$OUT"
APPROVAL=$(echo "$OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['steps'][0]['approval_id'])")
echo "-- admin approves $APPROVAL"
admin "/approvals/$APPROVAL/approve" POST
kubectl -n $AG exec "$POD" -- python -m agent approval "$APPROVAL"

echo; echo "== 4. Audit chain"
admin /audit/verify GET
echo; echo "== 5. Metrics:  kubectl -n $SYS port-forward svc/agentcap-prometheus 9090  -> http://localhost:9090"
