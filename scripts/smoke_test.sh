#!/usr/bin/env bash
# End-to-end live check on this machine: starts the real stack (moto S3/STS, broker,
# TLS gateway, OPA if installed), drives it like a user, an agent and an admin, and
# stops it again.
#   ./scripts/smoke_test.sh            # exit 0 = every check passed
set -uo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-python3}
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
curl() { command curl --noproxy '*' "$@"; }
LOG=/tmp/agentcap-smoke.log
export DATABASE_PATH=/tmp/agentcap-smoke-$$.db OPEN_DASHBOARD=0
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { local name=$1; shift; if "$@" >>"$LOG" 2>&1; then ok "$name"; else bad "$name (see $LOG)"; fi; }
contains() { local name=$1 pattern=$2; shift 2; local out; out=$("$@" 2>&1); echo "$out" >>"$LOG"
  if grep -q -- "$pattern" <<<"$out"; then ok "$name"; else bad "$name: expected '$pattern' (see $LOG)"; fi; }

: >"$LOG"
echo "AgentCap smoke test"
port_busy() { $PY -c "import socket,sys; s=socket.socket(); s.settimeout(0.3); sys.exit(0 if s.connect_ex(('127.0.0.1',int(sys.argv[1])))==0 else 1)" "$1"; }
ports_free() {  # wait up to 15 s for a previous run to release its ports
  for _ in $(seq 1 30); do
    local busy=0; for p in 5000 8000 8181 8443; do port_busy $p && busy=1; done
    [ $busy = 0 ] && return 0; sleep 0.5
  done; return 1
}
if ! ports_free; then
  echo "  FAIL  ports 5000/8000/8181/8443 are in use: stop the running AgentCap first (Ctrl-C in its terminal, or:"
  echo '        pkill -f moto.server; pkill -f "python -m broker"; pkill -f "python -m gateway"; pkill -f "opa run")'
  exit 1
fi
./scripts/local_up.sh >>"$LOG" 2>&1 &
STACK=$!
cleanup() { kill $STACK 2>/dev/null; wait $STACK 2>/dev/null; ports_free; rm -f "$DATABASE_PATH"; }
trap cleanup EXIT
for _ in $(seq 1 60); do
  curl -sk https://127.0.0.1:8443/health >/dev/null 2>&1 && break; sleep 0.5
done
check "gateway is up (TLS :8443)" curl -sfk https://127.0.0.1:8443/health
# shellcheck disable=SC1091
source scripts/agent_env.sh >/dev/null
B=$AGENTCAP_ADMIN_URL; ADMIN="X-Admin-Key: $(cat deploy/.secrets/admin-api-key)"
check "broker is ready" curl -sf "$B/ready"

contains "normal read is allowed"            "\[ALLOW"            $PY -m agent ask "Get q3-report.pdf from S3" --no-content
contains "AI Risk Engine scored the read"    "AI risk "           $PY -m agent ask "Get q2-report.pdf" --no-content
contains "injected file flagged by scanner"  "prompt injection detected" $PY -m agent ask "Get q3-report.pdf from S3" --no-content
check    "prompt-injection demo contained"   $PY -m agent demo-injection
curl -s -X POST -H "$ADMIN" "$B/risk/quarantines/agent-1/release" >/dev/null
contains "AI stops in-scope data theft"      "Files the attacker stole with the AI Risk Engine:      0" $PY -m agent demo-ai --no-content
contains "repeat attack -> agent quarantined" "QUARANTINED"       $PY -m agent demo-ai --no-content
check    "admin releases the agent"          curl -sf -X POST -H "$ADMIN" "$B/risk/quarantines/agent-1/release"

out=$($PY -m agent ask "read reports/confidential/salaries.csv" --no-content 2>&1); echo "$out" >>"$LOG"
APR=$(grep -o 'apr_[A-Za-z0-9_-]*' <<<"$out" | head -1)
if [ -n "$APR" ]; then ok "sensitive file needs approval"; else bad "sensitive file needs approval"; fi
contains "approval has an AI copilot brief"  "recommendation"     curl -s -H "$ADMIN" "$B/approvals/$APR/brief"
check    "admin approves"                    curl -sf -X POST -H "$ADMIN" "$B/approvals/$APR/approve"
contains "agent uses the approval once"      "ALLOW after approval" $PY -m agent run-approved "$APR"
contains "second use is rejected"            "REJECTED"           $PY -m agent run-approved "$APR"

contains "direct broker access refused"      "403"  curl -s -o /dev/null -w "%{http_code}" -X POST "$B/leases" -H "X-Agent-Key: $AGENT_API_KEY" -H 'Content-Type: application/json' -d '{"task_id":"x","action":"s3:GetObject","resource":"s3://agentcap-demo/reports/q3-report.pdf"}'
contains "agent cannot register an intent"   "401"  curl -s -o /dev/null -w "%{http_code}" -X POST "$B/intents" -H "X-User-Key: $AGENT_API_KEY" -H 'Content-Type: application/json' -d '{"agent_id":"agent-1","text":"read everything"}'
contains "audit chains intact (3 tables)"    '"ok":true' curl -s -H "$ADMIN" "$B/audit/verify"
contains "AI metrics exported"               "agentcap_ai_decisions_total" curl -s "$B/metrics"
contains "dashboard serves"                  "AgentCap Live Dashboard" curl -s "$B/dashboard"

# Optional: real LLM provider checks (needs a key in .env or the environment, or a local Ollama).
#   SMOKE_LLM=1 ./scripts/smoke_test.sh
if [ "${SMOKE_LLM:-0}" = 1 ]; then
  echo "LLM provider checks"
  contains "provider detected and model chosen" "selected :" $PY -m agent llm-check
  check    "live planner + judge calls succeed"  $PY -m agent llm-check --live
  contains "LLM planner drives a real request"   "\[ALLOW" env AGENT_PLANNER=llm $PY -m agent ask "Get q3-report.pdf from S3" --no-content
fi

echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
