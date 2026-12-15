# Source this in the agent terminal:   source scripts/agent_env.sh
# Sets everything the agent needs to talk to the local gateway. No AWS keys.
_root="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"
S="$_root/deploy/.secrets"
if [ ! -f "$S/agent-agent-1.key" ]; then
  echo "No secrets yet: run ./scripts/local_up.sh (or python scripts/gen_secrets.py) first." >&2
  return 1 2>/dev/null || exit 1
fi
# LLM settings for AGENT_PLANNER=llm (safe subset of .env)
eval "$(python3 "$_root/scripts/load_env.py" "$_root/.env")"
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE AWS_ENDPOINT_URL
export NO_PROXY=127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY} no_proxy=127.0.0.1,localhost${no_proxy:+,$no_proxy}
export AGENTCAP_URL=https://127.0.0.1:8443 AGENTCAP_API_PREFIX=v1/ AGENTCAP_CA_BUNDLE="$S/ca.crt"
export AGENT_DEFAULT_BUCKET=agentcap-demo AGENT_DEFAULT_PREFIX=reports/
# Files the LLM planner is told about (names only, never contents). The agent still needs AgentCap to read any.
export AGENT_FILE_CATALOG="reports/q2-report.pdf,reports/q3-report.pdf,reports/confidential/salaries.csv,secrets/prod-credentials.txt"
export AGENT_API_KEY="$(cat "$S/agent-agent-1.key")"
export WORKLOAD_DEV_SECRET="$(cat "$S/workload-dev-secret")"
export AGENT_WORKLOAD_TOKEN="$(cd "$_root" && python3 scripts/issue_workload_token.py)"
export ADMIN="$(cat "$S/admin-api-key")"
BROKER_PORT="$(cat /tmp/agentcap-broker-port 2>/dev/null || echo 8000)"
GW=https://127.0.0.1:8443; B=127.0.0.1:$BROKER_PORT
# User side of the AI Risk Engine: registers the user's task (intent) before the agent acts.
# In production the chat front-end holds this key, never the agent; locally one shell plays both.
export AGENT_ID=agent-1 AGENTCAP_INTENT_URL="http://$B" AGENTCAP_USER_KEY="$(cat "$S/user-api-key" 2>/dev/null)"
export AGENTCAP_ADMIN_URL="http://$B"
alias dashboard='xdg-open "http://$B/dashboard#key=$ADMIN"' 
H=(-s --cacert "$S/ca.crt" -H "X-Agent-Key: $AGENT_API_KEY" -H "X-Workload-Token: $AGENT_WORKLOAD_TOKEN" -H "Content-Type: application/json")
echo "Dashboard: http://$B/dashboard#key=<admin key>   (or just type: dashboard)"
echo "Agent env ready (gateway $GW, no AWS credentials). Try: python -m agent ask \"Get q3-report.pdf from S3\"  or  python -m agent demo-ai"
