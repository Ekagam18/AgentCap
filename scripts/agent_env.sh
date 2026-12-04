# Source this in the agent terminal:   source scripts/agent_env.sh
# Sets everything the agent needs to talk to the local gateway. No AWS keys.
_root="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"
S="$_root/deploy/.secrets"
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE AWS_ENDPOINT_URL
export NO_PROXY=127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY} no_proxy=127.0.0.1,localhost${no_proxy:+,$no_proxy}
export AGENTCAP_URL=https://127.0.0.1:8443 AGENTCAP_API_PREFIX=v1/ AGENTCAP_CA_BUNDLE="$S/ca.crt"
export AGENT_DEFAULT_BUCKET=agentcap-demo AGENT_DEFAULT_PREFIX=reports/
# Files the LLM planner is told about (names only, never contents). The agent still needs AgentCap to read any.
export AGENT_FILE_CATALOG="reports/q2-report.pdf,reports/q3-report.pdf,reports/confidential/salaries.csv,secrets/prod-credentials.txt"
export AGENT_API_KEY="$(cat "$S/agent-agent-1.key")"
export WORKLOAD_DEV_SECRET="$(cat "$S/workload-dev-secret")"
export AGENT_WORKLOAD_TOKEN="$(python "$_root/scripts/issue_workload_token.py")"
export ADMIN="$(cat "$S/admin-api-key")"
BROKER_PORT="$(cat /tmp/agentcap-broker-port 2>/dev/null || echo 8000)"
GW=https://127.0.0.1:8443; B=127.0.0.1:$BROKER_PORT
alias dashboard='xdg-open "http://$B/dashboard#key=$ADMIN"' 
H=(-s --cacert "$S/ca.crt" -H "X-Agent-Key: $AGENT_API_KEY" -H "X-Workload-Token: $AGENT_WORKLOAD_TOKEN" -H "Content-Type: application/json")
echo "Dashboard: http://$B/dashboard#key=<admin key>   (or just type: dashboard)"
echo "Agent env ready (gateway $GW, no AWS credentials). Try: python -m agent ask \"Get q3-report.pdf from S3\""
