# Use any OpenAI-compatible chat API as the agent's LLM planner.
# Source it in the agent terminal AFTER scripts/agent_env.sh:
#   source scripts/use_llm.sh
# Settings (first found wins), all kept out of git under deploy/.secrets/:
#   deploy/.secrets/llm.env      LLM_BASE_URL=..., LLM_MODEL=..., LLM_MODE=json|tools
#   deploy/.secrets/llm-api-key  one line: the API key (chmod 600)
#   or export LLM_API_KEY / LLM_BASE_URL / LLM_MODEL yourself; otherwise you are prompted.
_llm_root="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"
[ -f "$_llm_root/deploy/.secrets/llm.env" ] && . "$_llm_root/deploy/.secrets/llm.env"
if [ -z "${LLM_API_KEY:-}" ] && [ -s "$_llm_root/deploy/.secrets/llm-api-key" ]; then
  LLM_API_KEY="$(tr -d ' \r\n' < "$_llm_root/deploy/.secrets/llm-api-key")"
fi
[ -z "${LLM_BASE_URL:-}" ] && read -r -p "LLM base URL (OpenAI-compatible, ends in /v1): " LLM_BASE_URL
[ -z "${LLM_MODEL:-}" ] && read -r -p "Model name: " LLM_MODEL
[ -z "${LLM_API_KEY:-}" ] && { read -r -s -p "API key (hidden): " LLM_API_KEY; echo; }
export AGENT_PLANNER=llm
export OPENAI_BASE_URL="$LLM_BASE_URL"
export OPENAI_API_KEY="$LLM_API_KEY"
export AGENT_LLM_MODEL="$LLM_MODEL"
export AGENT_LLM_MODE="${LLM_MODE:-json}"       # json = model answers in JSON (APIs without function calling)
export AGENT_LLM_TIMEOUT="${AGENT_LLM_TIMEOUT:-180}"
code=$(curl -s -o /dev/null -w "%{http_code}" -m 20 -H "Authorization: Bearer $LLM_API_KEY" "$OPENAI_BASE_URL/models")
if [ "$code" = 200 ]; then
  echo "LLM key OK. Planner: LLM ($AGENT_LLM_MODEL, $AGENT_LLM_MODE mode). AgentCap still checks every action."
else
  echo "LLM check returned HTTP $code (401 = wrong key, 000 = no internet). Planner set anyway." >&2
fi
echo "Back to the offline planner:  unset AGENT_PLANNER"
