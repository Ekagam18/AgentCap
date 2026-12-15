# Switch the agent's planner to an LLM (any supported provider, auto-detected).
# Source it in the agent terminal AFTER scripts/agent_env.sh:
#   source scripts/use_llm.sh
# Where the settings come from (first found wins):
#   1. a provider key already in the environment or in .env (OPENAI_API_KEY, ANTHROPIC_API_KEY,
#      OPENROUTER_API_KEY, GEMINI_API_KEY, GROQ_API_KEY, ... see docs/llm-providers.md)
#   2. deploy/.secrets/llm.env (LLM_BASE_URL=..., LLM_MODEL=..., LLM_MODE=json|tools)
#      + deploy/.secrets/llm-api-key (one line, chmod 600): any OpenAI-compatible URL
#   3. otherwise you are asked for a base URL, model and key.
_llm_root="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"
eval "$(python3 "$_llm_root/scripts/load_env.py" "$_llm_root/.env")"
[ -f "$_llm_root/deploy/.secrets/llm.env" ] && . "$_llm_root/deploy/.secrets/llm.env"
if [ -z "${LLM_API_KEY:-}" ] && [ -s "$_llm_root/deploy/.secrets/llm-api-key" ]; then
  LLM_API_KEY="$(tr -d ' \r\n' < "$_llm_root/deploy/.secrets/llm-api-key")"
fi
if [ -n "${LLM_BASE_URL:-}" ]; then
  export AGENTCAP_LLM_BASE_URL="$LLM_BASE_URL" AGENTCAP_LLM_API_KEY="${LLM_API_KEY:-}"
  [ -n "${LLM_MODEL:-}" ] && export AGENT_LLM_MODEL="$LLM_MODEL"
elif ! python3 -c "from shared.llm import detect_config; import sys; sys.exit(0 if detect_config(probe_local=True) else 1)" \
      2>/dev/null; then
  read -r -p "LLM base URL (OpenAI-compatible, ends in /v1): " LLM_BASE_URL
  read -r -p "Model name (empty = choose automatically): " LLM_MODEL
  read -r -s -p "API key (hidden, empty for local servers): " LLM_API_KEY; echo
  export AGENTCAP_LLM_BASE_URL="$LLM_BASE_URL" AGENTCAP_LLM_API_KEY="$LLM_API_KEY"
  [ -n "$LLM_MODEL" ] && export AGENT_LLM_MODEL="$LLM_MODEL"
fi
export AGENT_PLANNER=llm
export AGENT_LLM_MODE="${AGENT_LLM_MODE:-${LLM_MODE:-tools}}"   # json for models without function calling
export AGENT_LLM_TIMEOUT="${AGENT_LLM_TIMEOUT:-180}"
(cd "$_llm_root" && python3 -m agent llm-check | sed -n '/\[planner\]/,/selected/p')
echo "Planner: LLM ($AGENT_LLM_MODE mode). AgentCap still checks every action. Test it: python -m agent llm-check --live"
echo "Back to the offline planner:  unset AGENT_PLANNER"
