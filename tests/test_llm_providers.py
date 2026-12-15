"""Multi-provider LLM layer: detection, model choice, and each wire format (no network)."""

from __future__ import annotations

import json

import httpx
import pytest

from agent.planner import LLMPlanner, PlannerError, planner_from_env
from risk.intent import LLMIntentJudge, intent_judge_from_env
from shared.llm import LLMClient, LLMConfig, LLMError, choose_model, client_from_env, detect_config, rank_models

# --- detection ---------------------------------------------------------------------------


@pytest.mark.parametrize("env,provider,url", [
    ({"OPENAI_API_KEY": "k"}, "openai", "https://api.openai.com/v1"),
    ({"ANTHROPIC_API_KEY": "k"}, "anthropic", "https://api.anthropic.com/v1"),
    ({"OPENROUTER_API_KEY": "k"}, "openrouter", "https://openrouter.ai/api/v1"),
    ({"GEMINI_API_KEY": "k"}, "gemini", "https://generativelanguage.googleapis.com/v1beta/openai"),
    ({"GOOGLE_API_KEY": "k"}, "gemini", "https://generativelanguage.googleapis.com/v1beta/openai"),
    ({"GROQ_API_KEY": "k"}, "groq", "https://api.groq.com/openai/v1"),
    ({"MISTRAL_API_KEY": "k"}, "mistral", "https://api.mistral.ai/v1"),
    ({"DEEPSEEK_API_KEY": "k"}, "deepseek", "https://api.deepseek.com/v1"),
    ({"XAI_API_KEY": "k"}, "xai", "https://api.x.ai/v1"),
    ({"TOGETHER_API_KEY": "k"}, "together", "https://api.together.xyz/v1"),
    ({"AZURE_OPENAI_API_KEY": "k", "AZURE_OPENAI_ENDPOINT": "https://r.openai.azure.com/"}, "azure",
     "https://r.openai.azure.com"),
    ({"AGENTCAP_LLM_BASE_URL": "http://127.0.0.1:8001/v1"}, "custom", "http://127.0.0.1:8001/v1"),
    ({"AGENTCAP_LLM_PROVIDER": "ollama"}, "ollama", "http://127.0.0.1:11434/v1"),
    ({"OPENAI_API_KEY": "k", "OPENAI_BASE_URL": "http://localhost:4000/v1"}, "openai", "http://localhost:4000/v1"),
])
def test_detect_each_provider(env, provider, url):
    cfg = detect_config(env, probe_local=False)
    assert cfg.provider == provider and cfg.base_url == url


def test_nothing_configured_means_offline():
    assert detect_config({}, probe_local=False) is None
    assert client_from_env({}) is None


def test_explicit_provider_wins_and_role_override():
    env = {"OPENAI_API_KEY": "a", "ANTHROPIC_API_KEY": "b", "AGENTCAP_LLM_PROVIDER": "anthropic",
           "RISK_LLM_PROVIDER": "openai", "RISK_LLM_MODEL": "gpt-4o-mini"}
    assert detect_config(env, "planner").provider == "anthropic"
    judge = detect_config(env, "judge")
    assert judge.provider == "openai" and judge.model == "gpt-4o-mini"


def test_selected_provider_without_key_is_an_error():
    with pytest.raises(LLMError, match="GROQ_API_KEY"):
        detect_config({"AGENTCAP_LLM_PROVIDER": "groq"})
    with pytest.raises(LLMError, match="Unknown LLM provider"):
        detect_config({"AGENTCAP_LLM_PROVIDER": "nope"})


# --- model choice ---------------------------------------------------------------------------

OPENAI_MODELS = ["gpt-4o-mini", "gpt-4o", "gpt-4.1", "gpt-4.1-mini", "gpt-5", "gpt-5-mini", "gpt-5.4", "gpt-5.4-mini",
                 "gpt-5.4-pro", "o3", "text-embedding-3-small", "whisper-1", "dall-e-3", "gpt-4o-2024-08-06"]


def test_rank_picks_newest_strong_model_and_skips_non_chat():
    assert rank_models(OPENAI_MODELS, "planner")[0] == "gpt-5.4"
    assert rank_models(OPENAI_MODELS, "judge")[0] == "gpt-5.4-mini"
    ranked = rank_models(OPENAI_MODELS, "planner")
    assert not {"text-embedding-3-small", "whisper-1", "dall-e-3", "gpt-5.4-pro", "o3"} & set(ranked)


def test_rank_other_vendors():
    assert rank_models(["claude-3-5-haiku-20241022", "claude-sonnet-4-5-20250929", "claude-haiku-4-5-20251001"],
                       "judge")[0] == "claude-haiku-4-5-20251001"
    assert rank_models(["gemini-2.0-flash", "gemini-2.5-flash", "gemini-2.5-pro", "text-embedding-004"],
                       "planner")[0] == "gemini-2.5-pro"
    assert rank_models(["llama3.1:8b", "nomic-embed-text"], "planner") == ["llama3.1:8b"]


def test_openrouter_prefers_tool_capable_models():
    ids = ["openai/gpt-5", "acme/chatty-1"]
    assert rank_models(ids, "planner", tool_capable={"acme/chatty-1"})[0] == "acme/chatty-1"


def _router(routes: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        for (method, suffix), resp in routes.items():
            if request.method == method and request.url.path.endswith(suffix):
                return resp(request) if callable(resp) else resp
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def test_choose_model_lists_provider_models():
    t = _router({("GET", "/models"): httpx.Response(200, json={"data": [{"id": m} for m in OPENAI_MODELS]})})
    cfg, how = choose_model(LLMConfig("openai", "openai", "https://x/v1", "k"), "planner", transport=t)
    assert cfg.model == "gpt-5.4" and how.startswith("auto: best of")


def test_choose_model_falls_back_to_provider_default():
    t = _router({("GET", "/models"): httpx.Response(500)})
    cfg, how = choose_model(LLMConfig("groq", "openai", "https://x/v1", "k"), "judge", transport=t)
    assert cfg.model == "llama-3.3-70b-versatile" and "default" in how


def test_configured_model_is_respected():
    cfg, how = choose_model(LLMConfig("openai", "openai", "https://x/v1", "k", model="my-model"))
    assert cfg.model == "my-model" and how == "configured"


# --- wire formats ---------------------------------------------------------------------------

TOOL_CALL = {"choices": [{"message": {"content": "", "tool_calls": [
    {"function": {"name": "s3_get_object", "arguments": json.dumps({"bucket": "agentcap-demo",
                                                                    "key": "reports/q3-report.pdf"})}}]}}]}


def test_openai_compatible_tool_calls_and_auth_header():
    seen = {}

    def chat(request):
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json=TOOL_CALL)
    t = _router({("POST", "/chat/completions"): chat})
    client = LLMClient(LLMConfig("openrouter", "openai", "https://or/api/v1", "sk-x", "openai/gpt-5",
                                 headers={"X-Title": "AgentCap"}), transport=t)
    plan = LLMPlanner(client=client, default_bucket="agentcap-demo").plan("get q3")
    assert [a.resource for a in plan] == ["s3://agentcap-demo/reports/q3-report.pdf"]
    assert seen["auth"] == "Bearer sk-x" and seen["body"]["tools"]


def test_temperature_retry_for_reasoning_models():
    calls = []

    def chat(request):
        body = json.loads(request.content)
        calls.append("temperature" in body)
        if "temperature" in body:
            return httpx.Response(400, text='{"error":"Unsupported value: temperature"}')
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
    t = _router({("POST", "/chat/completions"): chat})
    reply = LLMClient(LLMConfig("openai", "openai", "https://x/v1", "k", "gpt-5"), transport=t).chat(
        [{"role": "user", "content": "hi"}])
    assert reply.content == "ok" and calls == [True, False]


def test_anthropic_native_messages_and_tool_use():
    seen = {}

    def messages(request):
        seen["key"] = request.headers.get("x-api-key")
        seen["version"] = request.headers.get("anthropic-version")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"content": [
            {"type": "text", "text": "fetching"},
            {"type": "tool_use", "name": "s3_get_object", "input": {"bucket": "agentcap-demo",
                                                                     "key": "reports/q3-report.pdf"}}]})
    t = _router({("POST", "/messages"): messages})
    client = LLMClient(LLMConfig("anthropic", "anthropic", "https://api.anthropic.com/v1", "ak", "claude-x"),
                       transport=t)
    plan = LLMPlanner(client=client, default_bucket="agentcap-demo").plan("get q3")
    assert plan and plan[0].action == "s3:GetObject"
    assert seen["key"] == "ak" and seen["version"] and "system" in seen["body"]
    assert seen["body"]["tools"][0]["input_schema"]["type"] == "object"
    assert all(m["role"] != "system" for m in seen["body"]["messages"])


def test_azure_deployment_url_and_api_key_header():
    seen = {}

    def chat(request):
        seen["url"] = str(request.url)
        seen["key"] = request.headers.get("api-key")
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
    t = _router({("POST", "/chat/completions"): chat})
    LLMClient(LLMConfig("azure", "azure", "https://r.openai.azure.com", "az", "my-deploy"), transport=t).chat(
        [{"role": "user", "content": "hi"}])
    assert "/openai/deployments/my-deploy/chat/completions?api-version=" in seen["url"] and seen["key"] == "az"


def test_errors_name_the_problem_not_the_key():
    t = _router({("POST", "/chat/completions"): httpx.Response(401)})
    with pytest.raises(LLMError) as err:
        LLMClient(LLMConfig("openai", "openai", "https://x/v1", "sk-secret", "m"), transport=t).chat(
            [{"role": "user", "content": "hi"}])
    assert "API key rejected" in str(err.value) and "sk-secret" not in str(err.value)


# --- wiring into the planner and the risk judge ------------------------------------------------


def test_planner_from_env_reports_missing_provider():
    with pytest.raises(PlannerError, match="no LLM provider is configured"):
        planner_from_env({"AGENT_PLANNER": "llm"})


def test_judge_from_env_offline_and_auto():
    assert intent_judge_from_env({}).name == "heuristic"
    assert intent_judge_from_env({"RISK_LLM": "auto"}).name == "heuristic"
    assert intent_judge_from_env({"RISK_LLM": "1"}).name == "heuristic"  # nothing configured -> safe fallback
    j = intent_judge_from_env({"RISK_LLM": "1", "OPENAI_API_KEY": "k", "RISK_LLM_MODEL": "m"})
    assert isinstance(j, LLMIntentJudge) and j.model == "m" and j.combine == "max"


def test_weak_llm_cannot_lower_risk_in_max_mode():
    reply = {"choices": [{"message": {"content": json.dumps(
        {"risk": 0.1, "match": "topic", "action_requested": True, "explanation": "looks fine"})}}]}
    t = _router({("POST", "/chat/completions"): httpx.Response(200, json=reply)})
    client = LLMClient(LLMConfig("openai", "openai", "https://x/v1", "k", "m"), transport=t)
    r = "s3://agentcap-demo/reports/customer-list.csv"
    assert LLMIntentJudge(client=client).judge("Summarize the Q3 report", "s3:GetObject", r).risk >= 0.5
    assert LLMIntentJudge(client=client, combine="llm").judge("Summarize the Q3 report", "s3:GetObject", r).risk < 0.5
