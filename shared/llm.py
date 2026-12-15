"""Provider-neutral LLM access for AgentCap (agent planner and AI Risk Engine).

One small client speaks to every common provider:

* OpenAI-compatible APIs: OpenAI, OpenRouter, Google Gemini, Groq, Mistral, DeepSeek,
  xAI, Together, Fireworks, Perplexity, Ollama, LM Studio, vLLM, LiteLLM, any custom URL
* Anthropic (native Messages API, including tool use)
* Azure OpenAI (deployment URLs, ``api-key`` header)

Configuration is automatic. ``detect_config`` picks the provider from the
environment (``AGENTCAP_LLM_PROVIDER`` or the first API key it finds) and
``choose_model`` asks the provider which models exist and picks the best one for
the job: a strong tool-calling model for the planner, a fast accurate one for the
risk judge. Every choice can be overridden. Run ``python -m agent llm-check`` to
see what was detected.

No SDKs are needed: only ``httpx``.
"""

from __future__ import annotations

import functools
import json
import os
import re
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Mapping, Sequence

import httpx

__all__ = [
    "PROVIDERS",
    "ChatReply",
    "LLMClient",
    "LLMConfig",
    "LLMError",
    "ProviderSpec",
    "choose_model",
    "client_from_env",
    "detect_config",
    "rank_models",
]

ROLES = ("planner", "judge")


class LLMError(RuntimeError):
    """A provider call failed. The message never contains the API key."""


_HTTP_HINTS = {400: "bad request: invalid API key, model name or parameters", 401: "API key rejected",
               403: "API key not allowed to use this model", 404: "model or URL not found",
               429: "rate limited or out of credit", 500: "provider error", 502: "provider error",
               503: "provider unavailable"}


def _http_error(what: str, code: int) -> LLMError:
    hint = _HTTP_HINTS.get(code)
    return LLMError(f"{what} HTTP {code}" + (f" ({hint})" if hint else ""))


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    base_url: str
    key_envs: tuple[str, ...]
    kind: str = "openai"                 # openai | anthropic | azure
    defaults: Mapping[str, str] = field(default_factory=dict)  # role -> model used when listing fails
    local: bool = False
    url_env: str | None = None           # env var that overrides base_url
    headers: Mapping[str, str] = field(default_factory=dict)


PROVIDERS: dict[str, ProviderSpec] = {p.name: p for p in [
    ProviderSpec("openai", "https://api.openai.com/v1", ("OPENAI_API_KEY",),
                 defaults={"planner": "gpt-4.1", "judge": "gpt-4.1-mini"}, url_env="OPENAI_BASE_URL"),
    ProviderSpec("anthropic", "https://api.anthropic.com/v1", ("ANTHROPIC_API_KEY",), kind="anthropic",
                 defaults={"planner": "claude-sonnet-4-5", "judge": "claude-haiku-4-5"}, url_env="ANTHROPIC_BASE_URL"),
    ProviderSpec("openrouter", "https://openrouter.ai/api/v1", ("OPENROUTER_API_KEY",),
                 defaults={"planner": "openai/gpt-4.1", "judge": "openai/gpt-4.1-mini"},
                 headers={"X-Title": "AgentCap"}),
    ProviderSpec("gemini", "https://generativelanguage.googleapis.com/v1beta/openai", ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
                 defaults={"planner": "gemini-2.5-flash", "judge": "gemini-2.5-flash"}),
    ProviderSpec("groq", "https://api.groq.com/openai/v1", ("GROQ_API_KEY",),
                 defaults={"planner": "llama-3.3-70b-versatile", "judge": "llama-3.3-70b-versatile"}),
    ProviderSpec("mistral", "https://api.mistral.ai/v1", ("MISTRAL_API_KEY",),
                 defaults={"planner": "mistral-large-latest", "judge": "mistral-small-latest"}),
    ProviderSpec("deepseek", "https://api.deepseek.com/v1", ("DEEPSEEK_API_KEY",),
                 defaults={"planner": "deepseek-chat", "judge": "deepseek-chat"}),
    ProviderSpec("xai", "https://api.x.ai/v1", ("XAI_API_KEY",), defaults={"planner": "grok-3", "judge": "grok-3-mini"}),
    ProviderSpec("together", "https://api.together.xyz/v1", ("TOGETHER_API_KEY",),
                 defaults={"planner": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
                           "judge": "meta-llama/Llama-3.3-70B-Instruct-Turbo"}),
    ProviderSpec("fireworks", "https://api.fireworks.ai/inference/v1", ("FIREWORKS_API_KEY",),
                 defaults={"planner": "accounts/fireworks/models/llama-v3p3-70b-instruct",
                           "judge": "accounts/fireworks/models/llama-v3p3-70b-instruct"}),
    ProviderSpec("perplexity", "https://api.perplexity.ai", ("PERPLEXITY_API_KEY",),
                 defaults={"planner": "sonar-pro", "judge": "sonar"}),
    ProviderSpec("azure", "", ("AZURE_OPENAI_API_KEY",), kind="azure", url_env="AZURE_OPENAI_ENDPOINT",
                 defaults={"planner": "gpt-4.1", "judge": "gpt-4.1-mini"}),
    ProviderSpec("ollama", "http://127.0.0.1:11434/v1", (), local=True, url_env="OLLAMA_BASE_URL",
                 defaults={"planner": "llama3.1", "judge": "llama3.1"}),
    ProviderSpec("lmstudio", "http://127.0.0.1:1234/v1", (), local=True, url_env="LMSTUDIO_BASE_URL",
                 defaults={"planner": "local-model", "judge": "local-model"}),
    ProviderSpec("custom", "", ("AGENTCAP_LLM_API_KEY",), url_env="AGENTCAP_LLM_BASE_URL",
                 defaults={"planner": "", "judge": ""}),
]}

# Order used when the provider is "auto" and several keys are present.
AUTO_ORDER = ("custom", "openai", "anthropic", "openrouter", "gemini", "azure", "groq", "mistral", "deepseek",
              "xai", "together", "fireworks", "perplexity")

# Model ranking. Earlier pattern = better for that role. Matched against the id with
# any "vendor/" prefix removed (OpenRouter, Together). Unknown future models still
# get picked through the family patterns and the version sort.
_PREFS: dict[str, tuple[str, ...]] = {
    # Planner: strongest tool-calling chat models first. Inside one pattern the newest
    # version wins (gpt-5.4 before gpt-5), so new releases are picked up automatically.
    "planner": (
        r"^gpt-\d+(\.\d+)?(-chat)?(-latest)?$", r"^gpt-4\.1$", r"^gpt-4o$",
        r"^claude-(opus|sonnet)-\d", r"^claude-3-7-sonnet", r"^claude-3-5-sonnet",
        r"^gemini-\d+(\.\d+)?-pro", r"^gemini-\d+(\.\d+)?-flash(-preview)?$",
        r"^grok-\d", r"^mistral-large", r"^deepseek-v\d.*pro", r"^deepseek-(v\d|chat)", r"^qwen3(\.\d+)?-(max|plus)", r"^llama-?4",
        r"^(meta-llama-)?llama-3\.3-70b", r"^qwen3", r"^qwen-?2\.5.*(72b|32b)",
        r"^gpt-\d+(\.\d+)?-mini$", r"^gpt-4o-mini", r"^claude-haiku-\d", r"^claude-3-5-haiku",
        r"^llama3\.[1-3]", r"^qwen2\.5", r"^mistral", r"^llama",
    ),
    # Judge: fast and accurate (one short JSON answer per request).
    "judge": (
        r"^gpt-\d+(\.\d+)?-mini$", r"^gpt-4o-mini$", r"^claude-haiku-\d", r"^claude-3-5-haiku",
        r"^gemini-\d+(\.\d+)?-flash(-preview)?$", r"^grok-\d+(\.\d+)?-mini", r"^mistral-small",
        r"^deepseek-(v\d.*flash|chat)", r"^qwen3(\.\d+)?-flash", r"^llama-3\.3-70b", r"^qwen3",
        r"^llama-3\.1-8b", r"^gpt-\d+(\.\d+)?$", r"^gpt-4o$", r"^claude-(sonnet|opus)-\d",
        r"^llama3\.[1-3]", r"^qwen2\.5", r"^mistral", r"^llama",
    ),
}
_EXCLUDE = re.compile(
    r"(embed|whisper|tts|dall-e|moderation|audio|image|realtime|transcri|search|guard|rerank|-vision|-vl-|"
    r"babbage|davinci|computer-use|codex|coder|deep-research|^o\d|^gpt-3\.5|^gpt-\d.*-pro\b|nano|"
    r":batch|:tee|-exp\b|customtools|multi-agent)", re.I)


@dataclass
class LLMConfig:
    provider: str
    kind: str
    base_url: str
    api_key: str
    model: str = "auto"
    timeout: float = 30.0
    headers: Mapping[str, str] = field(default_factory=dict)
    api_version: str = "2024-10-21"

    def describe(self) -> dict[str, Any]:
        return {"provider": self.provider, "base_url": self.base_url, "model": self.model,
                "api_key": ("set" if self.api_key else "none")}


@dataclass
class ChatReply:
    content: str
    tool_calls: list[tuple[str, str]]  # (name, arguments as JSON text)
    model: str


def _truthy(v: str | None) -> bool:
    return (v or "").strip().lower() in {"1", "true", "yes", "on"}


def _probe(url: str, timeout: float = 0.4) -> bool:
    try:
        with httpx.Client(timeout=timeout, trust_env=False) as c:
            return c.get(url.rstrip("/") + "/models").status_code < 500
    except httpx.HTTPError:
        return False


def detect_config(env: Mapping[str, str] | None = None, role: str = "planner", *,
                  probe_local: bool | None = None) -> LLMConfig | None:
    """Work out provider, URL and key from the environment. ``None`` = no LLM configured.

    Precedence: ``<ROLE>_LLM_PROVIDER`` (RISK_LLM_PROVIDER / AGENT_LLM_PROVIDER), then
    ``AGENTCAP_LLM_PROVIDER``, then the first API key found (``AUTO_ORDER``), then a
    local Ollama / LM Studio server when probing is enabled.
    """
    env = os.environ if env is None else env
    role_prefix = "RISK" if role == "judge" else "AGENT"
    wanted = (env.get(f"{role_prefix}_LLM_PROVIDER") or env.get("AGENTCAP_LLM_PROVIDER") or "auto").strip().lower()
    timeout = float(env.get("AGENTCAP_LLM_TIMEOUT") or env.get("AGENT_LLM_TIMEOUT") or 30)
    model = (env.get(f"{role_prefix}_LLM_MODEL") or env.get("AGENTCAP_LLM_MODEL") or "auto").strip() or "auto"
    generic_key = env.get("AGENTCAP_LLM_API_KEY", "")
    generic_url = env.get("AGENTCAP_LLM_BASE_URL", "")

    def build(name: str) -> LLMConfig | None:
        spec = PROVIDERS[name]
        key = next((env[k] for k in spec.key_envs if env.get(k)), "") or generic_key
        url = generic_url or (env.get(spec.url_env) if spec.url_env else "") or spec.base_url
        if spec.kind == "azure":
            if not (key and url):
                return None
            return LLMConfig(name, "azure", url.rstrip("/"), key, model, timeout,
                             api_version=env.get("AZURE_OPENAI_API_VERSION", "2024-10-21"))
        if not url or (not key and not spec.local):
            return None
        headers = dict(spec.headers)
        if name == "openrouter" and env.get("OPENROUTER_SITE_URL"):
            headers["HTTP-Referer"] = env["OPENROUTER_SITE_URL"]
        return LLMConfig(name, spec.kind, url.rstrip("/"), key, model, timeout, headers)

    if wanted != "auto":
        if wanted not in PROVIDERS:
            raise LLMError(f"Unknown LLM provider {wanted!r}. Known: {', '.join(PROVIDERS)}")
        cfg = build(wanted)
        if cfg is None:
            spec = PROVIDERS[wanted]
            need = " or ".join(spec.key_envs) or "a base URL"
            raise LLMError(f"Provider {wanted} is selected but {need} is not set")
        return cfg

    # auto: a custom URL with a key, or a key-less custom URL (vLLM, LiteLLM) wins.
    if generic_url:
        return LLMConfig("custom", "openai", generic_url.rstrip("/"), generic_key, model, timeout)
    for name in AUTO_ORDER:
        if name == "custom":
            continue
        spec = PROVIDERS[name]
        if any(env.get(k) for k in spec.key_envs):
            cfg = build(name)
            if cfg:
                return cfg
    if probe_local is None:
        probe_local = _truthy(env.get("AGENTCAP_LLM_PROBE_LOCAL")) or bool(env.get("OLLAMA_BASE_URL"))
    if probe_local:
        for name in ("ollama", "lmstudio"):
            cfg = build(name)
            if cfg and _probe(cfg.base_url):
                return cfg
    return None


def _strip_vendor(model_id: str) -> str:
    base = model_id.rsplit("/", 1)[-1].lower()
    return base.replace(":latest", "")


_DATE = re.compile(r"-(20\d{2}-?\d{2}-?\d{2}|\d{4})$")


def _version(model_id: str) -> tuple[bool, tuple[int, ...]]:
    """(is a dated snapshot, version numbers padded) for sorting newest first."""
    dated = bool(_DATE.search(model_id))
    core = _DATE.sub("", model_id)
    nums = [int(n) for n in re.findall(r"\d+", core)][:4]
    return dated, tuple(nums + [0] * (4 - len(nums)))


def rank_models(ids: Iterable[str], role: str = "planner", tool_capable: set[str] | None = None) -> list[str]:
    """Order the provider's models from best to worst for ``role``."""
    prefs = [re.compile(p) for p in _PREFS.get(role, _PREFS["planner"])]
    candidates = [i for i in dict.fromkeys(ids) if i and not _EXCLUDE.search(_strip_vendor(i))]
    if tool_capable is not None and role == "planner":
        capable = [i for i in candidates if i in tool_capable]
        candidates = capable or candidates

    def key(i: str) -> tuple:
        name = _strip_vendor(i)
        rank = next((n for n, p in enumerate(prefs) if p.search(name)), len(prefs))
        dated, nums = _version(name)
        # best family first, then moving aliases before dated snapshots, newest version, shortest id
        return (rank, dated, tuple(-x for x in nums), len(i))

    return sorted(candidates, key=key)


class LLMClient:
    def __init__(self, config: LLMConfig, *, transport: httpx.BaseTransport | None = None) -> None:
        self.config = config
        headers = {"Accept": "application/json", **dict(config.headers)}
        if config.kind == "anthropic":
            headers.update({"x-api-key": config.api_key, "anthropic-version": "2023-06-01"})
        elif config.kind == "azure":
            headers["api-key"] = config.api_key
        elif config.api_key:
            headers["Authorization"] = f"Bearer {config.api_key}"
        host = httpx.URL(config.base_url).host if config.base_url else ""
        local = host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local")
        # Never send a local model server's traffic through an HTTP proxy.
        self._http = httpx.Client(timeout=config.timeout, transport=transport, headers=headers,
                                  follow_redirects=False, trust_env=not local)
        self._no_temperature = False

    def close(self) -> None:
        self._http.close()

    # -- models ---------------------------------------------------------------------
    def list_models(self) -> tuple[list[str], set[str] | None]:
        """(model ids, ids known to support tool calls or None if the provider does not say)."""
        c = self.config
        if c.kind == "azure":
            return [], None  # Azure exposes deployments, not models: AGENTCAP_LLM_MODEL = deployment name
        try:
            r = self._http.get(f"{c.base_url}/models")
        except httpx.HTTPError as exc:
            raise LLMError(f"listing models failed ({type(exc).__name__})") from None
        if r.status_code != 200:
            raise _http_error("listing models returned", r.status_code)
        try:
            data = r.json()
        except ValueError:
            raise LLMError("listing models returned invalid JSON") from None
        rows = data.get("data") if isinstance(data, dict) else data
        if not isinstance(rows, list) and isinstance(data, dict) and isinstance(data.get("models"), list):
            rows = data["models"]  # Ollama /api/tags shape
        ids: list[str] = []
        tools: set[str] = set()
        saw_params = False
        for row in rows or []:
            if isinstance(row, str):
                ids.append(row)
                continue
            if not isinstance(row, dict):
                continue
            mid = row.get("id") or row.get("name") or row.get("model")
            if not isinstance(mid, str):
                continue
            mid = mid.removeprefix("models/")
            ids.append(mid)
            params = row.get("supported_parameters")
            if isinstance(params, list):
                saw_params = True
                if "tools" in params:
                    tools.add(mid)
        return ids, (tools if saw_params else None)

    # -- chat -------------------------------------------------------------------------
    def chat(self, messages: Sequence[dict], *, tools: Sequence[dict] | None = None, temperature: float | None = 0.0,
             max_tokens: int = 1024, json_only: bool = False) -> ChatReply:
        if self.config.model in ("", "auto"):
            raise LLMError("no model selected (call choose_model first)")
        if self.config.kind == "anthropic":
            return self._chat_anthropic(messages, tools, temperature, max_tokens)
        return self._chat_openai(messages, tools, temperature, json_only)

    def _chat_openai(self, messages, tools, temperature, json_only) -> ChatReply:
        c = self.config
        body: dict[str, Any] = {"model": c.model, "messages": list(messages)}
        if temperature is not None and not self._no_temperature:
            body["temperature"] = temperature
        if tools:
            body["tools"] = list(tools)
            body["tool_choice"] = "auto"
        if c.kind == "azure":
            url = f"{c.base_url}/openai/deployments/{c.model}/chat/completions?api-version={c.api_version}"
            body.pop("model")
        else:
            url = f"{c.base_url}/chat/completions"
        r = self._post(url, body)
        if r.status_code == 400 and "temperature" in body and "temperature" in r.text.lower():
            # Reasoning models (gpt-5, o-series) reject a custom temperature.
            self._no_temperature = True
            body.pop("temperature")
            r = self._post(url, body)
        if r.status_code != 200:
            raise _http_error("LLM returned", r.status_code)
        try:
            message = r.json()["choices"][0]["message"]
        except (ValueError, KeyError, IndexError, TypeError):
            raise LLMError("LLM returned an unexpected response") from None
        calls = []
        for call in message.get("tool_calls") or []:
            fn = call.get("function") or {}
            args = fn.get("arguments") or "{}"
            calls.append((fn.get("name"), args if isinstance(args, str) else json.dumps(args)))
        content = message.get("content") or ""
        if isinstance(content, list):  # some providers return content parts
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        return ChatReply(content if isinstance(content, str) else json.dumps(content), calls, c.model)

    def _chat_anthropic(self, messages, tools, temperature, max_tokens) -> ChatReply:
        c = self.config
        system = "\n\n".join(m["content"] for m in messages if m.get("role") == "system")
        rest = [{"role": m["role"], "content": m["content"]} for m in messages if m.get("role") != "system"]
        body: dict[str, Any] = {"model": c.model, "max_tokens": max_tokens, "messages": rest}
        if system:
            body["system"] = system
        if temperature is not None:
            body["temperature"] = temperature
        if tools:
            body["tools"] = [
                {"name": t["function"]["name"], "description": t["function"].get("description", ""),
                 "input_schema": t["function"].get("parameters") or {"type": "object", "properties": {}}}
                for t in tools if t.get("type") == "function"
            ]
        r = self._post(f"{c.base_url}/messages", body)
        if r.status_code != 200:
            raise _http_error("LLM returned", r.status_code)
        try:
            blocks = r.json()["content"]
        except (ValueError, KeyError, TypeError):
            raise LLMError("LLM returned an unexpected response") from None
        text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        calls = [(b.get("name"), json.dumps(b.get("input") or {})) for b in blocks
                 if isinstance(b, dict) and b.get("type") == "tool_use"]
        return ChatReply(text, calls, c.model)

    def _post(self, url: str, body: dict) -> httpx.Response:
        try:
            return self._http.post(url, json=body)
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM request failed ({type(exc).__name__})") from None


def choose_model(config: LLMConfig, role: str = "planner", *, transport: httpx.BaseTransport | None = None
                 ) -> tuple[LLMConfig, str]:
    """Resolve ``model=auto`` to the best model the provider offers. Returns (config, how)."""
    if config.model not in ("", "auto"):
        return config, "configured"
    default = PROVIDERS.get(config.provider, PROVIDERS["custom"]).defaults.get(role, "")
    client = LLMClient(config, transport=transport)
    try:
        ids, tools = client.list_models()
    except LLMError:
        ids, tools = [], None
    finally:
        client.close()
    ranked = rank_models(ids, role, tools)
    if ranked:
        return replace(config, model=ranked[0]), f"auto: best of {len(ids)} models offered"
    if default:
        return replace(config, model=default), "auto: provider default (model list unavailable)"
    raise LLMError("could not determine a model; set AGENTCAP_LLM_MODEL")


@functools.lru_cache(maxsize=16)
def _cached_choice(provider: str, kind: str, base_url: str, api_key: str, model: str, timeout: float,
                   headers: tuple, api_version: str, role: str) -> tuple[LLMConfig, str]:
    cfg = LLMConfig(provider, kind, base_url, api_key, model, timeout, dict(headers), api_version)
    return choose_model(cfg, role)


def client_from_env(env: Mapping[str, str] | None = None, role: str = "planner", *,
                    transport: httpx.BaseTransport | None = None) -> LLMClient | None:
    """Detect, pick the model (cached per process), and return a ready client, or None."""
    cfg = detect_config(env, role)
    if cfg is None:
        return None
    if transport is None:
        cfg, _ = _cached_choice(cfg.provider, cfg.kind, cfg.base_url, cfg.api_key, cfg.model, cfg.timeout,
                                tuple(sorted(cfg.headers.items())), cfg.api_version, role)
    else:
        cfg, _ = choose_model(cfg, role, transport=transport)
    return LLMClient(cfg, transport=transport)
