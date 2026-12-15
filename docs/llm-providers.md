# LLM providers

AgentCap uses an LLM in two optional places:

| Role | Turned on by | What it does | Without it |
|---|---|---|---|
| **Planner** (agent side) | `AGENT_PLANNER=llm` | turns free-form English into `{action, resource}` requests | offline rule planner |
| **Intent judge** (AI Risk Engine, broker side) | `RISK_LLM=1` | scores whether an action matches the user's task | offline heuristic judge |

The LLM never decides access on its own: every request still goes through the policy, and the risk
engine can only make a decision stricter (see [ai-risk-engine.md](ai-risk-engine.md)). With
`RISK_LLM_COMBINE=max` (the default) the LLM can only *raise* the risk score, so a weak or fooled model
never makes AgentCap weaker than the offline judge.

All provider code is in `shared/llm.py`, uses only `httpx`, and needs no vendor SDK.

## 1. Quick start: set one key

Put one key in `.env` (or export it), then check:

```bash
echo 'OPENAI_API_KEY=sk-...' >> .env        # or any key from the table below
python -m agent llm-check                   # provider, models offered, model chosen for each role
python -m agent llm-check --live            # sends two tiny test requests (planner tool call + judge JSON)
```

Example output:

```
[planner] agent planner (AGENT_PLANNER=llm)
  provider : openrouter  (https://openrouter.ai/api/v1)  key: set
  models   : 474 offered; best for planner: openai/gpt-5.5, openai/gpt-5.4, ...
  selected : openai/gpt-5.5  [auto: best of 474 models offered]
  live test: OK planned ['s3:GetObject s3://agentcap-demo/reports/q3-report.pdf']
```

## 2. Supported providers

| Provider | Key variable | API used | Notes |
|---|---|---|---|
| OpenAI (ChatGPT models) | `OPENAI_API_KEY` | `api.openai.com/v1` | `OPENAI_BASE_URL` for a proxy or LiteLLM |
| Anthropic (Claude) | `ANTHROPIC_API_KEY` | native Messages API, tool use translated | |
| OpenRouter | `OPENROUTER_API_KEY` | `openrouter.ai/api/v1` | hundreds of models; auto-choice keeps only tool-capable ones for the planner. Optional `OPENROUTER_SITE_URL` |
| Google Gemini | `GEMINI_API_KEY` or `GOOGLE_API_KEY` | Gemini OpenAI-compatible endpoint | |
| Groq | `GROQ_API_KEY` | `api.groq.com/openai/v1` | very fast |
| Mistral | `MISTRAL_API_KEY` | `api.mistral.ai/v1` | |
| DeepSeek | `DEEPSEEK_API_KEY` | `api.deepseek.com/v1` | |
| xAI (Grok) | `XAI_API_KEY` | `api.x.ai/v1` | |
| Together AI | `TOGETHER_API_KEY` | `api.together.xyz/v1` | |
| Fireworks AI | `FIREWORKS_API_KEY` | `api.fireworks.ai/inference/v1` | |
| Perplexity | `PERPLEXITY_API_KEY` | `api.perplexity.ai` | |
| Azure OpenAI | `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_ENDPOINT` | deployment URL, `api-key` header | set `AGENTCAP_LLM_MODEL=<deployment name>`; optional `AZURE_OPENAI_API_VERSION` |
| Ollama (local) | none | `127.0.0.1:11434/v1` | `AGENTCAP_LLM_PROVIDER=ollama` or `OLLAMA_BASE_URL` |
| LM Studio (local) | none | `127.0.0.1:1234/v1` | `AGENTCAP_LLM_PROVIDER=lmstudio` |
| vLLM, LiteLLM, any OpenAI-compatible server | `AGENTCAP_LLM_API_KEY` (optional) | `AGENTCAP_LLM_BASE_URL` | e.g. `http://127.0.0.1:8001/v1` |

## 3. How the provider is chosen

1. `AGENT_LLM_PROVIDER` (planner) or `RISK_LLM_PROVIDER` (judge), if set;
2. else `AGENTCAP_LLM_PROVIDER` (default `auto`);
3. `auto`: `AGENTCAP_LLM_BASE_URL` if set, else the first key found in this order: OpenAI, Anthropic,
   OpenRouter, Gemini, Azure, Groq, Mistral, DeepSeek, xAI, Together, Fireworks, Perplexity;
4. else a running local Ollama or LM Studio server, when `AGENTCAP_LLM_PROBE_LOCAL=1` or `OLLAMA_BASE_URL`
   is set (`llm-check` always looks);
5. else no LLM: the offline planner and judge are used, and nothing breaks.

Naming a provider whose key is missing is an error with a clear message, never a silent fallback.

## 4. How the model is chosen (`auto`)

With `AGENTCAP_LLM_MODEL=auto` (the default) AgentCap asks the provider which models exist
(`GET /models`) and ranks them for the role:

* **planner**: strongest tool-calling chat models first (GPT-5.x / GPT-4.1, Claude Opus/Sonnet, Gemini Pro,
  Grok, Mistral Large, DeepSeek, Qwen, Llama 3.3 70B, then smaller models);
* **judge**: fast and accurate models first (GPT mini models, Claude Haiku, Gemini Flash, Mistral Small, ...).

Inside a family the newest version wins (`gpt-5.4` over `gpt-5`, `gemini-3.8-flash` over `gemini-2.5-flash`),
moving aliases beat dated snapshots, and models that cannot chat are skipped (embeddings, audio, image,
moderation, realtime, codex/coder, batch-only, `-pro` reasoning tiers). New releases are picked up without
code changes. If the list cannot be read, a sensible default for the provider is used. The choice is made
once per process and cached.

Override any time:

```bash
AGENTCAP_LLM_MODEL=claude-sonnet-4-5      # both roles
AGENT_LLM_MODEL=gpt-4.1                   # planner only
RISK_LLM_MODEL=gpt-4.1-mini               # judge only
```

Reasoning models that reject `temperature` (GPT-5, o-series) are handled automatically: the request is
retried once without it.

## 5. Using it

Planner (agent terminal, after `source scripts/agent_env.sh`):

```bash
source scripts/use_llm.sh                 # sets AGENT_PLANNER=llm and shows the detected model
python -m agent ask "what does the q2 financial report say"
unset AGENT_PLANNER                       # back to offline
```
Small local models often skip tool calls; use `AGENT_LLM_MODE=json` for them.

Risk judge (broker side): add `RISK_LLM=1` to `.env` and restart `./scripts/local_up.sh`. Measure it:

```bash
python scripts/evaluate_ai.py --llm                 # results in evaluation/results/llm/
python scripts/evaluate_ai.py --llm --combine llm   # trust the model's score fully (strong models only)
```

## 6. Local models with Ollama (no key, works offline)

```bash
curl -fsSL https://ollama.com/install.sh | sh     # Linux; macOS/Windows: installer from ollama.com
ollama pull qwen2.5:7b                            # or llama3.1:8b; qwen2.5:1.5b for a laptop
echo 'AGENTCAP_LLM_PROVIDER=ollama' >> .env
echo 'AGENT_LLM_MODE=json' >> .env                # small models follow JSON better than tool calls
python -m agent llm-check --live
```

Measured in this repository with `qwen2.5:1.5b` on a CPU-only machine: planner (JSON mode) and judge
live tests passed; the full evaluation gave the same security results as the offline judge, at about
2.5 s per decision (p50) instead of about 2 ms. In the live smoke test the same tiny model also sent one
harmless read to a human that the offline judge allows (it can only add caution, never remove it, with
`RISK_LLM_COMBINE=max`). Use a 7B+ local model, a hosted model, or a GPU for accurate and interactive use.

## 7. Security notes

* Keys are read from the environment or `.env` only, sent only to the provider's own URL, never logged,
  and never shown in error messages (`HTTP 401 (API key rejected)`).
* Traffic to local servers (`localhost`, `127.0.0.1`) bypasses HTTP proxies.
* The planner only sees file names (`AGENT_FILE_CATALOG`) and, after AgentCap allowed a read, that file's
  content. The judge sees the user's task, the action and the resource name, never file contents.
* Document text is wrapped as data and the scanner flags injected instructions before the planner sees them.
