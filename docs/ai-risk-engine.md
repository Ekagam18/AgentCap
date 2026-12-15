# AI Risk Engine

The deterministic policy (OPA/Rego) answers one question: *is this `{action, resource}` inside the allowed
scope?* It cannot answer the question that matters once an agent is prompt-injected: *is this action part of
what the user asked for?* Every read under `reports/` is "in scope", so a poisoned file can make an agent read
the customer list, the board minutes and the roadmap, and the policy allows all three.

The AI Risk Engine is a second judge placed after the policy, inside the broker.

```
Agent ── X-Intent-Id ──▶ Gateway (PEP) ──▶ OPA policy ──▶ Broker baseline ──▶ AI Risk Engine ──▶ lease / approval / deny
                                                                              │  intent judge (heuristic | LLM)
User side ── POST /intents (USER_API_KEY) ──▶ Broker                          │  taint from injected content
                                                                              │  anomaly score over recent history
S3 object ──▶ Broker ──▶ injection scanner ──▶ flag + audit + taint ──▶ Agent
```

## The golden rule: AI can only tighten

```
final decision = stricter(policy decision, AI decision)        allow < approval_required < deny
```

* A policy **deny** stays deny. The AI can never override it (`test_ai_never_loosens_a_policy_deny`).
* A policy **allow** can become approval_required or deny when the AI sees risk.
* If the engine crashes, an allow becomes **approval_required** (`risk_engine_error`): fail safe.
* The LLM, when enabled, can never lower the deterministic floor for destructive actions the user did not ask for.

So the security guarantees of the original project are unchanged, and the AI adds defence in depth.

## Components (`risk/`)

| Component | File | What it does |
|---|---|---|
| Intent judge | `risk/intent.py` | Compares the action with the user's registered task: is the action type requested (read vs write vs delete), and does the file match what the user named or talked about? Offline heuristic matcher with a concept map (quarters, customers, payroll, roadmap, incidents...), or an LLM from any supported provider (`RISK_LLM=1`; OpenAI, Anthropic, OpenRouter, Gemini, Groq, Ollama and more, auto-detected, see [llm-providers.md](llm-providers.md)) with automatic fallback. With `RISK_LLM_COMBINE=max` (default) the LLM can only raise the heuristic's score. |
| Injection scanner | `risk/scanner.py` | Scans every object the broker returns for instructions aimed at an AI (override phrases, role switches, hidden assistant blocks, embedded S3 commands, exfiltration and "cover your tracks" requests). A flagged file is still returned to the user, but it is audited (`content_injection_flagged`), its task is **tainted**, and the agent runtime keeps it out of planning. |
| Taint tracking | `broker/risk_store.py` | Every lease is linked to its intent. Once a task has read injected content, every later request in that task gets +0.15 risk (`session_tainted`). |
| Anomaly detector | `risk/anomaly.py` | Scores the agent's last 5 minutes: request bursts, enumeration of many files, repeated denials, repeated intent drift. Score ≥ 0.8 **quarantines** the agent: every request is denied until an admin releases it. |
| Approval copilot | `risk/copilot.py` | For each approval, a plain-language brief: what the agent wants, the user's task, the policy reason, the AI finding, prior behaviour, and a recommendation. Shown on the dashboard and at `GET /approvals/{id}/brief`. |
| Engine | `risk/engine.py` | Combines the signals into a score and a decision floor (`<0.5` allow, `0.5–0.8` approval, `≥0.8` deny). |

## Intent: why the agent cannot cheat

The task is registered by the **user side** (the chat front-end, or the human's CLI) with `USER_API_KEY`,
a key the agent never holds. The agent only gets an opaque `intent_id` and sends it as `X-Intent-Id`. The broker
rejects an intent that is unknown, expired, or registered for another agent (`intent_unknown`,
`intent_expired`, `intent_other_agent` → deny). The gateway exposes no intent endpoint at all.

## Modes

| `RISK_ENGINE` | Behaviour |
|---|---|
| `enforce` (default) | AI decisions are applied (stricter wins). |
| `shadow` | AI runs and logs what it *would* do; decisions are the policy's. Use it to measure before switching on. |
| `off` | Original behaviour, policy only. |

Other settings: `RISK_REQUIRE_INTENT=true` (requests with no intent need a human), `RISK_APPROVAL_THRESHOLD`
(0.5), `RISK_DENY_THRESHOLD` (0.8), `RISK_QUARANTINE_THRESHOLD` (0.8), `RISK_QUARANTINE_SECONDS` (900),
`RISK_ANOMALY_WINDOW_SECONDS` (300), `RISK_ANOMALY_MAX_RESOURCES` (8), `RISK_LLM=1` (or `auto`: on when a provider is configured) + one provider key
[+ `RISK_LLM_PROVIDER`, `RISK_LLM_MODEL`, `RISK_LLM_COMBINE`]. `python scripts/evaluate_ai.py --llm` measures the LLM judge.

## APIs added

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /intents {agent_id, text, ttl_seconds}` | `X-User-Key` (or admin) | Register the user's task, returns `intent_id` |
| `X-Intent-Id` header on `POST /v1/actions` | agent | Ties a request to the task |
| `risk` field in every `/v1/actions` response | – | `score`, `decision`, `policy_decision`, `explanation`, `reasons` |
| `content_risk` field in `/v1/leases/execute` | – | Injection scan of the returned object |
| `GET /risk/assessments` | admin | Hash-chained log of every AI assessment (policy vs AI vs final, latency) |
| `GET /risk/quarantines`, `POST /risk/quarantines/{agent}/release` | admin | Anomaly quarantine |
| `GET /approvals/{id}/brief` | admin | Approval copilot |

`risk_assessments` is append-only (SQLite triggers) and SHA-256 hash-chained like the other logs;
`/audit/verify` and `/audit/export` include it. Prometheus: `agentcap_ai_decisions_total{policy,ai,final}`,
`agentcap_ai_quarantines_total`, `agentcap_ai_injections_flagged_total`.

## Showing the improvement

1. **Numbers:** `python scripts/evaluate_ai.py` runs 74 scenarios (38 attacks, 36 benign tasks, including
   paraphrases and deliberately vague tasks) twice through the real gateway and broker, policy-only and
   policy + AI, and writes `evaluation/results/report.html`. See [evaluation results](../evaluation/results/report.md).
2. **Live:** `python -m agent demo-ai` against `./scripts/local_up.sh`. Every request prints *policy alone*
   next to *with AI*, from the live system.
3. **Dashboard:** the "AI Risk Engine – policy alone vs with AI" table, the AI copilot column on approvals, and
   the quarantine panel with a Release button.
4. **Shadow mode:** start with `RISK_ENGINE=shadow` to show the AI watching without changing anything, then
   `enforce`.

## Honest limitations

* The offline intent judge is a heuristic. Vague multi-step tasks ("prepare me for the board meeting") get
  escalated to a human (about 11% of benign reads in the evaluation). The LLM judge handles these better,
  at the cost of latency and an external dependency; both fail safe.
* Without an intent id the intent check cannot run. Set `RISK_REQUIRE_INTENT=true` in production.
* The scanner is pattern-based; a novel phrasing can slip past it. It is one layer of several: the intent
  check still stops the actions the injection asks for.
* Anomaly thresholds are fixed rules, not a trained model; they are configurable and explainable.
