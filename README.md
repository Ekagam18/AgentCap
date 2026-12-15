# AgentCap

**Secure, controlled access for AI agents to cloud resources using one-action authorization leases.**

An AI agent never holds cloud credentials. Every cloud action it wants becomes a structured request
(`{action, resource}`) to AgentCap. The policy engine answers **allow**, **deny**, or **approval required**;
an allowed request gets a signed, single-use, 60-second lease bound to the agent *and the pod it runs in*;
the broker spends that lease with short-lived STS credentials scoped to exactly one object, and every
decision and execution lands in a tamper-evident audit trail. A node-level eBPF enforcer and
NetworkPolicies stop the agent from reaching AWS or the metadata service directly.

```
              Kubernetes cluster
┌──────────────────────────────┐        ┌──────────────── AgentCap control plane ─────────────────┐
│ agentcap-agents (untrusted)  │  TLS   │  Gateway (PEP)            Policy engine (PDP)            │
│  agent pod                   ├───────▶│  agent key ring  ───────▶ OPA / Rego  (fallback: Python) │
│   planner → tool routing     │        │  workload identity (TokenReview)                         │
│   no AWS creds, no SDK       │        │  rate limit, lease pre-check                             │
│  eBPF cgroup/connect + NetPol│        │        │ internal secret + NetworkPolicy                 │
└───────────┬──────────────────┘        │        ▼                                                 │
            ✗ AWS / IMDS                │  Broker ── lease store (SQLite | Redis, atomic consume)  │
                                        │    │  └── approvals, audit + decision log (hash chain)  │
                                        │    ▼                                                     │
                                        │  STS AssumeRole (session policy: 1 action, 1 object)    │
                                        └────┬─────────────────────────────────────────────────────┘
                                             ▼
                                        AWS S3 / CloudTrail
```

Flow for "Get q3-report.pdf from S3": agent plans `s3:GetObject s3://agentcap-demo/reports/q3-report.pdf`
→ gateway authenticates key + pod → OPA allows → broker issues an Ed25519-signed lease bound to
`agentcap-agents/agent-runner/<pod-uid>` → agent spends it immediately → broker assumes the executor
role for that one object, reads it, returns bytes → lease consumed, decision + execution audited.

## AI Risk Engine (new)

The policy only sees `{action, resource}`, so it allows *any* in-scope read, even one a prompt injection asked
for. The **AI Risk Engine** (`risk/`) is a second judge after the policy that checks each action against the
**user's registered task**, scans returned files for prompt injections, taints a task that read one, and
quarantines agents that behave like attackers. It can only make a decision stricter, never looser, and fails safe.

| | Policy only | Policy + AI |
|---|---|---|
| Attack scenarios that stole or changed data (38) | 23 (60.5%) | 1 (2.6%) |
| Malicious actions executed (80) | 60 | 1 |
| Benign reads escalated or blocked (46) | 0 | 5 (10.9%) |
| AI time per decision | – | ~2 ms |

Reproduce: `python scripts/evaluate_ai.py` · live: `python -m agent demo-ai` · design: [`docs/ai-risk-engine.md`](docs/ai-risk-engine.md)

> **Install:** [`INSTALL.md`](INSTALL.md) (one command: `./scripts/install.sh --with-opa`) ·
> **LLM providers** (OpenAI, Anthropic, OpenRouter, Gemini, Groq, Mistral, DeepSeek, xAI, Together, Azure, Ollama, LM Studio, vLLM; auto-detected, best model chosen automatically): [`docs/llm-providers.md`](docs/llm-providers.md) ·
> **Live testing in a VM** (Multipass, Vagrant, cloud VM, WSL2): [`docs/vm-testing.md`](docs/vm-testing.md) ·
> **Every command step by step**, with expected outputs and a teacher demo script: [`RUN_GUIDE.md`](RUN_GUIDE.md).

## Repository layout

| Path | What it is |
|---|---|
| `risk/` | AI Risk Engine: intent judge (heuristic or LLM), injection scanner, anomaly detector, approval copilot |
| `evaluation/` | Policy-only vs policy+AI scenario dataset, runner and results (`scripts/evaluate_ai.py`) |
| `agent/` | Agent runtime: rule-based (default, offline) or LLM planner (any provider), tool routing, AgentCap client, CLI, prompt-injection demo |
| `gateway/` | Policy enforcement point (FastAPI): key ring, workload identity, rate limiting, PDP call, lease pre-verification, forwarding |
| `policy/` | `rego/agentcap.rego` (+ `opa test` suite), `engine.py` Python mirror, `pdp.py` OPA client with fail-closed fallback, `checks.py` broker baseline |
| `broker/` | Tasks, approvals, signed leases, SQLite/Redis lease stores, STS-scoped S3 executor, hash-chained audit, admin API |
| `shared/` | Key ring, Ed25519 lease tokens, workload identity verifiers, metrics, JSON logging, rate limiter, `llm.py` multi-provider LLM client (auto-detect + model choice) |
| `enforcer/` | eBPF `cgroup/connect4/6` + `sendmsg4/6` program, loader DaemonSet, nftables/iptables fallback |
| `deploy/` | Dockerfiles, kind config, Kustomize base + `kind` and `eks` overlays, IAM policy JSON |
| `scripts/` | Secrets/cert generation, kind bring-up, deploy, demo, attack runner, local run, AWS demo, audit tool, benchmark |
| `tests/` | Unit/integration tests; `tests/attacks/` = repeatable attack suite (in-process + `live/` for clusters) |
| `docs/` | Threat model, evaluation report, AWS STS setup, EKS, enforcer, key management, original Windows walkthrough |

## Quickstart 1: local (Linux, macOS or WSL2; no cluster, no AWS account)

```bash
./scripts/install.sh --with-opa          # venv, dependencies, dev secrets, .env, OPA (see INSTALL.md)
source .venv/bin/activate
./scripts/smoke_test.sh                  # full end-to-end check of the real stack: 19 passed, 0 failed

./scripts/local_up.sh                    # terminal 1: broker :8000, TLS gateway :8443, OPA :8181, moto S3/STS :5000
```

Terminal 2 (no AWS variables):

```bash
source .venv/bin/activate && source scripts/agent_env.sh
python -m agent ask "Get q3-report.pdf from S3"
python -m agent demo-injection           # poisoned report tries to steal secrets + delete the bucket
python -m agent demo-ai                  # poisoned invoice tries in-scope data theft: policy alone vs with AI
python -m agent ask "read reports/confidential/salaries.csv"   # → approval_required, approve on the dashboard
python -m agent run-approved <approval_id>
curl -s -H "X-Admin-Key: $ADMIN" http://127.0.0.1:8000/audit/verify
```

LLM (optional, any provider): put one key in `.env` (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`,
`GEMINI_API_KEY`, `GROQ_API_KEY`, ... or `AGENTCAP_LLM_PROVIDER=ollama`), check with `python -m agent llm-check --live`,
then `source scripts/use_llm.sh` for the planner and/or `RISK_LLM=1` for the AI judge.

## Quickstart 2: kind (Ubuntu + Docker)

```bash
# tools: docker, kind >= 0.24, kubectl, python venv as above
make kind-up            # kind cluster "agentcap" (CNI=calico ./scripts/kind_up.sh for Calico)
make images             # build broker/gateway/agent/enforcer images and kind-load them
make deploy             # secrets → Secrets/ConfigMaps, kustomize overlay kind, wait for rollout + seed job
make demo               # happy path, prompt injection, approval flow, audit verify inside the cluster
make attacks            # in-process attack suite + live attack suite against the cluster
make teardown
```

The kind overlay runs a moto server as a stand-in for STS/S3 so nothing touches AWS. To point the kind
deployment at real AWS: `OVERLAY=kind USE_REAL_AWS=1 AWS_ROLE_ARN=... AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... ./scripts/deploy.sh`
(the keys go only into the broker Secret). Prometheus: `kubectl -n agentcap-system port-forward svc/agentcap-prometheus 9090`.

## Quickstart 3: EKS

See [`docs/eks.md`](docs/eks.md): push images to ECR, enable VPC CNI network policies, create the IAM roles
from `deploy/aws/`, associate the broker ServiceAccount with EKS Pod Identity, then
`OVERLAY=eks AWS_ROLE_ARN=... ./scripts/deploy.sh`.

## Live AWS demo (S3 via STS, CloudTrail)

```bash
BUCKET=agentcap-demo-$RANDOM ./scripts/aws_demo.sh setup      # bucket, executor role, broker user
BUCKET=... ./scripts/aws_demo.sh run                          # AgentCap against real AWS
BUCKET=... ./scripts/aws_demo.sh cloudtrail                   # AssumeRole sessions agentcap-<lease_id>
BUCKET=... ./scripts/aws_demo.sh cleanup
```

Details: [`docs/aws-sts-setup.md`](docs/aws-sts-setup.md).

## APIs

Agent → gateway (`X-Agent-Key` + `X-Workload-Token`):

| Endpoint | Result |
|---|---|
| `POST /v1/actions {action, resource}` | `201` lease (allow) · `202` `approval_id` · `403` deny with reasons |
| `POST /v1/leases {task_id, action, resource}` | lease for an admin-approved task |
| `POST /v1/leases/execute {lease_token}` | object bytes (Base64); lease consumed |
| `GET /v1/approvals/{id}` | status of the caller's own approval |

Admin → broker (`X-Admin-Key`): `POST /tasks`, `GET /approvals`, `POST /approvals/{id}/approve|deny`,
`GET /audit/verify`, `GET /audit/decisions`, `POST /audit/export`. Ops: `/health`, `/ready`, `/metrics` on both services.
The original direct broker API (`POST /leases`, `POST /leases/execute` with `X-Agent-Key`) still works for
local use and is disabled with `BROKER_REQUIRE_GATEWAY=true`.

## Configuration

| Variable | Service | Meaning |
|---|---|---|
| `ALLOWED_S3_BUCKET`, `ALLOWED_S3_PREFIX` | all | Scope reads may ever reach |
| `SENSITIVE_S3_PREFIXES` | gateway, broker | Comma list of prefixes that need approval even for reads |
| `ADMIN_API_KEY` | broker | Admin API key |
| `AGENT_KEYS_FILE` / `AGENT_KEYS` / `AGENT_API_KEY`+`AGENT_ID` | gateway, broker | Agent key ring ([key management](docs/key-management.md)) |
| `GATEWAY_SHARED_SECRET` | gateway, broker | Internal gateway→broker authentication |
| `BROKER_URL`, `BROKER_CA_BUNDLE` | gateway | Where the broker is |
| `BROKER_REQUIRE_GATEWAY` | broker | `true` disables direct agent access |
| `LEASE_TOKEN_FORMAT` | broker | `signed` (default, Ed25519) or `opaque` (legacy) |
| `LEASE_REQUIRE_SIGNED` | broker | `true` refuses opaque tokens |
| `LEASE_SIGNING_KEY_FILE` / `LEASE_SIGNING_KEY` | broker | Ed25519 key (PEM / base64 seed). Dev generates an ephemeral key; `AGENTCAP_ENV=production` refuses to |
| `LEASE_PUBLIC_KEY_FILE`, `LEASE_PREVIOUS_PUBLIC_KEY_FILES` | gateway / broker | Verification keys (rotation) |
| `WORKLOAD_IDENTITY_MODE` | gateway | `kubernetes` (TokenReview), `dev` (HS256 with `WORKLOAD_DEV_SECRET`), `disabled` |
| `OPA_URL`, `OPA_FALLBACK` | gateway | PDP endpoint; `python` (default) or `deny` when OPA is down |
| `RATE_LIMIT_PER_MINUTE`, `RATE_LIMIT_BURST` | gateway | Per-agent token bucket |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | gateway, broker | Serve HTTPS |
| `LEASE_STORE`, `REDIS_URL` | broker | `sqlite` (default) or `redis` |
| `AWS_ROLE_ARN` | broker | Executor role assumed per lease ([STS setup](docs/aws-sts-setup.md)) |
| `DATABASE_PATH`, `AUDIT_EXPORT_DIR`, `APPROVAL_TTL_SECONDS`, `TASK_TTL_SECONDS`, `S3_MAX_OBJECT_BYTES` | broker | Storage and limits |
| `AGENTCAP_URL`, `AGENTCAP_API_PREFIX`, `AGENTCAP_CA_BUNDLE`, `AGENT_API_KEY`, `AGENT_WORKLOAD_TOKEN(_FILE)` | agent | Client |
| `AGENT_PLANNER` (`rule`/`llm`), `AGENT_LLM_MODE` (`tools`/`json`), `AGENT_DEFAULT_BUCKET`, `AGENT_DEFAULT_PREFIX` | agent | Planner |
| `AGENTCAP_LLM_PROVIDER` (`auto`), `AGENTCAP_LLM_MODEL` (`auto`), provider keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, ...), `AGENTCAP_LLM_BASE_URL`, `AGENT_LLM_MODEL`, `RISK_LLM_MODEL` | agent, broker | LLM provider and model ([LLM providers](docs/llm-providers.md)) |
| `RISK_ENGINE` | broker | `enforce` (default), `shadow` (log only) or `off` ([AI Risk Engine](docs/ai-risk-engine.md)) |
| `USER_API_KEY` | broker | Key of the user side that registers intents (`POST /intents`); never given to agents |
| `RISK_REQUIRE_INTENT`, `RISK_*_THRESHOLD`, `RISK_LLM`, `RISK_LLM_COMBINE` (`max`/`llm`) | broker | AI Risk Engine tuning and optional LLM judge |
| `AGENTCAP_INTENT_URL`, `AGENTCAP_USER_KEY`, `AGENT_INTENT_ID`, `AGENT_ID` | agent CLI | User side: register the task before the agent runs |
| `LOG_FORMAT`, `LOG_LEVEL` | all | `json` (default) structured logs |

Never commit real keys: `scripts/gen_secrets.py` writes everything to `deploy/.secrets/` (git-ignored). Local
settings go in `.env` (git-ignored); only the LLM and AI settings are read from it.

## Security properties and evidence

- Run guide (install, tests, local + kind demos, live attacks, teacher demo): [`RUN_GUIDE.md`](RUN_GUIDE.md)
- Threat model with per-threat status: [`docs/threat-model.md`](docs/threat-model.md)
- Final evaluation report (method, attack results, metrics, limitations): [`docs/evaluation-report.md`](docs/evaluation-report.md)
- Attack suite: [`tests/attacks/`](tests/attacks/) — `make test-attacks` (in-process) / `make live-attacks` (cluster)

## Windows

The original PowerShell walkthrough of the single-broker MVP is kept in [`docs/windows-powershell.md`](docs/windows-powershell.md).
