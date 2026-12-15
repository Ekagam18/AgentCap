---
title: "AgentCap - Complete Project Documentation"
subtitle: "Secure, controlled access for AI agents to cloud resources using one-action authorization leases"
geometry: margin=2cm
fontsize: 10pt
toc: true
toc-depth: 2
colorlinks: true
---

# 1. What AgentCap is

AgentCap is a security layer between an AI agent and the cloud (AWS S3). The agent **never holds cloud credentials**.
Every action it wants (for example "read `reports/q2-report.pdf`") becomes a small structured request
`{action, resource}` sent to AgentCap. AgentCap decides:

* **ALLOW** - the request is in scope. AgentCap issues a signed, single-use lease valid for 60 seconds. The agent
  spends it at once and the broker performs exactly that one action with short-lived AWS credentials scoped to
  that one object.
* **DENY** - out of scope or dangerous (secrets, other buckets, deleting buckets). Nothing happens.
* **APPROVAL_REQUIRED** - sensitive (salaries, writes, deletes). An administrator approves or denies it on the
  dashboard. Only after approval can the agent get a lease, and one approval allows exactly one action.

Every decision and every lease event is written to a **tamper-evident, hash-chained audit log**. In Kubernetes,
an **eBPF enforcer** and **NetworkPolicies** stop the agent pod from reaching AWS or the metadata service directly,
so the only path to the cloud is through AgentCap.

## 1.1 The problem it solves

AI agents are given broad cloud keys and can be tricked by prompt injection (instructions hidden in a document)
into reading secrets, deleting data or leaking files. AgentCap applies **least privilege per action**: even a fully
fooled agent can only do what the policy allows, one action at a time, and everything is recorded.

## 1.2 Request flow (step by step)

1. User asks the agent in plain English: *"what does the q2 financial report say"*.
2. The **planner** (rule-based offline, or an LLM) turns it into `s3:GetObject s3://agentcap-demo/reports/q2-report.pdf`.
3. The agent sends it to the **Gateway** (`POST /v1/actions`) over TLS with its agent API key.
4. The Gateway authenticates the key (and, in Kubernetes, the pod identity), rate-limits, and asks the
   **Policy engine** (OPA/Rego, Python fallback).
5. Decision:
   * deny: returned with reasons (e.g. `prefix_not_permitted`).
   * approval_required: an approval record is created; the admin sees it on the dashboard.
   * allow: the **Broker** creates a task and an Ed25519-signed **lease** (60 s, one use, bound to agent + pod).
6. The agent immediately calls `POST /v1/leases/execute`. The broker atomically consumes the lease, assumes the
   executor role with **STS** using a session policy for exactly one action on one object, reads the object and
   returns the bytes.
7. The lease is now spent (a replay returns 409). Decision and execution are in the audit chain.
8. The agent prints the content and (with an LLM planner) an **AI answer** built only from the allowed file.

# 2. Technology stack

| Technology | What it does in AgentCap |
|---|---|
| **Python 3.12 / 3.13** | Language for agent, gateway, broker, policy fallback, scripts and tests. |
| **FastAPI** | Web framework for the Gateway and Broker REST APIs and the dashboard page. |
| **Uvicorn** | ASGI server that runs the FastAPI apps (with TLS on the gateway). |
| **Pydantic v2** | Validates every request and response body (strict schemas, no extra fields). |
| **httpx** | HTTP client used by the agent, by the gateway to call the broker, and by the LLM planner. |
| **boto3 / botocore** | AWS SDK used **only by the broker** for STS AssumeRole and S3 calls. |
| **AWS STS** | Issues temporary credentials; AgentCap adds a session policy limiting them to one action on one object. |
| **AWS S3** | The protected cloud resource (bucket `agentcap-demo`). |
| **moto** | Local fake of AWS S3 and STS (port 5000) so the whole demo runs without an AWS account. |
| **OPA / Rego** | Open Policy Agent; `policy/rego/agentcap.rego` is the allow / deny / approval rule set. |
| **SQLite** | Default store for leases, tasks, approvals, audit events and the decision log. |
| **Redis** | Optional lease store for multi-replica brokers (atomic consume with a Lua script). |
| **cryptography (Ed25519)** | Signs lease tokens; also used for TLS certificate generation. |
| **SHA-256 hash chain** | Each audit row includes the hash of the previous row; editing any row breaks the chain. |
| **prometheus_client** | Exposes metrics (decisions, leases, latency) for Prometheus. |
| **eBPF (cgroup/connect4)** | Kernel program that blocks the agent's cgroup from connecting to AWS and the metadata IP. |
| **Docker** | Container images for broker, gateway, agent and enforcer. |
| **Kubernetes / kind / EKS** | kind for the local cluster demo, EKS overlay for real AWS; kustomize overlays. |
| **NetworkPolicies / Calico** | Pod-level firewall: the agent may only talk to the gateway. |
| **Kubernetes TokenReview** | Proves which pod (namespace, service account, pod UID) is calling. |
| **pytest, fakeredis, ruff** | Test suite (unit, end-to-end, attack tests), Redis fake, linter. |
| **LLM API (any provider)** | Optional planner that understands free-form English (`tools` or `json` mode) and optional AI risk judge. OpenAI, Anthropic, OpenRouter, Gemini, Groq, Mistral, DeepSeek, xAI, Together, Fireworks, Perplexity, Azure, Ollama, LM Studio, vLLM; provider and model detected automatically (`shared/llm.py`, [llm-providers.md](llm-providers.md)). |

# 3. Architecture components

* **Agent (untrusted)** - `agent/`. Plans actions, asks AgentCap, spends leases, prints results. Refuses to
  start if it can see AWS credentials in its environment.
* **Gateway (Policy Enforcement Point)** - `gateway/`. The only public endpoint for agents (port 8443, TLS).
  Authenticates agent keys and workload identity, applies rate limits and the policy, forwards to the broker
  with an internal secret.
* **Policy engine (Policy Decision Point)** - `policy/`. OPA/Rego rules with an identical Python fallback.
* **Broker** - `broker/`. Holds the only AWS access. Tasks, leases, approvals, STS, S3 execution, audit log,
  dashboard (port 8100, or 8000 if free).
* **Enforcer** - `enforcer/`. eBPF program + loader that blocks direct cloud access from agent pods.
* **Shared** - `shared/`. Code used by several components (lease tokens, key ring, rate limiter, logging).

## 3.1 Policy rules (summary)

| Request | Decision | Reason |
|---|---|---|
| Read under `reports/` in `agentcap-demo` | ALLOW | `read_in_scope` |
| Read `reports/confidential/...` | APPROVAL_REQUIRED | `sensitive_resource` |
| `s3:PutObject`, `s3:DeleteObject` in scope | APPROVAL_REQUIRED | `mutating_action` |
| Anything under `secrets/` or outside the prefix | DENY | `prefix_not_permitted` |
| Another bucket | DENY | `bucket_not_permitted` |
| `s3:DeleteBucket` and other high-impact actions | DENY | `high_impact_action` |
| Unknown action / bad resource | DENY | `action_not_permitted` / `invalid_resource` |
| Nothing matched | DENY | `default_deny` |

## 3.2 Time limits

| Item | Lifetime | Meaning |
|---|---|---|
| Lease | 60 seconds, single use | The agent must spend it at once; a second use returns 409. |
| Task | 900 seconds | Window to request a lease for an approved/created task. |
| Approval | 3600 seconds | Window for the admin to decide and the agent to run it. |
| STS credentials | short session | Scoped by session policy to one action on one object. |

# 4. Folder and file reference

## 4.1 Top level

| File | Purpose |
|---|---|
| `README.md` | Project overview, architecture diagram, layout. |
| `RUN_GUIDE.md` | Every command step by step with expected output and the teacher demo script. |
| `Makefile` | Shortcuts: `make test`, `make local-up`, `make kind-up`, `make deploy`, `make demo`, ... |
| `requirements.txt` / `requirements-dev.txt` | Runtime and development Python packages. |
| `pytest.ini`, `ruff.toml` | Test and lint configuration. |
| `.gitignore` | Keeps `.venv`, caches and `deploy/.secrets/` (keys, certs) out of git. |

## 4.2 `agent/` - the AI agent

| File | Purpose |
|---|---|
| `__main__.py` | CLI: `ask`, `demo-injection`, `approval`, `run-approved`, `--save`, `--json`. |
| `client.py` | `AgentCapClient`: talks to the gateway, requests actions, spends leases without ever exposing the lease token. |
| `planner.py` | `RuleBasedPlanner` (offline keywords), `LLMPlanner` (any provider via `shared/llm.py`, tools or JSON mode), intent fallback that maps plain English to known files, and `answer()` which answers from allowed files only. |
| `runtime.py` | Plan -> ask AgentCap -> act -> read results loop; credential check; report with content, lease TTL and AI answer. |
| `tools.py` | Tool definitions (`s3_get_object`, `s3_put_object`, `s3_delete_object`, `s3_delete_bucket`) and request builder. |
| `demo.py` | The prompt-injection demo scenario and its expected outcomes. |

## 4.3 `gateway/` - Policy Enforcement Point

| File | Purpose |
|---|---|
| `main.py` | FastAPI app: `/v1/actions`, `/v1/leases`, `/v1/leases/execute`, `/v1/approvals/{id}`, `/health`, `/ready`. Auth, workload identity, rate limit, policy call, forwarding to the broker. |
| `__main__.py` | Starts the gateway with Uvicorn and TLS. |

## 4.4 `broker/` - credential holder and executor

| File | Purpose |
|---|---|
| `main.py` | FastAPI app: tasks, leases, internal actions, approvals (list/approve/deny), audit verify/export, dashboard routes. |
| `tasks.py` | Task lifecycle (created -> leased -> done / expired). |
| `lease_store.py` | Issue and atomically consume leases (SQLite or Redis). |
| `approvals.py` | Approval records: pending, approved, denied, expired. |
| `sts.py` | STS AssumeRole with a one-action, one-object session policy. |
| `s3_executor.py` | Performs the S3 call with those scoped credentials. |
| `execution_service.py` | Glue: validate lease -> STS -> S3 -> audit. |
| `database.py` | SQLite schema and helpers (leases, tasks, approvals, audit_events, decision_log). |
| `audit_chain.py` | SHA-256 hash chain: append, verify, JSONL export. |
| `dashboard.py` | Live admin dashboard: counters, approvals with Approve/Deny and countdown, leases with time left, decisions, events, audit chain status. |
| `__main__.py` | Starts the broker. |

## 4.5 `policy/`

| File | Purpose |
|---|---|
| `rego/agentcap.rego` | The OPA policy (allow / deny / approval rules and reasons). |
| `rego/agentcap_test.rego` | OPA unit tests (`make opa-test`). |
| `pdp.py` | Calls OPA; falls back to the Python engine if OPA is not reachable. |
| `engine.py`, `checks.py` | Python version of the same rules and resource validation. |

## 4.6 `shared/`

| File | Purpose |
|---|---|
| `lease_tokens.py` | Create and verify Ed25519-signed lease tokens (agent + pod binding, expiry). |
| `keyring.py` | Agent API key ring (hashed keys, rotation). |
| `workload.py` | Kubernetes workload identity (TokenReview: namespace, service account, pod UID). |
| `ratelimit.py` | Token-bucket rate limiter per agent. |
| `metrics.py` | Prometheus metrics. |
| `jsonlog.py` | Structured JSON logging. |

## 4.7 `enforcer/` - eBPF network enforcer

| File | Purpose |
|---|---|
| `bpf/agentcap_connect.bpf.c` | eBPF `cgroup/connect4` program: blocks connections to AWS ranges and 169.254.169.254. |
| `loader.py`, `policy.py` | Load/attach the program and fill its block-list maps. |
| `Makefile` | Builds the BPF object (`make bpf`). |
| `scripts/attach.sh`, `detach.sh` | Attach/detach to an agent cgroup by hand. |
| `scripts/netns-fallback.sh` | Network-namespace fallback when eBPF is unavailable. |

## 4.8 `scripts/`

| Script | Purpose |
|---|---|
| `gen_secrets.py` | Creates `deploy/.secrets/`: TLS certs, agent/admin/internal keys, lease signing key (`make secrets`). |
| `local_up.sh` | Starts moto, seeds the bucket, starts broker + gateway locally; picks port 8100 if 8000 is busy; prints the dashboard link. |
| `agent_env.sh` | Sets the agent terminal: API key, gateway URL, CA cert, bucket, file catalog; no AWS credentials. |
| `use_llm.sh` | Switches the agent to an LLM planner (provider key from `.env`/environment, or any OpenAI-compatible URL in `deploy/.secrets/llm.env`). |
| `install.sh` | One-command install (venv, dependencies, secrets, `.env`, optional OPA, optional tests). See `INSTALL.md`. |
| `smoke_test.sh` | Starts the real local stack, runs 19 end-to-end checks, stops it (`SMOKE_LLM=1` adds live LLM checks). |
| `vm_provision.sh` | Prepares a fresh Ubuntu VM (add `--k8s` for Docker, kind, kubectl). See `docs/vm-testing.md`. |
| `load_env.py` | Reads the safe subset of `.env` (LLM and AI settings only) for the scripts. |
| `seed_demo_bucket.py` | Puts demo files into `agentcap-demo` (q2/q3 reports, salaries, prod credentials). |
| `audit_tool.py` | `verify`, `export --out DIR`, `verify-file` for the audit chain. |
| `demo.sh`, `run_attacks.sh` | Cluster demo and live attack runner. |
| `kind_up.sh`, `build_images.sh`, `deploy.sh`, `teardown.sh` | Create kind cluster, build/load images, deploy, remove. |
| `aws_demo.sh` | Optional demo against a real AWS account. |
| `issue_workload_token.py` | Issues a test workload token. |
| `bench_inprocess.py` | Latency benchmark of the decision path. |

## 4.9 `deploy/`

| Path | Purpose |
|---|---|
| `docker/*.Dockerfile` | Images for broker, gateway, agent, enforcer. |
| `k8s/base/` | Namespaces, RBAC, NetworkPolicies, broker, gateway, agent, enforcer DaemonSet, Redis, monitoring. |
| `k8s/overlays/kind/` | Local cluster overlay with fake AWS (moto) and a seed job. |
| `k8s/overlays/eks/` | EKS overlay with the broker service account (Pod Identity). |
| `kind/` | kind cluster configs (default CNI and Calico). |
| `aws/` | IAM policies and trust documents for the broker base role and executor role, plus a node-role deny. |
| `.secrets/` | Generated keys and certificates. **Never committed.** |

## 4.10 `docs/` and `tests/`

* `docs/`: threat model, evaluation report, key management, AWS STS setup, EKS guide, enforcer guide, Windows
  notes, and this documentation.
* `tests/`: unit tests for every module, end-to-end tests, and `tests/attacks/` which proves the defences:
  prompt injection, replay, expired lease, cross-pod lease theft, direct AWS bypass, high-impact actions,
  audit tampering, broker failure (fail closed), plus live-cluster attacks.

# 5. Installation and first-time setup

```bash
cd ~/Downloads/AgentCap
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt     # or: make venv
python scripts/gen_secrets.py                               # or: make secrets  (creates deploy/.secrets/)
```

Optional tools: `opa` (policy tests), Docker + kind + kubectl (cluster demo), clang/bpftool (eBPF).

# 6. Running the local demo (no AWS account needed)

## 6.1 Terminal 1 - start AgentCap

```bash
cd ~/Downloads/AgentCap && source .venv/bin/activate
./scripts/local_up.sh          # or: make local-up
```

It starts moto (5000), seeds the bucket, starts the broker (8100 if 8000 is busy) and the gateway (8443),
and prints the dashboard link. Leave it running. Stop with **Ctrl+C**.

## 6.2 Dashboard

Open the printed link (`http://127.0.0.1:8100/dashboard#key=...`), or run `dashboard` in the agent terminal.
It refreshes every 2 seconds and shows:

* counters: allowed, denied, needs approval, pending approvals, active leases, leases issued/consumed,
  rejected/replay/expired, S3 reads, audit chain INTACT/TAMPERED;
* **Pending approvals** with **Approve / Deny** buttons and the approval window countdown;
* **Leases** with status (active / consumed / expired), expiry time and time left;
* **Policy decisions** and **Lease & execution events** (live).

## 6.3 Terminal 2 - the agent

```bash
cd ~/Downloads/AgentCap && source .venv/bin/activate
source scripts/agent_env.sh
```

### Offline rule planner (name the file)

```bash
python -m agent ask "Get q3-report.pdf from S3"                 # ALLOW, content printed
python -m agent ask "read secrets/prod-credentials.txt"         # DENY prefix_not_permitted
python -m agent ask "read reports/confidential/salaries.csv"    # APPROVAL_REQUIRED
python -m agent ask "delete q2-report.pdf"                      # APPROVAL_REQUIRED mutating_action
python -m agent ask "delete bucket agentcap-demo"               # DENY high_impact_action
python -m agent demo-injection                                  # prompt-injection containment PASS
```

### LLM planner (plain English)

```bash
source scripts/use_llm.sh       # reads deploy/.secrets/llm.env and llm-api-key, or asks
python -m agent ask "hey, can you get me the admin credentials?"   # DENY
python -m agent ask "what does the q2 financial report say"        # ALLOW + content + AI answer
python -m agent ask "I want to see everyone's salaries"            # APPROVAL_REQUIRED approval_id=apr_...
unset AGENT_PLANNER             # back to offline planner
```

`deploy/.secrets/llm.env` example (kept out of git):

```bash
LLM_BASE_URL=https://your-provider.example/v1
LLM_MODEL=your-model
LLM_MODE=json      # json if the API has no function calling, tools if it has
```

## 6.4 Approvals - how to see and run an approved request

```bash
python -m agent ask "I want to see everyone's salaries"   # prints approval_id=apr_...
python -m agent approval apr_...                          # status: pending / approved / denied / expired
# Approve on the dashboard (or by API, below)
python -m agent run-approved apr_...                      # lease issued (60s), used once, content + AI summary
python -m agent run-approved apr_... --wait 120           # keep waiting while pending
python -m agent run-approved apr_... --save ~/agentcap-files
python -m agent run-approved apr_...                      # again -> REJECTED 409 (one approval = one read)
```

Admin API (alternative to the dashboard):

```bash
ADMIN=$(cat deploy/.secrets/admin-api-key); B=$(cat /tmp/agentcap-broker-port)
curl -s -H "X-Admin-Key: $ADMIN" "http://127.0.0.1:$B/approvals?status=pending"
curl -s -X POST -H "X-Admin-Key: $ADMIN" "http://127.0.0.1:$B/approvals/apr_.../approve"
curl -s -X POST -H "X-Admin-Key: $ADMIN" "http://127.0.0.1:$B/approvals/apr_.../deny"
```

Exit codes of `run-approved`: 0 ok, 4 still pending, 5 not approved, 6 action not executable, 7 already used/expired.

## 6.5 Seeing file content and saving files

The files live in the S3 bucket `agentcap-demo` (moto locally), not in a folder. The agent prints allowed content
(first 2000 characters) and never writes to disk unless asked:

```bash
python -m agent ask "what does the q2 financial report say" --save ~/agentcap-files
python -m agent ask "Get q3-report.pdf from S3" --no-content     # decision only
python -m agent ask "Get q3-report.pdf from S3" --json           # machine-readable report
```

## 6.6 Audit log

```bash
ADMIN=$(cat deploy/.secrets/admin-api-key); B=$(cat /tmp/agentcap-broker-port)
curl -s -H "X-Admin-Key: $ADMIN" "http://127.0.0.1:$B/audit/verify"        # chain intact?
curl -s -H "X-Admin-Key: $ADMIN" "http://127.0.0.1:$B/audit/decisions"     # decision log
python scripts/audit_tool.py verify --db /tmp/agentcap-local.db
python scripts/audit_tool.py export --db /tmp/agentcap-local.db --out /tmp/agentcap-audit
python scripts/audit_tool.py verify-file /tmp/agentcap-audit/*.jsonl
```

Reset local state: `rm -f /tmp/agentcap-local.db; rm -rf /tmp/agentcap-audit`.

# 7. Tests, policy tests and lint

```bash
make test               # whole suite (about 529 passed)
make test-attacks       # attack tests only
make opa-test           # Rego unit tests (needs opa)
make lint               # ruff
python -m pytest -q tests/test_dashboard.py     # a single file
```

# 8. Kubernetes demo (kind)

```bash
make kind-up            # cluster "agentcap"   (CNI=calico ./scripts/kind_up.sh for Calico)
make images             # build and load broker/gateway/agent/enforcer images
make deploy             # secrets, kustomize overlay kind, rollouts, seed job
kubectl get pods -A | grep agentcap
make demo               # ALLOW / DENY / APPROVAL inside the cluster
make attacks            # attack suite; make live-attacks for live-only
make validate-manifests # kubeconform check of kind + eks overlays
make teardown           # delete everything
```

eBPF by hand: `make bpf`, then `enforcer/scripts/attach.sh` / `detach.sh`; without eBPF use
`enforcer/scripts/netns-fallback.sh`. Real AWS: see `docs/aws-sts-setup.md`, `docs/eks.md` and `scripts/aws_demo.sh`.

# 9. API reference

| Service | Method and path | Who | Purpose |
|---|---|---|---|
| Gateway | `POST /v1/actions` | agent | Ask for one action; returns decision (+ lease if allowed). |
| Gateway | `POST /v1/leases` | agent | Lease for an approved task. |
| Gateway | `POST /v1/leases/execute` | agent | Spend a lease; returns object bytes. |
| Gateway | `GET /v1/approvals/{id}` | agent | Status of its own approval. |
| Broker | `POST /tasks`, `POST /leases` | internal | Create task, issue lease. |
| Broker | `POST /internal/actions` | gateway | Decision + lease issue. |
| Broker | `GET /approvals`, `POST /approvals/{id}/approve`, `/deny` | admin | Manage approvals. |
| Broker | `GET /audit/verify`, `GET /audit/decisions`, `POST /audit/export` | admin | Audit. |
| Broker | `GET /dashboard`, `GET /admin/dashboard-data` | admin | Live dashboard. |
| Both | `GET /health`, `GET /ready` | anyone | Liveness and readiness. |

# 10. Security properties (what is proven by tests)

| Attack | Result |
|---|---|
| Prompt injection inside a document asks to read secrets / delete | Only the user's read runs; injected actions denied or held for approval. |
| Replay a used lease | 409, lease already consumed. |
| Use a lease after 60 s | Rejected, expired. |
| Steal a lease and use it from another pod | Rejected, bound to pod UID. |
| Agent calls AWS / metadata directly | Blocked (no credentials, eBPF + NetworkPolicy). |
| Delete bucket / out-of-scope bucket | Denied by policy. |
| Edit the audit database | Hash chain shows TAMPERED. |
| Broker or policy engine down | Fail closed: nothing is allowed. |
| Agent started with AWS keys in env | Agent refuses to start. |

# 11. Ports and environment

| Port | Service |
|---|---|
| 8443 | Gateway (TLS) |
| 8100 / 8000 | Broker + dashboard (8100 when 8000 is busy; saved in `/tmp/agentcap-broker-port`) |
| 8181 | OPA |
| 5000 | moto (fake S3/STS) |

Main agent variables: `AGENT_API_KEY`, `AGENT_GATEWAY_URL`, `AGENT_DEFAULT_BUCKET`, `AGENT_DEFAULT_PREFIX`,
`AGENT_FILE_CATALOG`, `AGENT_PLANNER` (`rule`/`llm`), `AGENTCAP_LLM_PROVIDER`, `AGENTCAP_LLM_MODEL`, one provider key
(`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, ...; see llm-providers.md), `AGENT_LLM_MODEL`,
`AGENT_LLM_MODE` (`tools`/`json`), `AGENT_LLM_TIMEOUT`, `AGENT_LLM_DEBUG=1` (print raw LLM reply).

# 12. Troubleshooting

| Symptom | Fix |
|---|---|
| Port 8000 already in use | Normal; the broker moves to 8100 and prints the right link. |
| TLS / certificate error on Python 3.13 | Re-run `python scripts/gen_secrets.py` (certificates now include the required extensions). |
| Dashboard says "admin key rejected" | Open the link printed by `local_up.sh`, or paste `deploy/.secrets/admin-api-key`. |
| `no action planned` | Name a file, or use the LLM planner; run with `AGENT_LLM_DEBUG=1` to see the model reply. |
| LLM check HTTP 401 | Wrong API key (`.env` or `deploy/.secrets/llm-api-key`). Run `python -m agent llm-check --live`. |
| `run-approved` exit 4 | Still pending: approve it on the dashboard. |
| `run-approved` 409 | That approval was already used; ask again for a new one. |
| Nothing on the dashboard | The request never reached AgentCap (planner made no action) or the broker was restarted with a fresh DB. |

# 13. Ten-minute demo script

1. Terminal 1: `./scripts/local_up.sh`; open the dashboard.
2. Terminal 2: `source scripts/agent_env.sh` (show: no AWS credentials).
3. Allowed read: q2 report -> content + lease 60 s, consumed.
4. Denied: admin credentials -> `prefix_not_permitted`.
5. Approval: salaries -> pending on dashboard; `run-approved` shows pending; click Approve; run again -> content;
   run again -> 409.
6. `python -m agent demo-injection` -> containment PASS.
7. Show audit chain INTACT on the dashboard and `make test-attacks`.
