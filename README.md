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

> **Running it / demo:** every command step by step, with expected outputs and a teacher demo script, is in
> [`RUN_GUIDE.md`](RUN_GUIDE.md).

## Repository layout

| Path | What it is |
|---|---|
| `agent/` | Agent runtime: rule-based (default, offline) or OpenAI-compatible LLM planner, tool routing, AgentCap client, CLI, prompt-injection demo |
| `gateway/` | Policy enforcement point (FastAPI): key ring, workload identity, rate limiting, PDP call, lease pre-verification, forwarding |
| `policy/` | `rego/agentcap.rego` (+ `opa test` suite), `engine.py` Python mirror, `pdp.py` OPA client with fail-closed fallback, `checks.py` broker baseline |
| `broker/` | Tasks, approvals, signed leases, SQLite/Redis lease stores, STS-scoped S3 executor, hash-chained audit, admin API |
| `shared/` | Key ring, Ed25519 lease tokens, workload identity verifiers, metrics, JSON logging, rate limiter |
| `enforcer/` | eBPF `cgroup/connect4/6` + `sendmsg4/6` program, loader DaemonSet, nftables/iptables fallback |
| `deploy/` | Dockerfiles, kind config, Kustomize base + `kind` and `eks` overlays, IAM policy JSON |
| `scripts/` | Secrets/cert generation, kind bring-up, deploy, demo, attack runner, local run, AWS demo, audit tool, benchmark |
| `tests/` | Unit/integration tests; `tests/attacks/` = repeatable attack suite (in-process + `live/` for clusters) |
| `docs/` | Threat model, evaluation report, AWS STS setup, EKS, enforcer, key management, original Windows walkthrough |

## Quickstart 1: local (Ubuntu, no cluster, no AWS account)

```bash
sudo apt-get update && sudo apt-get install -y python3.12-venv python3-pip
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt

python -m pytest -q                      # full suite incl. in-process attack suite
# optional: OPA for policy tests and a real PDP
curl -L -o ~/.local/bin/opa https://openpolicyagent.org/downloads/latest/opa_linux_amd64_static && chmod +x ~/.local/bin/opa
opa test policy/rego -v

./scripts/local_up.sh                    # broker :8000, TLS gateway :8443, OPA :8181, moto S3/STS :5000
```

`local_up.sh` prints the agent environment to paste into a **second shell that has no AWS variables**:

```bash
python -m agent ask "Get q3-report.pdf from S3"
python -m agent demo-injection           # poisoned report tries to steal secrets + delete the bucket
python -m agent ask "read reports/confidential/salaries.csv"   # → approval_required
curl -s -X POST -H "X-Admin-Key: $(cat deploy/.secrets/admin-api-key)" \
     http://127.0.0.1:8000/approvals/<approval_id>/approve
python -m agent approval <approval_id>   # → approved + task_id
curl -s -H "X-Admin-Key: $(cat deploy/.secrets/admin-api-key)" http://127.0.0.1:8000/audit/verify
```

To use a real LLM planner: `export AGENT_PLANNER=llm OPENAI_API_KEY=... [OPENAI_BASE_URL=... AGENT_LLM_MODEL=...]`.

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
| `AGENT_PLANNER`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `AGENT_LLM_MODEL`, `AGENT_DEFAULT_BUCKET`, `AGENT_DEFAULT_PREFIX` | agent | Planner |
| `LOG_FORMAT`, `LOG_LEVEL` | all | `json` (default) structured logs |

Never commit real keys: `scripts/gen_secrets.py` writes everything to `deploy/.secrets/` (git-ignored).

## Security properties and evidence

- Run guide (install, tests, local + kind demos, live attacks, teacher demo): [`RUN_GUIDE.md`](RUN_GUIDE.md)
- Threat model with per-threat status: [`docs/threat-model.md`](docs/threat-model.md)
- Final evaluation report (method, attack results, metrics, limitations): [`docs/evaluation-report.md`](docs/evaluation-report.md)
- Attack suite: [`tests/attacks/`](tests/attacks/) — `make test-attacks` (in-process) / `make live-attacks` (cluster)

## Windows

The original PowerShell walkthrough of the single-broker MVP is kept in [`docs/windows-powershell.md`](docs/windows-powershell.md).
