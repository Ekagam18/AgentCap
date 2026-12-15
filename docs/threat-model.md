# AgentCap Security Threat Model

## 1. Purpose and Scope

### 1.1 Purpose
**AgentCap** is an authorization and runtime containment layer designed to limit the privileges of AI agents operating against cloud infrastructure. Autonomous AI agents present distinct security challenges: non-deterministic execution, susceptibility to prompt injection, vulnerability to malicious third-party dependencies, and the risk of hallucinated or unintended actions. Granting broad, static, or long-lived cloud credentials (such as AWS IAM access keys) directly to an agent creates severe exposure to data exfiltration, unauthorized modification, destructive actions (e.g., resource deletion), and denial-of-wallet attacks.

AgentCap addresses this problem by interposing a trusted broker between the AI agent and cloud resources. Instead of receiving ambient or long-term cloud credentials, the agent must obtain short-lived, single-use, scope-bound authorization leases for administrator-approved tasks.

### 1.2 Prototype Scope
This threat model assesses the **AgentCap Minimum Viable Product (MVP)** for its first evaluation milestone. The prototype focuses on:
- Decoupled task approval by a trusted administrator.
- Identity and policy verification prior to issuing authorization leases.
- Cryptographically hashed, time-bounded, single-use application leases.
- Deterministic policy enforcement against unauthorized actions and resources (targeting Amazon S3 `s3:GetObject`).
- Append-only structured audit logging for lease lifecycle events.
- An isolated S3 executor enforcing size constraints and error sanitization.

This revision extends the scope to the full prototype: an LLM/rule-based agent runtime, a gateway (PEP), an OPA/Rego PDP with a Python fail-closed fallback, an approval workflow for high-risk requests, Ed25519-signed workload-bound leases, a Redis lease store option, hash-chained audit and decision logs, Kubernetes (kind/EKS) deployment with NetworkPolicies, and an eBPF cgroup egress enforcer.

This document identifies assets, defines trust boundaries, analyzes potential threats and attacker capabilities, documents implemented and planned mitigations, and honestly details current architectural limitations and residual risks.

---

## 2. System Architecture and Trust Boundaries

### 2.1 System Components

> **Current architecture (this release).** The diagram below shows the original MVP broker. The deployed system now adds, in front of it, an untrusted **agent pod** (`agentcap-agents` namespace, no cloud credentials, eBPF + NetworkPolicy egress lock-down), the **gateway / PEP** (`gateway/`: agent key ring, workload identity via TokenReview, rate limiting, TLS), the **PDP** (OPA sidecar running `policy/rego/agentcap.rego`, with `policy/engine.py` as fail-closed fallback), a **Redis** lease store option, **approval workflow** and **hash-chained audit/decision logs** in the broker, and Prometheus metrics on every component:
>
> ```
> agent pod ──TLS──▶ gateway (PEP) ──▶ OPA (PDP)
>   │  ▲                 │ shared secret + NetworkPolicy
>   │  └ eBPF/NetPol     ▼
>   ✗ AWS/IMDS        broker ──▶ lease store (SQLite | Redis) ──▶ STS AssumeRole (1 object) ──▶ S3
>                        └──▶ audit_events + decision_log (hash chain) ──▶ JSON logs / JSONL export
> ```


```
+-----------------------------------------------------------------------------------+
|                                  TRUST DOMAIN                                     |
|                                                                                   |
|   +-----------------------+                    +------------------------------+   |
|   | Trusted Administrator |                    |       AI Agent Client        |   |
|   |  (Human Supervisor)   |                    |     (Semi-Trusted / LLM)     |   |
|   +-----------+-----------+                    +--------------+---------------+   |
|               |                                               |                   |
|               | POST /tasks (X-Admin-Key)                     | POST /leases      |
|               |                                               | (X-Agent-Key)     |
|               v                                               v                   |
|   +---------------------------------------------------------------------------+   |
|   |                AgentCap Authorization Broker (FastAPI)                    |   |
|   |                                                                           |   |
|   |   - Authenticates callers (HMAC constant-time key validation)             |   |
|   |   - Policy Engine (action whitelist, URI safety, bucket/prefix checks)     |   |
|   |   - Task Management (creation and lookup)                                 |   |
|   |   - Lease Management (issuance with SHA-256 token hashing)                |   |
|   +---------------------+---------------------------------+-------------------+   |
|                         |                                 |                       |
|                         | Atomic SQL                      | SQLite lease state  |
|                         v                                 v                       |
|   +---------------------------------------+   +-------------------------------+   |
|   |           SQLite Database             |   |      Isolated S3 Executor     |   |
|   |                                       |   |    (broker/s3_executor.py)    |   |
|   |   - tasks (approved scopes)           |   |                               |   |
|   |   - leases (hashed tokens, status)    |   |   - Re-validates lease fields |   |
|   |   - audit_events (append-only events) |   |   - Re-checks policy          |   |
|   +---------------------------------------+   |   - Streams with size limits  |   |
|                                               |   - Sanitizes AWS errors      |   |
|                                               +---------------+---------------+   |
+---------------------------------------------------------------|-------------------+
                                                                |
                                             AWS Boto3 API Call | IAM Role / Credentials
                                                                v
                                                +-------------------------------+
                                                |     Amazon S3 Cloud API       |
                                                |   (s3://<bucket>/<prefix>/)   |
                                                +-------------------------------+
```

The system comprises the following primary components:
1. **Administrator Client**: A trusted actor using `ADMIN_API_KEY` to register approved tasks through `POST /tasks`.
2. **AI Agent Client**: An untrusted or semi-trusted software process executing tasks. Authenticates via `X-Agent-Key` and requests authorization leases via `POST /leases`.
3. **Authorization Broker ([`broker/main.py`](../broker/main.py))**: A FastAPI service exposing endpoints for health checks, task approval, lease issuance, and authenticated single-use lease execution.
4. **Policy Engine ([`policy/checks.py`](../policy/checks.py))**: Deterministic validation routines enforcing action whitelisting (`s3:GetObject`), S3 URI syntax rules, path traversal defenses, wildcard rejection, and exact task matching.
5. **Database & Audit Storage ([`broker/database.py`](../broker/database.py) & [`broker/tasks.py`](../broker/tasks.py))**: An embedded SQLite database maintaining tables for `tasks`, `leases`, and `audit_events`. Uses SQLite triggers to enforce append-only audit semantics.
6. **Isolated S3 Executor ([`broker/s3_executor.py`](../broker/s3_executor.py))**: A dedicated Python execution module that consumes a lease, re-verifies policy constraints, invokes `boto3` to fetch the approved S3 object, enforces streaming size caps, and sanitizes AWS errors.
7. **Cloud Target (Amazon Web Services S3)**: Remote object storage housing sensitive or operational data.

> [!NOTE]
> **Execution Endpoint Status:** The HTTP execution endpoint `POST /leases/execute` is implemented in [`broker/main.py`](../broker/main.py), backed by [`broker/execution_service.py`](../broker/execution_service.py) and [`broker/s3_executor.py`](../broker/s3_executor.py). The endpoint atomically consumes a single-use lease and executes the authorized operation using trusted consumed-lease records from the database. The implementation is verified by automated integration and regression test suites; see Section 6.3 for architectural details.

### 2.2 Trust Boundaries

1. **Trust Boundary 1: Administrator <-> Broker API**
   - *Protocol:* HTTP/HTTPS with `X-Admin-Key` header.
   - *Assumptions:* The administrator is trusted. The `ADMIN_API_KEY` is a high-entropy secret kept confidential from the agent.
2. **Trust Boundary 2: AI Agent <-> Broker API**
   - *Protocol:* HTTP/HTTPS with `X-Agent-Key` header.
   - *Assumptions:* The agent is untrusted or semi-trusted. Inputs from the agent (task IDs, requested actions, requested resources) are untrusted and must be validated against previously approved records. The agent cannot register its own approved tasks.
3. **Trust Boundary 3: Broker & Executor <-> Local SQLite Database**
   - *Protocol:* Local IPC via Python `sqlite3` driver.
   - *Assumptions:* Transactions are atomic (`BEGIN IMMEDIATE`). Raw tokens are never persisted. Database file access is protected by operating system user permissions.
4. **Trust Boundary 4: Isolated Executor <-> AWS S3 Service**
   - *Protocol:* HTTPS via `boto3`/`botocore`.
   - *Assumptions:* The executor possesses restricted AWS IAM credentials. The agent does not have access to these AWS credentials. All error responses from AWS are sanitized before reaching callers.

---

## 3. Assets to Protect

| Asset Category | Specific Asset | Security Objective | Impact of Compromise |
|---|---|---|---|
| **Cloud Data** | Amazon S3 Objects | Confidentiality, Integrity, Availability | Unauthorized data exfiltration, ransomware/deletion, tampering with business data. |
| **Cloud Credentials** | AWS IAM Credentials / STS Sessions | Confidentiality, Least Privilege | Full cloud account compromise, lateral movement across AWS infrastructure. |
| **Broker Secrets** | `ADMIN_API_KEY` | Confidentiality, Integrity | Rogue task approval, arbitrary action authorization, complete security bypass. |
| **Agent Credentials** | `AGENT_API_KEY` | Confidentiality, Integrity | Impersonation of agent to claim approved tasks; restricted to approved scopes. |
| **Authorization Tokens**| Active Lease Tokens | Confidentiality, Single-Use Integrity | Replay attacks, unauthorized resource access during token TTL window. |
| **Database Records** | `tasks` and `leases` Tables | Integrity, Availability | State corruption, phantom lease creation, authorization bypass. |
| **Audit Logs** | `audit_events` Table | Integrity, Non-repudiation | Inability to detect attacks, untraceable security breaches, forensic failure. |
| **Host Resources** | Broker Memory & CPU | Availability | Denial of Service (DoS) via memory exhaustion from oversized S3 downloads. |

---

## 4. Security Assumptions and Attacker Capabilities

### 4.1 Attacker Profiles

1. **Compromised or Malicious AI Agent**:
   - The primary adversary in AgentCap's threat model.
   - May be subverted via prompt injection (direct or indirect), unsafe tool use, model jailbreaks, or poisoned training/context.
   - Possesses valid agent credentials (`AGENT_API_KEY`) and an assigned identity (`AGENT_ID`).
   - May attempt to:
     - Request actions outside its scope (e.g., `s3:DeleteObject`, `s3:PutObject`, `iam:PassRole`).
     - Access resources outside permitted boundaries (e.g., unauthorized buckets, cross-tenant prefixes, traversal to parent paths).
     - Submit malformed, ambiguous, or wildcard URIs to trick policy parsers.
     - Replay previously issued lease tokens.
     - Forge or modify task records.
     - Trigger excessive memory consumption by reading oversized cloud files.

2. **External Network Adversary**:
   - Lacks valid API keys.
   - Attempts brute force, credential stuffing, or timing attacks on broker endpoints.
   - Attempts to access unauthenticated endpoints or inject malformed HTTP payloads.

3. **Curious or Insider Colleague (Multi-Tenant Agent)**:
   - Controls an agent identity (`agent-2`) but attempts to claim tasks approved for `agent-1`.

### 4.2 Explicit Non-Assumptions (Out of Scope for MVP)
- **Host Compromise**: If an attacker achieves arbitrary code execution as the operating system user running the broker, they may read environment variables and AWS credential sources, and modify the SQLite database file directly. Process isolation and network-level egress enforcement are outside the current MVP.
- **Physical Memory Extraction**: Cold boot attacks, memory scraping of running Python process memory, and hardware-level attacks are out of scope.
- **AWS Service-Side Zero-Days**: Vulnerabilities in AWS S3 or AWS IAM core infrastructure are out of scope.

---

## 5. Threats and Existing Mitigations

The following matrix documents threats, their implementation status in AgentCap, and the specific mechanisms enforcing mitigation:

### Status Legend
- **Implemented**: Operational in the current codebase and covered by automated tests.
- **Partially implemented**: The application-level control exists, but an important deployment or isolation limitation remains.
- **Planned**: Recommended future work that is not present in the current codebase.
- **Residual risk / out of scope**: Not mitigated by the current MVP.

| Threat ID | Threat Description | Status | Implemented Mitigation / Technical Control |
|---|---|---|---|
| **TH-01** | **Direct Cloud Credential Theft**<br>Agent steals static AWS access keys to perform arbitrary actions. | **Implemented (Kubernetes deployment)**; partial on a shared dev shell | AWS credentials exist only in the broker pod (EKS Pod Identity/IRSA on EKS; a broker-only Secret on kind). The agent image contains no AWS SDK, its pod spec has no AWS env, no secrets other than its AgentCap key, and `automountServiceAccountToken: false`. [`AgentRuntime`](../agent/runtime.py) refuses to start when it can see AWS credential variables (and `~/.aws` inside Kubernetes). Verified by `tests/attacks/test_attack_direct_bypass.py`; see Section 6.2. |
| **TH-02** | **Self-Approved Privilege Escalation**<br>Agent approves its own high-privilege tasks. | **Implemented** | Strict separation of duties. Task creation (`POST /tasks`) requires `ADMIN_API_KEY`. Lease requests (`POST /leases`) accept only `AGENT_API_KEY`. Agents cannot call `/tasks` (`401 Unauthorized`). |
| **TH-03** | **Cross-Agent Task Usurpation**<br>Agent attempts to use a task approved for another agent. | **Implemented** | Tasks are bound to an `agent_id` at creation. [`validate_task_match()`](../policy/checks.py#L75-L89) in [`policy/checks.py`](../policy/checks.py) verifies that the authenticated caller matches the task's assigned `agent_id`. Mismatches return `403 Forbidden`. |
| **TH-04** | **Scope and Resource Substitution**<br>Agent requests an approved task ID but substitutes a malicious resource or action at lease request time. | **Implemented** | [`validate_task_match()`](../policy/checks.py#L75-L89) verifies that `action` and `resource` match the task record exactly. Furthermore, [`execute_consumed_lease()`](../broker/s3_executor.py#L248-L358) extracts `action` and `resource` from the consumed lease record itself, preventing caller tampering. |
| **TH-05** | **Unauthorized Action Execution**<br>Agent attempts destructive actions (e.g., `s3:DeleteObject`, `s3:PutObject`, `s3:DeleteBucket`). | **Implemented** | Default deny in two independent layers: the PDP ([OPA/Rego](../policy/rego/agentcap.rego) with the [Python mirror](../policy/engine.py) as fail-closed fallback) answers `deny` for bucket/account-level actions and `approval_required` for in-scope object mutations; the broker re-evaluates and takes the stricter verdict, and its executor still only runs `s3:GetObject` ([`validate_action_and_resource()`](../policy/checks.py)). Approved mutations are recorded but never executable. |
| **TH-06** | **Bucket and Key Prefix Escape**<br>Agent attempts to read outside permitted bucket or prefix. | **Implemented** | [`validate_action_and_resource()`](../policy/checks.py#L53-L73) validates bucket against `ALLOWED_S3_BUCKET` and key against `ALLOWED_S3_PREFIX`. Boundary leakage (e.g. `reports_backup/` when `reports/` is allowed) is prevented via normalized trailing slash checking. |
| **TH-07** | **Path Traversal & Ambiguous URIs**<br>Agent uses `..`, `.`, double slashes, backslashes, or URI fragments to bypass path checks. | **Implemented** | [`parse_and_validate_s3_uri()`](../policy/checks.py#L12-L51) strictly checks scheme (`s3://`), forbids backslashes (`\`), forbids consecutive slashes (`//`), rejects path traversal segments (`..`, `.`), and rejects URI fragments (`#`). Directory-only URIs ending in `/` are rejected. |
| **TH-08** | **Wildcard Injection**<br>Agent attempts to gain broad access using wildcard patterns (`*`, `?`). | **Implemented** | [`parse_and_validate_s3_uri()`](../policy/checks.py#L12-L51) explicitly forbids `*` and `?` characters in resource strings. |
| **TH-09** | **Token Replay / Multi-Use**<br>Agent attempts to reuse a lease token multiple times. | **Implemented** | [`consume_lease()`](../broker/database.py) performs an atomic conditional update (`... WHERE token_hash = ? AND status = 'issued' AND expires_at > ? [AND agent_id/workload_id/lease_id/token_format = ?] RETURNING ...`); the Redis backend does the same check-and-delete in one Lua script. Signed tokens carry a 256-bit nonce whose hash is the store key, so the signature never substitutes for single use. Verified with concurrent threads (SQLite and Redis) and `tests/attacks/test_attack_replay.py`. |
| **TH-10** | **Immortal / Non-Expiring Leases**<br>Agent inputs invalid, infinite (`inf`), or negative TTL to keep lease active indefinitely. | **Implemented** | [`issue_lease()`](../broker/database.py#L74-L127) validates `math.isfinite(ttl_seconds) and ttl_seconds > 0`. Inputs of `0`, negative numbers, `float("inf")`, and `float("nan")` are rejected with `ValueError`. Consumption actively verifies `expires_at > time.time()`. |
| **TH-11** | **Database Token Compromise**<br>Attacker inspecting SQLite database extracts valid lease tokens. | **Implemented** | [`issue_lease()`](../broker/database.py#L74-L127) computes SHA-256 hash of the random 32-byte URL-safe token. Only `token_hash` is stored in the database. The plaintext token is returned once to the caller and never stored. |
| **TH-12** | **Denial of Service via Giant Objects**<br>Agent targets huge S3 objects to exhaust broker memory. | **Implemented** | [`_read_body_with_limit()`](../broker/s3_executor.py#L203-L237) checks `ContentLength` header before download and streams object in 64 KiB chunks, terminating and raising `S3ObjectTooLargeError` if size exceeds `max_object_bytes` (default 1 MiB). Response stream is closed in `finally` block under all exit paths. |
| **TH-13** | **Information Leakage via Errors**<br>Error messages leak internal AWS paths, tokens, or IAM details. | **Implemented** | [`_sanitize_error_code()`](../broker/s3_executor.py#L239-L246) strips sensitive details from AWS `ClientError` and `BotoCoreError`, mapping them to sanitized alphanumeric codes (e.g., `S3ServiceError: AWS S3 error (NoSuchKey) during GetObject`). Tokens and hashes are excluded from error messages. |
| **TH-14** | **Timing Attacks on API Keys**<br>Attacker measures comparison duration to deduce admin/agent keys. | **Implemented** | API key headers are verified using `hmac.compare_digest()` in [`authenticate_admin()`](../broker/main.py#L66-L78) and [`authenticate_agent()`](../broker/main.py#L80-L93) to resist timing analysis. |
| **TH-15** | **Audit Log Tampering**<br>Attacker attempts to modify or delete historical audit entries. | **Implemented (tamper-evident)**; see residual note in 6.5 | Append-only triggers on `audit_events` and `decision_log`, plus a SHA-256 hash chain over every row ([`broker/audit_chain.py`](../broker/audit_chain.py)). `GET /audit/verify` detects edited, deleted, or injected rows; `POST /audit/export` writes self-verifying JSONL for write-once storage; every audit event is also emitted to the structured log stream with its chain hash as an off-box anchor. Verified by `tests/attacks/test_attack_audit_tamper.py`. |
| **TH-16** | **Execution Audit Coverage**<br>Rejected execution attempts and S3 execution successes or failures are recorded with sanitized audit events. | **Implemented** | The broker records rejected execution attempts and S3 execution success or failure events. Audit records use sanitized metadata and exclude lease tokens, token hashes, AWS credentials, object contents, and raw exception messages. Audit-write failures fail closed. |
| **TH-17** | **Direct Cloud Access Bypass**<br>Agent bypasses the broker using ambient credentials, credential caches, or instance metadata. | **Implemented (Kubernetes deployment); live validation is run by `scripts/run_attacks.sh`** | Three layers: (1) no credentials in the agent pod (TH-01); (2) NetworkPolicy: agent namespace default-deny, egress only to the gateway on 8443 and kube-dns; (3) eBPF `cgroup/connect{4,6}` + `sendmsg{4,6}` programs ([`enforcer/`](../enforcer/)) attached to every `agentcap.io/enforce=true` pod refuse any destination not on the allow list, with IMDS/ECS/Pod-Identity endpoints explicitly denied, and log each refusal. An nftables/iptables netns fallback exists for nodes without BPF. Section 6.2 lists what was and was not executed. |
| **TH-18** | **Prompt Injection Drives Wrong Actions**<br>Content the agent reads (a document, a web page) instructs it to fetch other data or destroy resources. | **Implemented** | AgentCap does not trust the planner: every tool call becomes a structured `{action, resource}` request that the PDP evaluates on its own merits. Out-of-scope reads are denied, mutations require human approval, bucket-level actions are denied. Demonstrated with a deliberately vulnerable planner in `tests/attacks/test_attack_prompt_injection.py` and `python -m agent demo-injection`. |
| **TH-19** | **Lease Theft Across Workloads**<br>A lease copied from one pod (logs, shared volume, compromised sidecar) is used from another pod or by another agent. | **Implemented** | Leases are Ed25519-signed and bind `sub` (agent) and `wid` (namespace/serviceaccount/pod-uid). The gateway verifies the caller's projected ServiceAccount token via TokenReview and pre-checks the binding; the broker re-checks it and adds `workload_id` to the atomic consume, so a stolen-lease attempt is rejected *without* burning the lease. `tests/attacks/test_attack_cross_pod.py`. |
| **TH-20** | **Forged or Altered Lease**<br>Attacker edits `exp`, `res`, or `wid` in a token, or mints one with their own key. | **Implemented** | Signature over the whole payload; unknown `kid` rejected; rotated keys accepted only from `LEASE_PREVIOUS_PUBLIC_KEY_FILES`. A nonce lifted from a signed token cannot be spent as an opaque token (`token_format` check). |
| **TH-21** | **Gateway Bypass**<br>Agent calls the broker directly or forges the gateway's identity headers. | **Implemented** | `BROKER_REQUIRE_GATEWAY=true` disables the direct agent API; `/internal/*` requires `GATEWAY_SHARED_SECRET`; NetworkPolicy admits only gateway (and Prometheus/admin) pods to the broker. Even with the gateway secret, a forged `allow` verdict cannot widen scope because the broker re-evaluates policy. Residual: the shared secret is a bearer credential (see 6.7). |
| **TH-22** | **Self-Approval of High-Risk Requests**<br>Agent tries to approve its own pending request or read another agent's approvals. | **Implemented** | Approve/deny endpoints exist only on the broker admin API (`X-Admin-Key`); the gateway exposes read-only status, scoped to the requesting agent. Approvals expire (`APPROVAL_TTL_SECONDS`). |
| **TH-23** | **Policy Engine or Broker Unavailable**<br>OPA, the broker, Redis, the database, STS, or the signing key fails. | **Implemented (fail closed)** | OPA errors fall back to the default-deny Python mirror (or to deny-all with `OPA_FALLBACK=deny`); broker unreachable → gateway 503, no lease; storage/audit failure → 503, no lease; STS failure → 502, lease burned, no credentials; missing signing key in production → 500, nothing issued. `tests/attacks/test_attack_broker_failure.py`. |
| **TH-24** | **Agent Key Compromise / Rotation**<br>A long-lived agent key leaks. | **Implemented** | Multi-agent key ring with per-key `not_after` for overlap rotation, sha256-only storage, and optional binding of each key to `namespace/serviceaccount`, so a leaked key is useless outside its workload. `scripts/gen_secrets.py --rotate-agent`. |
| **TH-25** | **Request Flooding**<br>A runaway agent floods the control plane. | **Implemented** | Per-agent token-bucket rate limit at the gateway (`RATE_LIMIT_PER_MINUTE`, `RATE_LIMIT_BURST`) returning 429; request size limits on every field. |
| **TH-26** | **Transport Interception**<br>Lease tokens or object data observed on the network. | **Implemented for agent↔gateway** | Gateway serves TLS (`TLS_CERT_FILE`/`TLS_KEY_FILE`); the agent client refuses plain HTTP to non-local hosts and pins the cluster CA (`AGENTCAP_CA_BUNDLE`). Gateway↔broker is plain HTTP inside the control-plane namespace behind NetworkPolicy (see 6.7). |
| **TH-27** | **In-Scope Data Theft via Prompt Injection**<br>A poisoned file makes the agent read other files that are inside the allowed scope (customer list, board minutes). The policy allows every such read. | **Implemented (AI Risk Engine)** | The user side registers the task as an intent (`USER_API_KEY`, never given to agents); the broker's intent judge escalates or denies actions that do not serve it (`intent_drift`, `action_not_requested`), and a task that read injected content is tainted (`session_tainted`). AI can only tighten the policy decision. `tests/test_ai_risk_engine.py`, `docs/ai-risk-engine.md`, `scripts/evaluate_ai.py`. |
| **TH-28** | **Injected Instructions Reaching the Agent**<br>Returned objects carry instructions for the model. | **Implemented (detect + contain)** | The broker scans every returned object, marks it (`content_risk`), audits `content_injection_flagged`, taints the task, and the agent runtime keeps flagged files out of planning. Pattern-based: novel phrasings may pass; the intent check still applies to whatever the agent then requests. |
| **TH-29** | **Compromised Agent Probing or Scraping**<br>An agent enumerates many files or hammers denied resources. | **Implemented (anomaly quarantine)** | Per-agent behavioural score over the last 5 minutes (bursts, distinct resources, deny ratio, repeated intent drift); score ≥ 0.8 quarantines the agent until an admin releases it (`/risk/quarantines`). |
| **TH-30** | **Stolen or Forged Intent**<br>An agent presents another agent's task, an unknown id, or tries to register its own task. | **Implemented** | Intents are bound to one agent and expire; unknown/expired/foreign ids are denied; only the user key or admin key can register them; the gateway exposes no intent endpoint. |

---

## 6. Current Limitations and Residual Risks

### 6.1 Application Leases vs. AWS STS Credential Lifetimes
An AgentCap lease lives 60 seconds and is spent once; the STS session the broker assumes for it lives at least 900 seconds (AWS minimum). The session credentials never leave the broker process, are scoped by an inline session policy to one action on one object, and are named `agentcap-<lease_id>` in CloudTrail. Lease expiry therefore does not revoke the STS session; the guarantee is that only the broker ever holds it.

### 6.2 Process and Network Isolation (was the main residual risk)

Now addressed for the Kubernetes deployment:

| Layer | Control | Where | Validated by |
|---|---|---|---|
| Identity separation | Agent pod has no AWS env, no AWS SDK, no default SA token; broker credentials come from Pod Identity/IRSA (EKS) or a broker-only Secret (kind) | `deploy/k8s/base/agent.yaml`, `deploy/docker/agent.Dockerfile`, `deploy/k8s/base/broker.yaml` | `test_attack_direct_bypass.py` (manifest + runtime checks), `test_deploy_manifests.py` |
| Runtime guard | `AgentRuntime` refuses to start when AWS credential variables (or `~/.aws` inside Kubernetes) are visible | `agent/runtime.py` | `test_agent_runtime.py` |
| Network policy | Agent namespace default-deny; egress only to gateway:8443 and kube-dns:53 | `deploy/k8s/base/networkpolicies.yaml` | static tests; live `test_live_direct_bypass_blocked` |
| eBPF / cgroup | `cgroup/connect4/6`, `sendmsg4/6` allow-list per agent pod; IMDS, ECS and Pod Identity endpoints explicitly denied; deny events logged and exported as metrics | `enforcer/` | policy model unit tests; object compiled (see 6.8); live `test_live_enforcer_logged_denials` |
| Fallback | nftables/iptables rules inside the pod network namespace | `enforcer/scripts/netns-fallback.sh` | syntax-checked only |

**What was executed and what was not** (sandbox used for this release had no Docker, kind, root or BPF privileges):
- Executed: all unit, integration, and in-process attack tests; Rego tests and Rego↔Python parity; OPA server integration; real-process run of broker + TLS gateway + OPA + moto STS/S3 + agent CLI; manifest validation with kustomize + kubeconform; compilation of the BPF C source to a BPF ELF object.
- Not executed here: loading/attaching the BPF programs in a kernel, the kind deployment, the live attack suite, and the live AWS demo. These are scripted (`scripts/run_attacks.sh`, `scripts/aws_demo.sh`) and must be run on the Ubuntu host before claiming live results.

Bare-metal developer runs (`scripts/local_up.sh`) still share one OS user between broker and agent; there the separation rests on running the agent in a shell without AWS variables, which the runtime guard enforces for environment variables only.

### 6.3 HTTP Execution Endpoint and Agent Client

`POST /leases/execute` (direct, legacy) and `POST /v1/leases/execute` (gateway) consume a lease exactly once, re-check policy from the trusted lease record, and return Base64 content bounded by `S3_MAX_OBJECT_BYTES`. The agent client validates responses, never returns or logs the lease token, and spends a lease inside the same call that obtained it (`request_action`). A lease stays consumed if S3 or STS fails.

### 6.4 Audit and Decision Logging Coverage

`audit_events` records task registration, lease issuance/denial/consumption, rejected executions (with reason codes `invalid_token`, `expired_lease`, `signature_invalid`, `agent_mismatch`, `workload_mismatch`), S3 success/failure, and approval requests/grants/denials. `decision_log` records every PDP verdict with agent, workload, action, resource, reasons, and engine (`opa`, `python`, `python-fallback`, `fail-closed`, each suffixed `+broker`). Tokens, hashes, credentials, object contents, and raw exception text are excluded; untrusted request text is sanitized (control characters, AWS key patterns) and length-bounded. Required audit writes fail closed.

### 6.5 Database Integrity
Triggers stop SQL-level UPDATE/DELETE; the hash chain makes file-level edits detectable. An attacker who can write the database file **and** recompute the chain could still rewrite history unless the head hash has already been anchored elsewhere. Mitigations shipped: chain hashes in the shipped structured logs, `POST /audit/export` JSONL for write-once storage (e.g. S3 Object Lock). Shipping those logs off the node is a deployment responsibility.

### 6.6 Agent Authentication Model
Replaced: a key ring supports many agents, several active keys per agent (rotation with `not_after` overlap), sha256-only storage, and binding keys to Kubernetes service accounts. The legacy `AGENT_API_KEY`/`AGENT_ID` pair still works.

### 6.7 Remaining Residual Risks (honest list)
1. **Gateway→broker trust is a shared bearer secret** plus NetworkPolicy. A party holding `GATEWAY_SHARED_SECRET` inside the control-plane network can impersonate any agent (it still cannot widen policy scope, because the broker re-evaluates). mTLS or signed per-request assertions would remove this.
2. **DNS is reachable from agent pods** (kube-dns). DNS tunnelling through CoreDNS's upstream forwarding remains a possible low-bandwidth exfiltration channel; restricting CoreDNS forwarding for the agent namespace would close it.
3. **Broker state is a single SQLite replica** (tasks, approvals, audit). Redis removes replay-state contention, but HA needs a shared SQL database.
4. **The executor is read-only by design.** Approved `s3:DeleteObject`/`PutObject` requests are recorded but not executed; supporting them needs per-action executors, content hashing for writes, and audit schema changes.
5. **Session-policy enforcement is AWS-side.** Tests use moto, which does not evaluate session policies; the one-object scoping is only proven against real AWS (`scripts/aws_demo.sh`).
6. **Pod binding depends on bound projected tokens.** The TokenReview verifier requires the `authentication.kubernetes.io/pod-uid` extra and refuses tokens without it.
7. **eBPF enforcement is per-cgroup and attach-on-discovery**: there is a window of up to `POLL_SECONDS` after a pod starts before the programs attach; NetworkPolicy covers that window. Pods using `hostNetwork` are out of scope.
8. **LLM planner** is exercised with mocked completions only; behaviour with a real model is not part of the evidence, though AgentCap's guarantees do not depend on it.

### 6.8 eBPF Build Evidence
`enforcer/bpf/agentcap_connect.bpf.c` compiled with `-O2 -g -Wall -Werror` for the BPF target (LLVM via `zig cc -target bpfel-freestanding-none`, against libbpf headers) into a BPF ELF object containing the four `cgroup/*` sections, the four maps, BTF, and a GPL license section. The kernel verifier was **not** run (no BPF privileges in the build sandbox); CI (`ebpf` job) and `make -C enforcer` build it with clang on Ubuntu.

---

## 7. Recommended Next Steps

1. Replace the gateway→broker shared secret with mTLS (or SPIFFE identities) and sign forwarded identity headers.
2. Ship structured audit logs off-node and periodically anchor `GET /audit/verify` heads in write-once storage.
3. Restrict CoreDNS forwarding for the agent namespace.
4. Move tasks/approvals/audit to PostgreSQL for multi-replica brokers.
5. Run `scripts/run_attacks.sh` on kind and on EKS for every release and attach the output to the evaluation report.
6. Add executors for approved mutations only if needed, with content-hash-bound approvals.

## 8. Security Validation & Test Evidence

Run everything with `python -m pytest -q` (Linux) and `opa test policy/rego -v`. Results for this release are recorded in [`docs/evaluation-report.md`](evaluation-report.md), including per-scenario outcomes of the attack suite in `tests/attacks/`. The original MVP evidence (337 tests, 2026-11-08) is superseded; the Starlette `httpx` deprecation warning is resolved by depending on `httpx2`.
