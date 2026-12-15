# Installing AgentCap

This guide gets AgentCap running on your own machine in about five minutes, then shows how to
check that every part works. For a disposable virtual machine instead, see
[docs/vm-testing.md](docs/vm-testing.md). For LLM providers (OpenAI, Anthropic, OpenRouter, Gemini,
Groq, Ollama and others) see [docs/llm-providers.md](docs/llm-providers.md).

## 1. Requirements

| | Needed for | Notes |
|---|---|---|
| Python 3.11 or newer | everything | 3.12 recommended |
| `curl`, `git`, `bash` | install and scripts | |
| OPA (optional) | real Rego policy engine, `opa test` | `install.sh --with-opa` downloads it; without it a built-in Python engine with the same rules is used |
| Docker + kind + kubectl (optional) | Kubernetes and eBPF demo | see [RUN_GUIDE.md](RUN_GUIDE.md) section 5 |
| An LLM API key or a local model (optional) | free-form English planner, LLM risk judge | AgentCap runs fully offline without one |
| An AWS account (optional) | real S3 instead of the local S3 emulator | see [docs/aws-sts-setup.md](docs/aws-sts-setup.md) |

Supported systems: Ubuntu/Debian, Fedora, macOS, and Windows through WSL2 (Ubuntu). Native Windows
PowerShell runs the broker only: [docs/windows-powershell.md](docs/windows-powershell.md).

## 2. Install

```bash
git clone https://github.com/Ekagam18/AgentCap.git
cd AgentCap
./scripts/install.sh --with-opa          # add --system to install python3-venv, curl, git with sudo
source .venv/bin/activate
```

`install.sh` creates `.venv`, installs the Python packages, generates local development secrets in
`deploy/.secrets/` (git-ignored), creates `.env` from `.env.example`, optionally downloads OPA, and
checks that every module imports. Add `--test` to run the full test suite at the end.

Manual install, if you prefer:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python scripts/gen_secrets.py
cp .env.example .env
```

### Windows (WSL2)

```powershell
wsl --install -d Ubuntu-24.04        # once, then reboot and open "Ubuntu"
```
Inside Ubuntu, follow the Linux steps above. Open the dashboard in your Windows browser at the
`http://127.0.0.1:8000/dashboard#key=...` address that `local_up.sh` prints (WSL2 forwards localhost).

## 3. Optional settings (`.env`)

`.env` is read by `scripts/local_up.sh`, `scripts/agent_env.sh` and `scripts/use_llm.sh`. Only LLM and
AI Risk Engine settings are taken from it (`scripts/load_env.py` lists them), so it can never replace
the generated keys. The most useful lines:

```bash
RISK_ENGINE=enforce          # enforce | shadow | off
OPENAI_API_KEY=sk-...        # or ANTHROPIC_API_KEY / OPENROUTER_API_KEY / GEMINI_API_KEY / GROQ_API_KEY ...
RISK_LLM=1                   # use the LLM as the AI Risk Engine's intent judge
```

## 4. Check the install

```bash
python -m pytest -q          # expect: all passed; 13 skipped (live cluster tests), 16 if OPA is not installed
opa test policy/rego         # expect: PASS 16/16 (only with OPA)
python -m agent llm-check    # which LLM provider and models were detected (none is fine)
./scripts/smoke_test.sh      # starts the real stack, drives it end to end, stops it: expect 19 passed, 0 failed
```

`smoke_test.sh` checks: TLS gateway up, normal read allowed, AI risk score present, injected file
flagged, prompt-injection demo contained, AI stops in-scope data theft, repeat attack quarantines the
agent, admin release, sensitive file needs approval, AI copilot brief, single-use approval, direct
broker access refused, agents cannot register intents, audit chains intact, metrics, dashboard. With an
LLM configured, `SMOKE_LLM=1 ./scripts/smoke_test.sh` also tests the provider live.

## 5. Use it

Terminal 1, start AgentCap (Ctrl-C stops everything):

```bash
source .venv/bin/activate
./scripts/local_up.sh        # moto S3/STS :5000, broker + dashboard :8000, TLS gateway :8443, OPA :8181
```

Terminal 2, be the agent (this shell has no AWS credentials):

```bash
source .venv/bin/activate
source scripts/agent_env.sh
python -m agent ask "Get q3-report.pdf from S3"           # ALLOW
python -m agent demo-injection                            # poisoned report: secrets and bucket delete blocked
python -m agent demo-ai                                   # in-scope data theft: policy alone vs with the AI engine
python -m agent ask "read reports/confidential/salaries.csv"   # APPROVAL_REQUIRED -> approve on the dashboard
python -m agent run-approved apr_...                      # uses the approval once
source scripts/use_llm.sh                                 # optional: free-form English with your LLM
python scripts/evaluate_ai.py                             # policy-only vs policy+AI numbers -> evaluation/results/
```

The dashboard address (with its admin key) is printed by `local_up.sh`; `dashboard` opens it from the
agent terminal. A second `demo-ai` run quarantines `agent-1` on purpose; release it with the dashboard
button or `make release-agent AGENT=agent-1`.

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| `port 8443 is already in use` | an old run is still alive: `pkill -f moto.server; pkill -f "python -m broker"; pkill -f "python -m gateway"; pkill -f "opa run"` |
| `Broker returned HTTP 429` | rate limit; wait a minute (local default 300 requests/min) |
| `agent_quarantined` on every request | expected after repeated attacks: release the agent (dashboard or `make release-agent AGENT=agent-1`) |
| `AGENT_PLANNER=llm but no LLM provider is configured` | set one provider key (section 3) and check `python -m agent llm-check` |
| `HTTP 401 (API key rejected)` from `llm-check --live` | wrong or expired key |
| curl or the agent hangs behind a corporate proxy | `agent_env.sh` sets `NO_PROXY=127.0.0.1,localhost`; keep it set |
| Reset all local state | stop the stack, then `rm -f /tmp/agentcap-local.db; rm -rf /tmp/agentcap-audit` |

## 7. Uninstall

```bash
rm -rf .venv deploy/.secrets .env /tmp/agentcap-*
```
