#!/usr/bin/env bash
# One-command install for a developer machine or VM (Ubuntu/Debian, Fedora, macOS, WSL2).
#   ./scripts/install.sh                 # Python venv + dependencies + dev secrets + .env
#   ./scripts/install.sh --system        # also install OS packages (python3-venv, curl, git) with sudo
#   ./scripts/install.sh --with-opa      # also download the OPA binary into .venv/bin
#   ./scripts/install.sh --test          # run the test suite at the end
set -euo pipefail
cd "$(dirname "$0")/.."
SYSTEM=0; OPA=0; TEST=0
for a in "$@"; do
  case "$a" in
    --system) SYSTEM=1 ;; --with-opa) OPA=1 ;; --test) TEST=1 ;;
    -h|--help) sed -n 2,7p "$0"; exit 0 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done
say() { printf '\n==> %s\n' "$*"; }

if [ "$SYSTEM" = 1 ]; then
  say "Installing OS packages"
  if command -v apt-get >/dev/null; then
    sudo apt-get update -y && sudo apt-get install -y python3 python3-venv python3-pip curl git ca-certificates
  elif command -v dnf >/dev/null; then
    sudo dnf install -y python3 python3-pip curl git
  elif command -v brew >/dev/null; then
    brew install python@3.12 curl git
  else
    echo "No supported package manager found; install python3 (3.11+), curl and git yourself." >&2
  fi
fi

PY=${PY:-python3}
say "Checking Python"
$PY - <<'PYV' || { echo "Python 3.11 or newer is required (found $($PY --version 2>&1))." >&2; exit 1; }
import sys
sys.exit(0 if sys.version_info >= (3, 11) else 1)
PYV
$PY --version

say "Creating virtual environment in .venv"
[ -d .venv ] || $PY -m venv .venv
# shellcheck disable=SC1091
. .venv/bin/activate
python -m pip install -q --upgrade pip
python -m pip install -q -r requirements.txt -r requirements-dev.txt

say "Generating local development secrets (deploy/.secrets, git-ignored)"
python scripts/gen_secrets.py

if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env from .env.example (add an LLM key there if you want the LLM features)."
fi

if [ "$OPA" = 1 ] && ! command -v opa >/dev/null; then
  say "Downloading OPA"
  os=$(uname -s | tr '[:upper:]' '[:lower:]'); arch=$(uname -m)
  case "$arch" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64_static ;; esac
  [ "$os" = darwin ] && [ "$arch" = arm64_static ] && arch=arm64
  [ "$os" = linux ] && [ "$arch" = amd64 ] && arch=amd64_static
  curl -fsSL -o .venv/bin/opa "https://openpolicyagent.org/downloads/latest/opa_${os}_${arch}" && chmod +x .venv/bin/opa
  .venv/bin/opa version | head -1 || echo "OPA download failed; the built-in Python policy engine is used instead."
fi

say "Checking the install"
python -c "import fastapi, httpx, boto3, moto, cryptography; import broker.main, gateway.main, risk, shared.llm; print('imports OK')"
python -m agent llm-check | sed -n '1,20p'

if [ "$TEST" = 1 ]; then
  say "Running the test suite"
  python -m pytest -q
fi

cat <<'MSG'

Installed. Next:
  source .venv/bin/activate
  ./scripts/local_up.sh               # terminal 1: start AgentCap (Ctrl-C stops it)
  source scripts/agent_env.sh         # terminal 2: agent environment
  python -m agent demo-ai             # policy alone vs with the AI Risk Engine
  ./scripts/smoke_test.sh             # or: full automatic end-to-end check
  python scripts/evaluate_ai.py       # numbers: evaluation/results/report.html
MSG
