#!/usr/bin/env bash
# Run the attack suite: in-process first, then live against the current kube context.
#   ./scripts/run_attacks.sh            # both
#   LIVE_ONLY=1 ./scripts/run_attacks.sh
#   SLOW=1 ...                          # also wait out a real 60 s lease TTL live
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${LIVE_ONLY:-0}" != 1 ]; then
  python -m pytest tests/attacks -v --ignore=tests/attacks/live
fi
if kubectl get ns agentcap-system >/dev/null 2>&1; then
  AGENTCAP_LIVE=1 python -m pytest tests/attacks/live -v -s
else
  echo "No AgentCap cluster in the current kube context; skipped live attacks."
fi
