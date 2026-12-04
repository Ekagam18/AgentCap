#!/usr/bin/env bash
# Detach the enforcer from a cgroup and (optionally) unpin everything.
set -euo pipefail
CG=${1:?cgroup path}
PIN=${PIN_DIR:-/sys/fs/bpf/agentcap}
for p in connect4 connect6 sendmsg4 sendmsg6; do
  bpftool cgroup detach "$CG" "$p" pinned "$PIN/ac_$p" 2>/dev/null || true
done
[ "${UNPIN:-0}" = 1 ] && rm -rf "$PIN"
echo "detached from $CG"
