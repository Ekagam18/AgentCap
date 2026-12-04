#!/usr/bin/env bash
# Manually load the enforcer and attach it to one cgroup v2 directory (root required).
# Usage: sudo enforcer/scripts/attach.sh /sys/fs/cgroup/<path> [gateway_ip:port] [dns_ip]
set -euo pipefail
CG=${1:?cgroup path}
GW=${2:-}
DNS=${3:-}
HERE=$(cd "$(dirname "$0")/.." && pwd)
OBJ=${BPF_OBJECT:-$HERE/build/agentcap_connect.bpf.o}
PIN=${PIN_DIR:-/sys/fs/bpf/agentcap}

mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
if [ ! -e "$PIN/ac_connect4" ]; then
  mkdir -p "$PIN/maps"
  bpftool prog loadall "$OBJ" "$PIN" pinmaps "$PIN/maps"
fi

PYTHONPATH="$HERE/.." python3 - "$PIN" "$GW" "$DNS" <<'PY'
import subprocess, sys
from enforcer.policy import EgressPolicy
pin, gw, dns = sys.argv[1], sys.argv[2], sys.argv[3]
gw_ips, gw_port = ([gw.rsplit(":", 1)[0]], int(gw.rsplit(":", 1)[1])) if gw else ([], 8443)
pol = EgressPolicy.for_agent_pod(gw_ips, gw_port, [dns] if dns else [])
for name, k, v in pol.map_entries():
    subprocess.run(["bpftool", "map", "update", "pinned", f"{pin}/maps/{name}", "key", "hex",
                    *[f"{b:02x}" for b in k], "value", "hex", *[f"{b:02x}" for b in v]], check=True)
print(f"policy loaded: {len(pol.rules)} rules")
PY
for p in connect4 connect6 sendmsg4 sendmsg6; do
  bpftool cgroup attach "$CG" "$p" pinned "$PIN/ac_$p" multi
done
echo "attached AgentCap enforcer to $CG"
bpftool cgroup show "$CG"
