#!/usr/bin/env bash
# Fallback when eBPF cgroup programs cannot be used (old kernel, no BPF privileges):
# install default-deny egress rules *inside the agent pod's network namespace*.
# The agent container has no NET_ADMIN capability, so it cannot remove them.
#
# Usage (on the node, as root):
#   enforcer/scripts/netns-fallback.sh <container-pid> <gateway-cluster-ip> <gateway-port> <dns-ip>
# Find the PID with: crictl inspect --output go-template --template '{{.info.pid}}' <container-id>
set -euo pipefail
PID=${1:?container pid}
GW=${2:?gateway service ip}
GWPORT=${3:-8443}
DNS=${4:?cluster dns ip}
NS="nsenter -t $PID -n"

if $NS nft --version >/dev/null 2>&1; then
  $NS nft -f - <<NFT
table inet agentcap
delete table inet agentcap
table inet agentcap {
  chain output {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    ct state established,related accept
    ip daddr 169.254.169.254 log prefix "agentcap-deny-imds " drop
    ip daddr 169.254.170.0/24 log prefix "agentcap-deny-meta " drop
    ip daddr $GW tcp dport $GWPORT accept
    ip daddr $DNS udp dport 53 accept
    ip daddr $DNS tcp dport 53 accept
    log prefix "agentcap-deny " drop
  }
}
NFT
  echo "nftables egress policy installed in netns of pid $PID"
else
  $NS iptables -N AGENTCAP_OUT 2>/dev/null || $NS iptables -F AGENTCAP_OUT
  $NS iptables -A AGENTCAP_OUT -o lo -j ACCEPT
  $NS iptables -A AGENTCAP_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  $NS iptables -A AGENTCAP_OUT -d 169.254.169.254 -j LOG --log-prefix "agentcap-deny-imds "
  $NS iptables -A AGENTCAP_OUT -d 169.254.169.254 -j DROP
  $NS iptables -A AGENTCAP_OUT -d 169.254.170.0/24 -j DROP
  $NS iptables -A AGENTCAP_OUT -d "$GW" -p tcp --dport "$GWPORT" -j ACCEPT
  $NS iptables -A AGENTCAP_OUT -d "$DNS" -p udp --dport 53 -j ACCEPT
  $NS iptables -A AGENTCAP_OUT -d "$DNS" -p tcp --dport 53 -j ACCEPT
  $NS iptables -A AGENTCAP_OUT -j LOG --log-prefix "agentcap-deny "
  $NS iptables -A AGENTCAP_OUT -j REJECT
  $NS iptables -C OUTPUT -j AGENTCAP_OUT 2>/dev/null || $NS iptables -I OUTPUT 1 -j AGENTCAP_OUT
  $NS ip6tables -P OUTPUT DROP || true
  echo "iptables egress policy installed in netns of pid $PID"
fi
