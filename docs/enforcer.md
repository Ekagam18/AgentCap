# eBPF / cgroup egress enforcer

`enforcer/bpf/agentcap_connect.bpf.c` attaches four programs to the cgroup v2 directory of every pod
labelled `agentcap.io/enforce=true`:

| Hook | Effect |
|---|---|
| `cgroup/connect4`, `cgroup/connect6` | TCP (and connected UDP) `connect()` allowed only to allow-listed IP[:port] |
| `cgroup/sendmsg4`, `cgroup/sendmsg6` | unconnected UDP `sendto()` (e.g. DNS) under the same rule |

Allow-list (LPM tries `allow_v4`/`allow_v6`): the gateway Service ClusterIP on 8443, kube-dns on 53, and
loopback. IMDS (`169.254.169.254`), ECS (`169.254.170.2`), and the EKS Pod Identity agent
(`169.254.170.23`, `fd00:ec2::23`) carry an explicit deny mark that wins over any wider allow. Every refusal
returns `EPERM` to the caller and is counted in the `deny_events` LRU map; the loader logs
`{"event":"egress_denied", "dst":..., "dport":..., "op":"connect"}` and exports
`agentcap_enforcer_denied_total`. `ENFORCER_MODE=audit` logs without blocking.

The hooks see the address the application asked for, i.e. the Service ClusterIP before kube-proxy DNAT,
which is why the allow-list uses Service IPs.

## Build and run

```bash
sudo apt-get install -y clang llvm libbpf-dev linux-tools-common linux-tools-$(uname -r)   # or: bpftool
make -C enforcer                       # → enforcer/build/agentcap_connect.bpf.o
# manual test on a host cgroup:
sudo mkdir /sys/fs/cgroup/agentcap-test
sudo enforcer/scripts/attach.sh /sys/fs/cgroup/agentcap-test 10.96.10.20:8443 10.96.0.10
echo $$ | sudo tee /sys/fs/cgroup/agentcap-test/cgroup.procs
curl -m 3 http://169.254.169.254/      # → "Operation not permitted"
sudo bpftool map dump pinned /sys/fs/bpf/agentcap/maps/deny_events
```

In the cluster the `agentcap-enforcer` DaemonSet (namespace `agentcap-node`, privileged, hostPID,
`/sys/fs/cgroup` and `/sys/fs/bpf` mounted) does this automatically for each agent pod.

## Fallback

Where BPF is unavailable: `enforcer/scripts/netns-fallback.sh <container-pid> <gateway-ip> 8443 <dns-ip>`
installs default-drop nftables (or iptables) rules inside the pod's network namespace. The agent container
has no `NET_ADMIN`, so it cannot remove them. The NetworkPolicy in `deploy/k8s/base/networkpolicies.yaml`
enforces the same allow-list at the CNI level in all cases.

## Verification status

The C source compiles to a BPF ELF object (verified in the build sandbox and in CI). Loading through the
kernel verifier and live blocking are verified by `tests/attacks/live/test_live_cluster.py`
(`test_live_direct_bypass_blocked`, `test_live_enforcer_logged_denials`) on a real cluster.
