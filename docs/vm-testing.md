# Live testing in a virtual machine

A VM keeps AgentCap, its secrets and (for the Kubernetes demo) Docker, kind and the eBPF enforcer away
from your own system, and can be thrown away afterwards. Every option ends with the same check:

```bash
./scripts/smoke_test.sh      # expect: Result: 19 passed, 0 failed
```

Recommended size: 2 CPUs, 4 GB RAM, 20 GB disk (6 GB RAM and 30 GB for the Kubernetes demo).
Use Ubuntu 22.04 or 24.04, on x86-64 or ARM (Apple Silicon works).

## Option A: Multipass (Linux, macOS, Windows) — quickest

```bash
# on your computer, in the AgentCap folder
multipass launch 24.04 --name agentcap --cpus 2 --memory 4G --disk 20G --cloud-init deploy/vm/cloud-init.yaml
multipass transfer --recursive . agentcap:/home/ubuntu/AgentCap     # or: multipass mount . agentcap:/home/ubuntu/AgentCap
multipass shell agentcap
```
Inside the VM:
```bash
cd ~/AgentCap
rm -rf .venv deploy/.secrets .env          # if you copied them from the host
./scripts/vm_provision.sh                  # add --k8s for Docker + kind + kubectl
source .venv/bin/activate
./scripts/smoke_test.sh
```
Dashboard from your computer: `multipass info agentcap` shows the VM's IP; open
`http://<vm-ip>:8000/dashboard#key=<admin key>` (the key is in `deploy/.secrets/admin-api-key` inside the VM).

Remove it: `multipass delete --purge agentcap`.

## Option B: Vagrant + VirtualBox

The repository includes a `Vagrantfile`:

```bash
vagrant up                         # Ubuntu 24.04, copies the repo, installs, runs the tests
AGENTCAP_K8S=1 vagrant up          # also Docker, kind and kubectl
vagrant ssh -c "cd ~/AgentCap && source .venv/bin/activate && ./scripts/smoke_test.sh"
```
Ports 8000 (broker and dashboard) and 8443 (TLS gateway) are forwarded to `127.0.0.1` on your computer.
After editing code on the host: `vagrant rsync`. Remove it: `vagrant destroy -f`.

On Apple Silicon use the VMware or Parallels provider, or Option A.

## Option C: any VM or cloud server (VirtualBox GUI, UTM, Hyper-V, AWS EC2, GCP, Azure)

1. Create an Ubuntu 22.04/24.04 VM (2 CPU, 4 GB). On a cloud VM open **only SSH (22)** to your IP.
2. Get the code onto it: `git clone https://github.com/Ekagam18/AgentCap.git`, or copy the folder with
   `scp -r AgentCap user@vm:` .
3. `cd AgentCap && ./scripts/vm_provision.sh` (add `--k8s` for the cluster demo).
4. `source .venv/bin/activate && ./scripts/smoke_test.sh`
5. See the dashboard through an SSH tunnel instead of opening ports:
   ```bash
   ssh -L 8000:127.0.0.1:8000 -L 8443:127.0.0.1:8443 user@vm
   # then on your computer: http://127.0.0.1:8000/dashboard#key=<admin key>
   ```

Do not expose ports 8000/8443 to the internet: the local stack uses development secrets.

## Option D: Windows with WSL2

WSL2 is a lightweight VM. `wsl --install -d Ubuntu-24.04`, open Ubuntu, then follow [INSTALL.md](../INSTALL.md).
Localhost is shared with Windows, so the dashboard opens in your Windows browser directly.

## The live demo inside the VM (two terminals)

Open two SSH sessions (or `multipass shell agentcap` twice):

```bash
# terminal 1
cd ~/AgentCap && source .venv/bin/activate && ./scripts/local_up.sh
# terminal 2
cd ~/AgentCap && source .venv/bin/activate && source scripts/agent_env.sh
python -m agent ask "Get q3-report.pdf from S3"
python -m agent demo-injection
python -m agent demo-ai                     # run twice: the second run quarantines the agent
python scripts/evaluate_ai.py               # evaluation/results/report.html
```

Compare policy-only and AI live: stop terminal 1 (Ctrl-C) and start it again with `RISK_ENGINE=off
./scripts/local_up.sh`, then `enforce` (default) or `shadow` (AI logs what it would do, blocks nothing).

With an LLM: put a key in `~/AgentCap/.env` (see [llm-providers.md](llm-providers.md)) or install Ollama
inside the VM (`curl -fsSL https://ollama.com/install.sh | sh && ollama pull qwen2.5:7b`), then
`SMOKE_LLM=1 ./scripts/smoke_test.sh`.

## Kubernetes and eBPF demo in the VM

After `./scripts/vm_provision.sh --k8s`, log out and back in (Docker group), then follow
[RUN_GUIDE.md](../RUN_GUIDE.md) section 5:

```bash
make kind-up images deploy demo attacks
```
The eBPF enforcer needs a kernel with cgroup BPF (Ubuntu 22.04+ kernels have it). Where BPF is not
available, use the nftables/iptables fallback script by hand (`enforcer/scripts/netns-fallback.sh`,
see [enforcer.md](enforcer.md)); the Kubernetes NetworkPolicies apply either way.

## What has been verified

| Check | Status |
|---|---|
| `install.sh` on a clean copy (Ubuntu-based Linux, ARM64, Python 3.12) with OPA download | passed |
| Test suite, ruff, `opa test` (16/16) | passed |
| `smoke_test.sh` against the real local stack with OPA, three runs back to back | 19/19 each run |
| `SMOKE_LLM=1 smoke_test.sh` with a local Ollama model as planner and risk judge | 22/22 |
| Vagrant, Multipass, kind, eBPF, real AWS inside a VM | not run here; the scripts and steps above are provided for you to run |
