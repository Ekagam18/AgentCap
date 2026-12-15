#!/usr/bin/env bash
# Prepare a fresh Ubuntu 22.04/24.04 VM (Multipass, Vagrant, VirtualBox, UTM, cloud VM) for AgentCap.
#   ./scripts/vm_provision.sh            # Python stack + OPA + tests (local demo, no cluster)
#   ./scripts/vm_provision.sh --k8s      # also Docker, kind and kubectl (Kubernetes + eBPF demo)
# Run it as the normal VM user from the repository folder.
set -euo pipefail
cd "$(dirname "$0")/.."
K8S=0; [ "${1:-}" = "--k8s" ] && K8S=1
arch=$(dpkg --print-architecture 2>/dev/null || echo amd64)

sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip git curl ca-certificates jq make

./scripts/install.sh --with-opa --test

if [ "$K8S" = 1 ]; then
  if ! command -v docker >/dev/null; then
    curl -fsSL https://get.docker.com | sudo sh
    sudo usermod -aG docker "$USER"
  fi
  if ! command -v kind >/dev/null; then
    sudo curl -fsSL -o /usr/local/bin/kind "https://kind.sigs.k8s.io/dl/v0.24.0/kind-linux-${arch}"
    sudo chmod +x /usr/local/bin/kind
  fi
  if ! command -v kubectl >/dev/null; then
    v=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
    sudo curl -fsSL -o /usr/local/bin/kubectl "https://dl.k8s.io/release/${v}/bin/linux/${arch}/kubectl"
    sudo chmod +x /usr/local/bin/kubectl
  fi
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y clang llvm libbpf-dev "linux-headers-$(uname -r)" || \
    echo "eBPF toolchain not installed (only needed to build the enforcer by hand)."
  echo "Docker group added: log out and back in (or run 'newgrp docker') before 'make kind-up'."
fi

cat <<MSG

VM ready. Live test:
  cd $(pwd) && source .venv/bin/activate
  ./scripts/smoke_test.sh                 # automatic end-to-end check (expects: 19 passed, 0 failed)
  ./scripts/local_up.sh                   # or run it by hand: terminal 1
  source scripts/agent_env.sh && python -m agent demo-ai    # terminal 2
Dashboard from the host: see docs/vm-testing.md (port forwarding / SSH tunnel).
MSG
