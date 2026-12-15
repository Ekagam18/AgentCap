# Ubuntu VM for AgentCap live testing (VirtualBox, libvirt or VMware provider).
#   vagrant up                       # local demo stack (Python + OPA), runs the tests
#   AGENTCAP_K8S=1 vagrant up        # also Docker, kind and kubectl for the Kubernetes/eBPF demo
#   vagrant ssh -c "cd /home/vagrant/AgentCap && ./scripts/smoke_test.sh"
# Ports forwarded to the host: 8000 (broker + dashboard), 8443 (TLS gateway).
Vagrant.configure("2") do |config|
  config.vm.box = "bento/ubuntu-24.04"
  config.vm.hostname = "agentcap"
  config.vm.network "forwarded_port", guest: 8000, host: 8000, host_ip: "127.0.0.1"
  config.vm.network "forwarded_port", guest: 8443, host: 8443, host_ip: "127.0.0.1"
  config.vm.provider "virtualbox" do |vb|
    vb.cpus = 2
    vb.memory = ENV["AGENTCAP_K8S"] ? 6144 : 4096
  end
  # Copy the repository into the VM (rsync, one way) so the VM has its own .venv and secrets.
  # After editing code on the host: vagrant rsync
  config.vm.synced_folder ".", "/vagrant", disabled: true
  config.vm.synced_folder ".", "/home/vagrant/AgentCap", type: "rsync",
    rsync__exclude: [".venv/", "deploy/.secrets/", ".env", "__pycache__/", ".pytest_cache/", "*.db"]
  config.vm.provision "shell", privileged: false, env: { "AGENTCAP_K8S" => ENV["AGENTCAP_K8S"].to_s }, inline: <<-SHELL
    set -e
    cd /home/vagrant/AgentCap
    chmod +x scripts/*.sh
    if [ -n "$AGENTCAP_K8S" ]; then ./scripts/vm_provision.sh --k8s; else ./scripts/vm_provision.sh; fi
  SHELL
end
