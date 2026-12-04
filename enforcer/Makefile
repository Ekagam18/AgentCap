# Build the AgentCap eBPF egress enforcer.
#   Ubuntu: sudo apt-get install -y clang llvm libbpf-dev linux-tools-common linux-tools-$(uname -r)
#   (or: sudo apt-get install -y bpftool on newer releases)
CLANG ?= clang
ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
MULTIARCH := $(shell gcc -print-multiarch 2>/dev/null || echo $(shell uname -m)-linux-gnu)
CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(MULTIARCH)

OUT := build/agentcap_connect.bpf.o

all: $(OUT)

$(OUT): bpf/agentcap_connect.bpf.c
	@mkdir -p build
	$(CLANG) $(CFLAGS) -c $< -o $@
	@echo "built $@"

# Load, pin, and attach to one cgroup (needs root): make attach CGROUP=/sys/fs/cgroup/<path>
attach: $(OUT)
	sudo ./scripts/attach.sh $(CGROUP)

detach:
	sudo ./scripts/detach.sh $(CGROUP)

clean:
	rm -rf build

.PHONY: all attach detach clean
