# AgentCap eBPF egress enforcer (privileged DaemonSet).
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev make gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY enforcer/ enforcer/
RUN make -C enforcer

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends bpftool python3 python3-prometheus-client \
        ca-certificates iptables nftables \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/agentcap
COPY --from=build /src/enforcer/build/agentcap_connect.bpf.o /opt/agentcap/agentcap_connect.bpf.o
COPY enforcer/ /opt/agentcap/enforcer/
ENV PYTHONPATH=/opt/agentcap BPF_OBJECT=/opt/agentcap/agentcap_connect.bpf.o
CMD ["python3", "-m", "enforcer.loader"]
