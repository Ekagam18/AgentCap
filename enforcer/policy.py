"""Egress policy for agent pods, and its encoding into the eBPF LPM maps.

The same rules drive three enforcement layers: the eBPF cgroup programs
(``bpf/agentcap_connect.bpf.c``), the netns iptables fallback
(``scripts/netns-fallback.sh``), and the Kubernetes NetworkPolicy. This module is
the single source of truth for the eBPF map contents and is unit-tested.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

__all__ = ["DENY_MARK", "EgressPolicy", "EgressRule", "METADATA_DENY", "lpm_key_bytes", "value_bytes"]

DENY_MARK = 0xFFFFFFFF

# Always refused, even if a wider allow rule would cover them.
METADATA_DENY = (
    "169.254.169.254/32",  # EC2 / EKS instance metadata (IMDS)
    "169.254.170.2/32",  # ECS task metadata / credentials
    "169.254.170.23/32",  # EKS Pod Identity agent
    "fd00:ec2::254/128",  # IMDS over IPv6
    "fd00:ec2::23/128",  # EKS Pod Identity agent over IPv6
)


@dataclass(frozen=True)
class EgressRule:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    port: int  # 0 = any port, DENY_MARK = explicit deny

    @classmethod
    def parse(cls, cidr: str, port: int = 0) -> EgressRule:
        if not (port == DENY_MARK or 0 <= port <= 65535):
            raise ValueError("port must be 0..65535")
        return cls(ipaddress.ip_network(cidr, strict=True), port)


@dataclass
class EgressPolicy:
    """Default-deny egress with an allow list (gateway, DNS, loopback)."""

    rules: list[EgressRule] = field(default_factory=list)

    @classmethod
    def for_agent_pod(
        cls,
        gateway_ips: list[str],
        gateway_port: int,
        dns_ips: list[str],
        extra_allow: list[tuple[str, int]] | None = None,
    ) -> EgressPolicy:
        rules = [EgressRule.parse("127.0.0.0/8"), EgressRule.parse("::1/128")]
        rules += [EgressRule.parse(f"{ip}/{32 if ':' not in ip else 128}", gateway_port) for ip in gateway_ips]
        rules += [EgressRule.parse(f"{ip}/{32 if ':' not in ip else 128}", 53) for ip in dns_ips]
        rules += [EgressRule.parse(cidr, port) for cidr, port in (extra_allow or [])]
        rules += [EgressRule.parse(cidr, DENY_MARK) for cidr in METADATA_DENY]
        return cls(rules)

    def lookup(self, ip: str) -> EgressRule | None:
        """Longest-prefix match, exactly like BPF_MAP_TYPE_LPM_TRIE."""
        addr = ipaddress.ip_address(ip)
        best: EgressRule | None = None
        for rule in self.rules:
            if rule.network.version == addr.version and addr in rule.network:
                if best is None or rule.network.prefixlen > best.network.prefixlen:
                    best = rule
        return best

    def allows(self, ip: str, port: int) -> bool:
        """Mirror of port_allowed() in the BPF program."""
        rule = self.lookup(ip)
        if rule is None or rule.port == DENY_MARK:
            return False
        return rule.port == 0 or rule.port == port

    def map_entries(self) -> list[tuple[str, bytes, bytes]]:
        """(map name, key bytes, value bytes) for every rule."""
        out = []
        for rule in self.rules:
            name = "allow_v4" if rule.network.version == 4 else "allow_v6"
            out.append((name, lpm_key_bytes(rule.network), value_bytes(rule.port)))
        return out


def lpm_key_bytes(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bytes:
    """struct lpm_v{4,6}_key: host-order u32 prefixlen + network-order address."""
    return struct.pack("<I", network.prefixlen) + network.network_address.packed


def value_bytes(port: int) -> bytes:
    return struct.pack("<I", port)
