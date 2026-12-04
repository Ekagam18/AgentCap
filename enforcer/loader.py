"""AgentCap eBPF enforcer loader (runs as a privileged DaemonSet, one per node).

1. Loads ``build/agentcap_connect.bpf.o`` with bpftool and pins programs/maps
   under ``/sys/fs/bpf/agentcap``.
2. Fills the allow maps from ``EgressPolicy`` (gateway Service IP:port, cluster
   DNS, loopback; metadata endpoints explicitly denied).
3. Watches pods on this node labelled ``agentcap.io/enforce=true`` and attaches
   the four cgroup programs to each pod's cgroup v2 directory.
4. Polls the ``deny_events`` map and logs every new refusal as JSON, and serves
   Prometheus metrics on ``METRICS_PORT`` (default 9102).

Environment: NODE_NAME, GATEWAY_SERVICE (ns/name, default agentcap-system/agentcap-gateway),
GATEWAY_PORT (8443), DNS_SERVICE (kube-system/kube-dns), CGROUP_ROOT (/sys/fs/cgroup),
BPF_OBJECT, PIN_DIR, ENFORCER_MODE (enforce|audit), EXTRA_ALLOW ("cidr:port,...").
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable

try:  # allow `python enforcer/loader.py` and `python -m enforcer.loader`
    from enforcer.policy import EgressPolicy
except ImportError:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from policy import EgressPolicy  # type: ignore

log = logging.getLogger("agentcap.enforcer")

PROGRAMS = {"ac_connect4": "connect4", "ac_connect6": "connect6", "ac_sendmsg4": "sendmsg4", "ac_sendmsg6": "sendmsg6"}
SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")


# --- pure helpers (unit-tested) ----------------------------------------------


def pod_cgroup_candidates(uid: str) -> tuple[str, str]:
    """Directory name fragments for a pod under the cgroupfs and systemd drivers."""
    return f"pod{uid}", f"pod{uid.replace('-', '_')}"


def find_pod_cgroup(root: Path, uid: str, max_depth: int = 6) -> Path | None:
    plain, systemd = pod_cgroup_candidates(uid)
    root_depth = len(root.parts)
    for dirpath, dirnames, _ in os.walk(root):
        depth = len(Path(dirpath).parts) - root_depth
        for d in dirnames:
            if d == plain or d.endswith(f"-{systemd}.slice") or d == f"{systemd}.slice":
                return Path(dirpath) / d
        if depth >= max_depth:
            dirnames[:] = []
    return None


def hex_args(raw: bytes) -> list[str]:
    return [f"{b:02x}" for b in raw]


def parse_deny_dump(entries: Iterable[dict]) -> list[dict]:
    """Decode `bpftool map dump -j` output of deny_events into readable events."""
    events = []
    for entry in entries:
        key = entry.get("key")
        val = entry.get("value")
        if isinstance(key, list):  # raw hex bytes form
            kb = bytes(int(x, 16) for x in key)
            vb = bytes(int(x, 16) for x in val)
            cgroup_id, a0, a1, a2, a3, dport, family, proto = struct.unpack("<Q4IHHI", kb[:32])
            count, last_ns = struct.unpack("<QQ", vb[:16])
            daddr = struct.pack("<4I", a0, a1, a2, a3)
        else:  # BTF-formatted form
            cgroup_id = key["cgroup_id"]
            daddr = struct.pack("<4I", *key["daddr"])
            dport, family, proto = key["dport"], key["family"], key["proto"]
            count, last_ns = val["count"], val["last_ns"]
        ip = str(ipaddress.IPv4Address(daddr[:4])) if family == 2 else str(ipaddress.IPv6Address(daddr))
        events.append(
            {
                "cgroup_id": cgroup_id,
                "dst": ip,
                "dport": dport,
                "op": "sendmsg" if proto == 1 else "connect",
                "count": count,
                "last_ns": last_ns,
            }
        )
    return events


# --- side-effecting helpers ---------------------------------------------------


def bpftool(*args: str) -> str:
    return subprocess.run(["bpftool", *args], check=True, capture_output=True, text=True).stdout


def load_and_pin(obj: Path, pin_dir: Path) -> None:
    if (pin_dir / "ac_connect4").exists():
        log.info("programs already pinned", extra={"pin_dir": str(pin_dir)})
        return
    (pin_dir / "maps").mkdir(parents=True, exist_ok=True)
    bpftool("prog", "loadall", str(obj), str(pin_dir), "pinmaps", str(pin_dir / "maps"))


def write_policy(policy: EgressPolicy, pin_dir: Path, audit: bool) -> None:
    for name, key, value in policy.map_entries():
        bpftool("map", "update", "pinned", str(pin_dir / "maps" / name), "key", "hex", *hex_args(key),
                "value", "hex", *hex_args(value))
    mode = struct.pack("<I", 1 if audit else 0)
    bpftool("map", "update", "pinned", str(pin_dir / "maps" / "config"), "key", "hex", "00", "00", "00", "00",
            "value", "hex", *hex_args(mode))


def attach(cgroup: Path, pin_dir: Path) -> None:
    for prog, attach_type in PROGRAMS.items():
        bpftool("cgroup", "attach", str(cgroup), attach_type, "pinned", str(pin_dir / prog), "multi")


class Kube:
    """Tiny in-cluster Kubernetes API client (stdlib only)."""

    def __init__(self) -> None:
        import ssl
        import urllib.request

        self._urllib = urllib.request
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        self.base = f"https://{host}:{port}"
        self.ctx = ssl.create_default_context(cafile=str(SA_DIR / "ca.crt"))

    def get(self, path: str) -> dict:
        token = (SA_DIR / "token").read_text().strip()
        req = self._urllib.Request(self.base + path, headers={"Authorization": f"Bearer {token}"})
        with self._urllib.urlopen(req, context=self.ctx, timeout=10) as resp:
            return json.loads(resp.read())

    def service_ips(self, ref: str) -> list[str]:
        ns, name = ref.split("/", 1)
        spec = self.get(f"/api/v1/namespaces/{ns}/services/{name}")["spec"]
        return [ip for ip in spec.get("clusterIPs", [spec.get("clusterIP")]) if ip and ip != "None"]

    def enforced_pods(self, node: str) -> list[dict]:
        path = (
            "/api/v1/pods?labelSelector=agentcap.io%2Fenforce%3Dtrue"
            f"&fieldSelector=spec.nodeName%3D{node},status.phase%3DRunning"
        )
        return self.get(path).get("items", [])


def main() -> int:  # pragma: no cover - requires a node with BPF privileges
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    from prometheus_client import Counter, Gauge, start_http_server

    denies = Counter("agentcap_enforcer_denied_total", "Egress attempts refused", ["dst", "dport", "op"])
    attached = Gauge("agentcap_enforcer_attached_pods", "Pods with the enforcer attached")
    start_http_server(int(os.environ.get("METRICS_PORT", "9102")))

    node = os.environ["NODE_NAME"]
    obj = Path(os.environ.get("BPF_OBJECT", "/opt/agentcap/agentcap_connect.bpf.o"))
    pin_dir = Path(os.environ.get("PIN_DIR", "/sys/fs/bpf/agentcap"))
    cgroot = Path(os.environ.get("CGROUP_ROOT", "/sys/fs/cgroup"))
    audit = os.environ.get("ENFORCER_MODE", "enforce") == "audit"
    kube = Kube()

    gateway_ips = kube.service_ips(os.environ.get("GATEWAY_SERVICE", "agentcap-system/agentcap-gateway"))
    dns_ips = kube.service_ips(os.environ.get("DNS_SERVICE", "kube-system/kube-dns"))
    extra = []
    for item in filter(None, os.environ.get("EXTRA_ALLOW", "").split(",")):
        cidr, _, port = item.rpartition(":")
        extra.append((cidr, int(port)))
    policy = EgressPolicy.for_agent_pod(gateway_ips, int(os.environ.get("GATEWAY_PORT", "8443")), dns_ips, extra)

    load_and_pin(obj, pin_dir)
    write_policy(policy, pin_dir, audit)
    print(json.dumps({"event": "enforcer_ready", "node": node, "gateway_ips": gateway_ips,
                      "dns_ips": dns_ips, "mode": "audit" if audit else "enforce"}), flush=True)

    done: dict[str, Path] = {}
    seen_counts: dict[tuple, int] = {}
    while True:
        try:
            pods = kube.enforced_pods(node)
            live = set()
            for pod in pods:
                uid = pod["metadata"]["uid"]
                live.add(uid)
                if uid in done:
                    continue
                cg = find_pod_cgroup(cgroot, uid)
                if cg is None:
                    continue
                attach(cg, pin_dir)
                done[uid] = cg
                print(json.dumps({"event": "enforcer_attached", "pod": pod["metadata"]["name"],
                                  "namespace": pod["metadata"]["namespace"], "cgroup": str(cg)}), flush=True)
            for uid in set(done) - live:
                done.pop(uid)  # cgroup is gone with the pod; programs detach automatically
            attached.set(len(done))

            dump = json.loads(bpftool("map", "dump", "pinned", str(pin_dir / "maps" / "deny_events"), "-j") or "[]")
            for ev in parse_deny_dump(dump):
                k = (ev["cgroup_id"], ev["dst"], ev["dport"], ev["op"])
                new = ev["count"] - seen_counts.get(k, 0)
                if new > 0:
                    seen_counts[k] = ev["count"]
                    denies.labels(ev["dst"], str(ev["dport"]), ev["op"]).inc(new)
                    print(json.dumps({"event": "egress_denied", "node": node, "new": new, **ev,
                                      "mode": "audit" if audit else "enforce"}), flush=True)
        except Exception as exc:  # keep enforcing; report and retry
            print(json.dumps({"event": "enforcer_error", "error": type(exc).__name__, "detail": str(exc)[:200]}),
                  flush=True)
        time.sleep(float(os.environ.get("POLL_SECONDS", "2")))


if __name__ == "__main__":  # pragma: no cover
    socket.setdefaulttimeout(10)
    raise SystemExit(main())
