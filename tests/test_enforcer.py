"""eBPF enforcer: map encoding, cgroup discovery, deny-log decoding, and the C source."""

import ipaddress
import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from enforcer.loader import PROGRAMS, find_pod_cgroup, hex_args, parse_deny_dump, pod_cgroup_candidates
from enforcer.policy import DENY_MARK, EgressPolicy, lpm_key_bytes, value_bytes

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "enforcer/bpf/agentcap_connect.bpf.c").read_text()


def test_lpm_key_layout_matches_c_struct():
    key = lpm_key_bytes(ipaddress.ip_network("10.96.0.10/32"))
    assert key == struct.pack("<I", 32) + bytes([10, 96, 0, 10])
    assert len(lpm_key_bytes(ipaddress.ip_network("fd00:ec2::254/128"))) == 20
    assert value_bytes(DENY_MARK) == b"\xff\xff\xff\xff"
    assert hex_args(b"\x00\xff") == ["00", "ff"]


def test_map_entries_cover_both_families():
    entries = EgressPolicy.for_agent_pod(["10.96.10.20"], 8443, ["10.96.0.10"]).map_entries()
    names = {n for n, _, _ in entries}
    assert names == {"allow_v4", "allow_v6"}
    deny = [k for n, k, v in entries if v == value_bytes(DENY_MARK)]
    assert struct.pack("<I", 32) + bytes([169, 254, 169, 254]) in deny


def test_find_pod_cgroup_both_drivers(tmp_path):
    uid = "1234-abcd-5678"
    plain, systemd = pod_cgroup_candidates(uid)
    a = tmp_path / "cgfs" / "kubepods" / "besteffort" / plain
    a.mkdir(parents=True)
    assert find_pod_cgroup(tmp_path / "cgfs", uid) == a
    b = tmp_path / "sd" / "kubepods.slice" / "kubepods-burstable.slice" / f"kubepods-burstable-{systemd}.slice"
    b.mkdir(parents=True)
    assert find_pod_cgroup(tmp_path / "sd", uid) == b
    assert find_pod_cgroup(tmp_path / "sd", "nope") is None


def test_parse_deny_dump_raw_and_btf():
    daddr = struct.unpack("<I", bytes([169, 254, 169, 254]))[0]
    key = struct.pack("<Q4IHHI", 77, daddr, 0, 0, 0, 80, 2, 0)
    val = struct.pack("<QQ", 3, 123)
    raw = [{"key": [f"0x{b:02x}" for b in key], "value": [f"0x{b:02x}" for b in val]}]
    btf = [{"key": {"cgroup_id": 77, "daddr": [daddr, 0, 0, 0], "dport": 80, "family": 2, "proto": 0},
            "value": {"count": 3, "last_ns": 123}}]
    expected = [{"cgroup_id": 77, "dst": "169.254.169.254", "dport": 80, "op": "connect", "count": 3, "last_ns": 123}]
    assert parse_deny_dump(raw) == expected
    assert parse_deny_dump(btf) == expected


def test_c_source_defines_programs_and_maps_the_loader_expects():
    for fn, attach in PROGRAMS.items():
        assert re.search(rf'SEC\("cgroup/{attach}"\)\s*int {fn}\(struct bpf_sock_addr \*ctx\)', SRC)
    for m in ("allow_v4", "allow_v6", "deny_events", "config"):
        assert f"}} {m} SEC(\".maps\")" in SRC
    assert 'char LICENSE[] SEC("license") = "GPL";' in SRC
    assert "struct deny_key {\n\t__u64 cgroup_id;\n\t__u32 daddr[4];\n\t__u16 dport;\n\t__u16 family;\n\t__u32 proto;" in SRC


@pytest.mark.skipif(shutil.which("clang") is None, reason="clang not installed")
def test_bpf_object_compiles(tmp_path):
    out = tmp_path / "x.o"
    res = subprocess.run(["clang", "-O2", "-g", "-Wall", "-Werror", "-target", "bpf", "-c",
                          str(ROOT / "enforcer/bpf/agentcap_connect.bpf.c"), "-o", str(out)],
                         capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert out.read_bytes()[:4] == b"\x7fELF"


def test_shell_scripts_parse():
    for script in list((ROOT / "enforcer/scripts").glob("*.sh")) + list((ROOT / "scripts").glob("*.sh")):
        res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert res.returncode == 0, f"{script}: {res.stderr}"
