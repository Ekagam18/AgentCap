import json
import time

import pytest

from shared.keyring import AgentKeyRing, KeyRingConfigError, digest_key

K1 = "agent-one-key-0123456789"
K2 = "agent-one-key-rotated-000"
K3 = "agent-two-key-0123456789"


def ring(**agent_overrides):
    a1 = {"agent_id": "agent-1", "keys": [{"kid": "old", "sha256": digest_key(K1)}, {"kid": "new", "key": K2}]}
    a1.update(agent_overrides)
    return AgentKeyRing.from_mapping({"agents": [a1, {"agent_id": "agent-2", "keys": [{"key": K3}]}]})


def test_multi_agent_and_rotation_overlap():
    r = ring()
    assert r.authenticate(K1).agent_id == "agent-1"
    assert r.authenticate(K2).key_id == "new"
    assert r.authenticate(K3).agent_id == "agent-2"
    assert r.authenticate("nope-nope-nope-nope") is None
    assert r.authenticate(None) is None and r.authenticate("") is None


def test_expired_key_rejected():
    past = time.time() - 10
    r = AgentKeyRing.from_mapping({"agents": [{"agent_id": "a", "keys": [{"key": K1, "not_after": past}]}]})
    assert r.authenticate(K1) is None
    r = AgentKeyRing.from_mapping({"agents": [{"agent_id": "a", "keys": [{"key": K1, "not_after": "2999-01-01T00:00:00Z"}]}]})
    assert r.authenticate(K1) is not None


def test_workload_restriction():
    r = ring(workloads=["agentcap-agents/agent-runner"])
    key = r.authenticate(K1)
    assert key.allows_workload("agentcap-agents/agent-runner")
    assert not key.allows_workload("default/default")
    assert not key.allows_workload(None)
    assert r.authenticate(K3).allows_workload(None)


@pytest.mark.parametrize("bad", [
    {}, {"agents": []}, {"agents": [{"agent_id": "", "keys": [{"key": K1}]}]},
    {"agents": [{"agent_id": "a", "keys": []}]}, {"agents": [{"agent_id": "a", "keys": [{"key": "short"}]}]},
    {"agents": [{"agent_id": "a", "keys": [{"sha256": "xyz"}]}]},
    {"agents": [{"agent_id": "a", "keys": [{"key": K1}], "workloads": ["no-slash"]}]},
])
def test_invalid_configs(bad):
    with pytest.raises(KeyRingConfigError):
        AgentKeyRing.from_mapping(bad)


def test_from_env_modes(tmp_path):
    assert AgentKeyRing.from_env({}) is None
    legacy = AgentKeyRing.from_env({"AGENT_API_KEY": K1, "AGENT_ID": "agent-x"})
    assert legacy.legacy and legacy.authenticate(K1).agent_id == "agent-x"
    short = AgentKeyRing.from_env({"AGENT_KEYS": f"agent-1:{K1},agent-2:{K3}"})
    assert short.authenticate(K3).agent_id == "agent-2"
    path = tmp_path / "ring.json"
    path.write_text(json.dumps({"agents": [{"agent_id": "f", "keys": [{"key": K1}]}]}))
    assert AgentKeyRing.from_env({"AGENT_KEYS_FILE": str(path), "AGENT_API_KEY": K3}).authenticate(K1).agent_id == "f"
    with pytest.raises(KeyRingConfigError):
        AgentKeyRing.from_env({"AGENT_KEYS_FILE": str(tmp_path / "missing.json")})
    with pytest.raises(KeyRingConfigError):
        AgentKeyRing.from_env({"AGENT_KEYS": "{not json"})
