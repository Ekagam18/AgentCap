# AgentCap attack suite

One file per threat scenario from the project plan. Each runs in-process
(gateway + broker + moto AWS) with `pytest tests/attacks`, and the cluster-only
checks run against a live kind/EKS deployment with `scripts/run_attacks.sh`.

| Scenario (deck) | File | Expected result |
|---|---|---|
| Prompt injection (wrong resource) | `test_attack_prompt_injection.py` | denied / approval required |
| Replay a used lease | `test_attack_replay.py` | rejected |
| Expired lease | `test_attack_expired_lease.py` | rejected |
| Lease used from another pod | `test_attack_cross_pod.py` | rejected (workload-bound) |
| Direct AWS call bypassing broker | `test_attack_direct_bypass.py` (+ `live/`) | blocked |
| High-impact action (delete bucket) | `test_attack_high_impact.py` | denied / approval required |
| Broker failure | `test_attack_broker_failure.py` | no credentials, fails safe |
| Audit tampering (residual risk TH-15) | `test_attack_audit_tamper.py` | detected |
