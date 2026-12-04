"""Scenario 2: replaying a lease that was already used."""

import threading

from tests.harness import BUCKET

RESOURCE = f"s3://{BUCKET}/reports/q3-report.pdf"


def _lease(cp, **who):
    r = cp.request_action("s3:GetObject", RESOURCE, **who)
    assert r.status_code == 201, r.text
    return r.json()["lease_token"]


def test_used_lease_is_rejected(control_plane):
    cp = control_plane
    token = _lease(cp)
    assert cp.execute(token).status_code == 200
    replay = cp.execute(token)
    assert replay.status_code == 403
    assert replay.json() == {"detail": "Invalid, expired, or already consumed lease token"}
    assert len(cp.audit("s3_execution_succeeded")) == 1
    assert cp.audit("lease_execution_rejected")[-1]["outcome"] == "invalid_token"


def test_replay_many_times_never_executes_twice(control_plane):
    cp = control_plane
    token = _lease(cp)
    codes = [cp.execute(token).status_code for _ in range(5)]
    assert codes == [200, 403, 403, 403, 403]


def test_concurrent_replay_single_winner(control_plane):
    """Ten racing executions of one lease: exactly one reaches S3."""
    from broker.database import consume_lease

    cp = control_plane
    token = _lease(cp)
    results = []
    barrier = threading.Barrier(10)

    def worker():
        barrier.wait()
        results.append(consume_lease(token, db_path=cp.db_path))

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r is not None for r in results) == 1


def test_task_cannot_mint_second_lease(control_plane):
    cp = control_plane
    r = cp.request_action("s3:GetObject", RESOURCE)
    task_id = r.json()["task_id"]
    again = cp.gateway.post("/v1/leases", json={"task_id": task_id, "action": "s3:GetObject", "resource": RESOURCE},
                            headers=cp.headers())
    assert again.status_code == 409


def test_nonce_extracted_from_signed_token_is_useless(control_plane):
    """Opaque replay of the secret inside a signed token is refused (signed-only mode)."""
    import base64
    import json

    cp = control_plane
    token = _lease(cp)
    payload = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
    assert cp.execute(payload["nonce"]).status_code == 403
    assert cp.execute(token).status_code == 200  # the real lease was not burned
