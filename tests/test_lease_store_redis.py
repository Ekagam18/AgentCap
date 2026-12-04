"""Redis lease store: atomic single-use consume via Lua, binding checks, TTL."""

import threading
import time

import pytest

fakeredis = pytest.importorskip("fakeredis")
pytest.importorskip("lupa")

from broker.database import get_audit_events  # noqa: E402
from broker.lease_store import LeaseStoreConfigError, RedisLeaseStore, lease_store_from_env  # noqa: E402
from broker.tasks import create_task  # noqa: E402

RES = "s3://agentcap-demo/reports/a.txt"


@pytest.fixture
def store():
    return RedisLeaseStore(fakeredis.FakeRedis())


def _issue(store, db, **kw):
    task = create_task("agent-1", "s3:GetObject", RES, db_path=db)
    args = dict(ttl_seconds=60, workload_id="ns/sa/u1", token_format="signed", db_path=db)
    args.update(kw)
    return store.issue(task["task_id"], "agent-1", "s3:GetObject", RES, **args)


def test_issue_and_consume_once(store, tmp_path):
    db = tmp_path / "db"
    rec = _issue(store, db)
    kw = dict(db_path=db, agent_id="agent-1", workload_id="ns/sa/u1", lease_id=rec["lease_id"], token_format="signed")
    row = store.consume(rec["token"], **kw)
    assert row["resource"] == RES and row["lease_id"] == rec["lease_id"]
    assert store.consume(rec["token"], **kw) is None
    events = [e["event_type"] for e in get_audit_events(db_path=db)]
    assert events == ["task_registered", "lease_issued", "lease_consumed"]


@pytest.mark.parametrize("override", [
    {"agent_id": "agent-2"}, {"workload_id": "ns/sa/u2"}, {"lease_id": "other"}, {"token_format": "opaque"},
])
def test_binding_mismatch_does_not_burn_lease(store, tmp_path, override):
    db = tmp_path / "db"
    rec = _issue(store, db)
    kw = dict(db_path=db, agent_id="agent-1", workload_id="ns/sa/u1", lease_id=rec["lease_id"], token_format="signed")
    assert store.consume(rec["token"], **{**kw, **override}) is None
    assert store.consume(rec["token"], **kw) is not None


def test_expiry(store, tmp_path):
    db = tmp_path / "db"
    rec = _issue(store, db, ttl_seconds=0.2)
    time.sleep(0.3)
    assert store.consume(rec["token"], db_path=db, agent_id="agent-1", workload_id=None, lease_id=None,
                         token_format=None) is None


def test_concurrent_consume_single_winner(store, tmp_path):
    db = tmp_path / "db"
    rec = _issue(store, db)
    results = []
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        results.append(store.consume(rec["token"], db_path=db, agent_id="agent-1", workload_id="ns/sa/u1",
                                     lease_id=rec["lease_id"], token_format="signed"))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(r is not None for r in results) == 1


def test_redis_failure_rolls_back_task_claim(tmp_path):
    class Broken(fakeredis.FakeRedis):
        def set(self, *a, **k):
            raise ConnectionError("redis down")

    store = RedisLeaseStore(Broken())
    db = tmp_path / "db"
    task = create_task("agent-1", "s3:GetObject", RES, db_path=db)
    with pytest.raises(ConnectionError):
        store.issue(task["task_id"], "agent-1", "s3:GetObject", RES, ttl_seconds=60, workload_id=None,
                    token_format="signed", db_path=db)
    from broker.tasks import get_task

    assert get_task(task["task_id"], db_path=db)["status"] == "approved"  # not claimed
    assert get_audit_events(event_type="lease_issued", db_path=db) == []


def test_store_selection():
    assert lease_store_from_env({}).name == "sqlite"
    with pytest.raises(LeaseStoreConfigError):
        lease_store_from_env({"LEASE_STORE": "redis"})
    with pytest.raises(LeaseStoreConfigError):
        lease_store_from_env({"LEASE_STORE": "etcd"})


def test_full_flow_through_api_with_redis(control_plane, monkeypatch):
    import broker.main as broker_main

    store = RedisLeaseStore(fakeredis.FakeRedis())
    broker_main.app.dependency_overrides[broker_main.get_lease_store] = lambda: store
    cp = control_plane
    token = cp.request_action("s3:GetObject", "s3://agentcap-demo/reports/q3-report.pdf").json()["lease_token"]
    assert cp.execute(token).status_code == 200
    assert cp.execute(token).status_code == 403
    assert cp.execute(token, uid="uid-b").status_code == 403
