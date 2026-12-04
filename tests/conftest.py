"""Shared fixtures: an in-process gateway + broker + moto AWS control plane."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.harness import BUCKET, OBJECTS, ControlPlane, configure_env


@pytest.fixture
def control_plane(tmp_path, monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    import broker.main as broker_main
    import gateway.main as gateway_main

    db_path, key = configure_env(monkeypatch, tmp_path)
    gateway_main._limiters.clear()

    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket=BUCKET)
        for k, body in OBJECTS.items():
            s3.put_object(Bucket=BUCKET, Key=k, Body=body)

        with TestClient(broker_main.app) as broker_tc:
            gateway_main.app.dependency_overrides[gateway_main.get_broker_client] = lambda: broker_tc
            with TestClient(gateway_main.app) as gateway_tc:
                plane = ControlPlane(gateway_tc, broker_tc, db_path, s3, tmp_path, key)
                try:
                    yield plane
                finally:
                    for c in plane.clients:
                        c.close()
                    gateway_main.app.dependency_overrides.clear()
                    broker_main.app.dependency_overrides.clear()
