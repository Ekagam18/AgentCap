import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from shared.lease_tokens import (
    LeaseKeyConfigError,
    LeaseSigner,
    LeaseTokenError,
    LeaseVerifier,
    is_signed_token,
    load_signer_from_env,
    load_verifier_from_env,
)


def sign(signer, **kw):
    args = dict(lease_id="l1", task_id="t1", agent_id="agent-1", workload_id="ns/sa/uid", action="s3:GetObject",
                resource="s3://b/reports/a.txt", nonce="n" * 43, expires_at=time.time() + 60)
    args.update(kw)
    return signer.sign(**args)


def test_roundtrip_claims():
    s = LeaseSigner(Ed25519PrivateKey.generate())
    token = sign(s)
    assert is_signed_token(token) and not is_signed_token("opaque")
    c = s.verifier().verify(token)
    assert (c.lease_id, c.agent_id, c.workload_id, c.action, c.resource, c.kid) == (
        "l1", "agent-1", "ns/sa/uid", "s3:GetObject", "s3://b/reports/a.txt", s.kid)


def test_expired_and_tampered_and_foreign():
    s = LeaseSigner(Ed25519PrivateKey.generate())
    with pytest.raises(LeaseTokenError, match="expired"):
        s.verifier().verify(sign(s, expires_at=time.time() - 1))
    token = sign(s)
    head, payload, sig = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["res"] = "s3://b/secrets/x"
    forged = ".".join([head, base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode(), sig])
    with pytest.raises(LeaseTokenError, match="signature"):
        s.verifier().verify(forged)
    other = LeaseSigner(Ed25519PrivateKey.generate())
    with pytest.raises(LeaseTokenError, match="unknown key"):
        other.verifier().verify(token)


@pytest.mark.parametrize("bad", ["", "acl1", "acl1.a.b.c", "acl2.e30.AA", "acl1.!!!.AA", "acl1.e30.AA", "x" * 5000])
def test_malformed(bad):
    s = LeaseSigner(Ed25519PrivateKey.generate())
    with pytest.raises(LeaseTokenError):
        s.verifier().verify(bad)


def test_rotation_previous_key_still_verifies(tmp_path):
    old = Ed25519PrivateKey.generate()
    new = Ed25519PrivateKey.generate()
    old_pub = tmp_path / "old.pub.pem"
    old_pub.write_bytes(old.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
    token = sign(LeaseSigner(old))
    verifier = load_verifier_from_env({"LEASE_PREVIOUS_PUBLIC_KEY_FILES": str(old_pub)}, signer=LeaseSigner(new))
    assert verifier.verify(token).lease_id == "l1"
    with pytest.raises(LeaseTokenError):
        LeaseSigner(new).verifier().verify(token)


def test_key_loading(tmp_path):
    key = Ed25519PrivateKey.generate()
    pem = tmp_path / "k.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    s1 = load_signer_from_env({"LEASE_SIGNING_KEY_FILE": str(pem)})
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    s2 = load_signer_from_env({"LEASE_SIGNING_KEY": base64.b64encode(seed).decode()})
    assert s1.kid == s2.kid
    pub = tmp_path / "k.pub.pem"
    pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    assert isinstance(load_verifier_from_env({"LEASE_PUBLIC_KEY_FILE": str(pub)}), LeaseVerifier)
    assert load_verifier_from_env({}) is None
    with pytest.raises(LeaseKeyConfigError):
        load_signer_from_env({"AGENTCAP_ENV": "production"})
    with pytest.raises(LeaseKeyConfigError):
        load_signer_from_env({"LEASE_SIGNING_KEY": "not-base64!"})
    dev = load_signer_from_env({"AGENTCAP_ENV": "dev"})
    assert dev.kid == load_signer_from_env({"AGENTCAP_ENV": "dev"}).kid  # stable within a process
