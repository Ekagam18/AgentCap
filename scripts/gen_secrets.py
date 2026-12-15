#!/usr/bin/env python3
"""Generate every secret AgentCap needs into deploy/.secrets/ (git-ignored).

    python scripts/gen_secrets.py                 # first run: create everything
    python scripts/gen_secrets.py --rotate-agent agent-1 [--grace-days 7]
    python scripts/gen_secrets.py --rotate-lease-key

Files:
  admin-api-key, gateway-shared-secret, redis-password, workload-dev-secret
  user-api-key              key of the *user side* that registers intents (AI Risk Engine); never given to agents
  agent-<id>.key            plaintext agent key (mounted only into that agent)
  agent-keyring.json        sha256 digests only (mounted into gateway and broker)
  lease-signing.pem/.pub.pem  Ed25519 lease signing key pair
  lease-previous-*.pub.pem  rotated-out public keys still accepted for verification
  ca.crt/ca.key, gateway.crt/gateway.key   TLS for the gateway
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import secrets
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from shared.keyring import digest_key  # noqa: E402

GATEWAY_DNS = [
    "agentcap-gateway",
    "agentcap-gateway.agentcap-system",
    "agentcap-gateway.agentcap-system.svc",
    "agentcap-gateway.agentcap-system.svc.cluster.local",
    "localhost",
]


def write(path: Path, data: bytes | str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    path.write_bytes(data)
    os.chmod(path, mode)


def token() -> str:
    return secrets.token_urlsafe(32)


def gen_ed25519(out: Path) -> None:
    key = Ed25519PrivateKey.generate()
    write(out / "lease-signing.pem", key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    write(out / "lease-signing.pub.pem", key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), 0o644)


def gen_tls(out: Path, days: int = 365) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AgentCap Dev CA")])
    ca = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                     content_commitment=False, key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        # Python 3.13+ verifies with VERIFY_X509_STRICT, which needs key identifiers.
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    sans = [x509.DNSName(d) for d in GATEWAY_DNS] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agentcap-gateway")]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False,
                                     content_commitment=False, key_encipherment=False, data_encipherment=False,
                                     key_agreement=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    write(out / "ca.crt", ca.public_bytes(pem), 0o644)
    write(out / "ca.key", ca_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    write(out / "gateway.crt", cert.public_bytes(pem), 0o644)
    write(out / "gateway.key", key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def tls_needs_upgrade(out: Path) -> bool:
    """True when the dev TLS files are missing or predate the strict-verification fix."""
    try:
        cert = x509.load_pem_x509_certificate((out / "gateway.crt").read_bytes())
        cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        ca = x509.load_pem_x509_certificate((out / "ca.crt").read_bytes())
        ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except (OSError, ValueError, x509.ExtensionNotFound):
        return True
    return False


def load_ring(out: Path) -> dict:
    p = out / "agent-keyring.json"
    return json.loads(p.read_text()) if p.exists() else {"agents": []}


def add_agent_key(out: Path, agent_id: str, workloads: list[str], grace_days: int | None) -> None:
    ring = load_ring(out)
    agent = next((a for a in ring["agents"] if a["agent_id"] == agent_id), None)
    if agent is None:
        agent = {"agent_id": agent_id, "keys": [], "workloads": workloads}
        ring["agents"].append(agent)
    if grace_days is not None:
        until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=grace_days)).isoformat()
        for k in agent["keys"]:
            k.setdefault("not_after", until)
    plaintext = token()
    kid = f"{agent_id}-{dt.datetime.now(dt.timezone.utc):%Y%m%d%H%M%S}"
    agent["keys"].append({"kid": kid, "sha256": digest_key(plaintext)})
    write(out / f"agent-{agent_id}.key", plaintext)
    write(out / "agent-keyring.json", json.dumps(ring, indent=2), 0o644)
    print(f"agent {agent_id}: new key {kid}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=ROOT / "deploy" / ".secrets")
    parser.add_argument("--rotate-agent", metavar="AGENT_ID")
    parser.add_argument("--grace-days", type=int, default=7)
    parser.add_argument("--rotate-lease-key", action="store_true")
    parser.add_argument("--force", action="store_true", help="overwrite an existing secrets directory")
    args = parser.parse_args()
    out: Path = args.out

    if args.rotate_agent:
        add_agent_key(out, args.rotate_agent, ["agentcap-agents/agent-runner"], args.grace_days)
        return 0
    if args.rotate_lease_key:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S")
        (out / "lease-signing.pub.pem").rename(out / f"lease-previous-{stamp}.pub.pem")
        gen_ed25519(out)
        print("lease signing key rotated; keep lease-previous-*.pub.pem for at least one lease TTL")
        return 0

    if (out / "admin-api-key").exists() and not args.force:
        if not (out / "user-api-key").exists():  # added with the AI Risk Engine
            write(out / "user-api-key", token())
            print(f"added user-api-key to {out}")
        if tls_needs_upgrade(out):
            gen_tls(out)
            print(f"regenerated TLS certificates in {out} (needed by Python 3.13+)")
            return 0
        print(f"{out} already populated (use --force to regenerate, or the --rotate-* options)")
        return 0
    for name in ("admin-api-key", "gateway-shared-secret", "redis-password", "workload-dev-secret", "user-api-key"):
        write(out / name, token())
    gen_ed25519(out)
    gen_tls(out)
    if (out / "agent-keyring.json").exists():
        (out / "agent-keyring.json").unlink()
    add_agent_key(out, "agent-1", ["agentcap-agents/agent-runner"], None)
    write(out / ".gitignore", "*\n", 0o644)
    print(f"secrets written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
