"""Ed25519-signed one-action lease tokens.

Token format (all parts base64url without padding)::

    acl1.<payload>.<signature>

``payload`` is canonical JSON with these claims:

    v      token format version (1)
    kid    signing key id (first 16 hex chars of SHA-256 of the raw public key)
    lid    lease id
    tid    task id
    sub    agent id the lease is bound to
    wid    workload identity the lease is bound to (or null in legacy mode)
    act    the single permitted action, e.g. s3:GetObject
    res    the single permitted resource, e.g. s3://bucket/key
    iat    issued-at (epoch seconds)
    exp    expiry (epoch seconds)
    nonce  256-bit single-use secret; only its SHA-256 is stored server-side

The signature covers ``acl1.<payload>``. A valid signature proves the broker
issued the claims; single use is still enforced by the lease store, which
atomically consumes the nonce exactly once.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

__all__ = [
    "TOKEN_PREFIX",
    "MAX_TOKEN_LENGTH",
    "LeaseClaims",
    "LeaseKeyConfigError",
    "LeaseSigner",
    "LeaseTokenError",
    "LeaseVerifier",
    "is_signed_token",
    "key_id_for",
    "load_signer_from_env",
    "load_verifier_from_env",
]

logger = logging.getLogger(__name__)

TOKEN_PREFIX = "acl1"
MAX_TOKEN_LENGTH = 4096
_REQUIRED_CLAIMS = ("v", "kid", "lid", "tid", "sub", "act", "res", "iat", "exp", "nonce")


class LeaseTokenError(ValueError):
    """A lease token is malformed, forged, expired, or signed by an unknown key."""


class LeaseKeyConfigError(RuntimeError):
    """Lease signing keys are missing or invalid for the current environment."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not text or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in text):
        raise LeaseTokenError("Malformed lease token encoding")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise LeaseTokenError("Malformed lease token encoding") from None


def key_id_for(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def is_signed_token(token: object) -> bool:
    return isinstance(token, str) and token.startswith(TOKEN_PREFIX + ".")


@dataclass(frozen=True, slots=True)
class LeaseClaims:
    lease_id: str
    task_id: str
    agent_id: str
    workload_id: str | None
    action: str
    resource: str
    issued_at: int
    expires_at: int
    nonce: str
    kid: str

    def to_payload(self) -> dict:
        return {
            "v": 1,
            "kid": self.kid,
            "lid": self.lease_id,
            "tid": self.task_id,
            "sub": self.agent_id,
            "wid": self.workload_id,
            "act": self.action,
            "res": self.resource,
            "iat": self.issued_at,
            "exp": self.expires_at,
            "nonce": self.nonce,
        }


class LeaseSigner:
    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key
        self.public_key = private_key.public_key()
        self.kid = key_id_for(self.public_key)

    def sign(
        self,
        *,
        lease_id: str,
        task_id: str,
        agent_id: str,
        workload_id: str | None,
        action: str,
        resource: str,
        nonce: str,
        expires_at: float,
        issued_at: float | None = None,
    ) -> str:
        issued = int(time.time() if issued_at is None else issued_at)
        claims = LeaseClaims(
            lease_id=lease_id,
            task_id=task_id,
            agent_id=agent_id,
            workload_id=workload_id,
            action=action,
            resource=resource,
            issued_at=issued,
            # Round down so the signed expiry never outlives the stored lease.
            expires_at=int(expires_at),
            nonce=nonce,
            kid=self.kid,
        )
        payload = json.dumps(claims.to_payload(), sort_keys=True, separators=(",", ":"))
        signing_input = f"{TOKEN_PREFIX}.{_b64e(payload.encode('utf-8'))}"
        signature = self._private_key.sign(signing_input.encode("ascii"))
        token = f"{signing_input}.{_b64e(signature)}"
        if len(token) > MAX_TOKEN_LENGTH:
            raise LeaseTokenError("Lease token would exceed the maximum length")
        return token

    def verifier(self, extra_public_keys: list[Ed25519PublicKey] | None = None) -> LeaseVerifier:
        return LeaseVerifier([self.public_key, *(extra_public_keys or [])])


class LeaseVerifier:
    """Verify tokens against one or more public keys (current + rotated-out keys)."""

    def __init__(self, public_keys: list[Ed25519PublicKey]) -> None:
        if not public_keys:
            raise LeaseKeyConfigError("At least one lease verification key is required")
        self._keys = {key_id_for(k): k for k in public_keys}

    @property
    def key_ids(self) -> frozenset[str]:
        return frozenset(self._keys)

    def verify(self, token: str, now: float | None = None) -> LeaseClaims:
        if not isinstance(token, str) or len(token) > MAX_TOKEN_LENGTH:
            raise LeaseTokenError("Malformed lease token")
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
            raise LeaseTokenError("Malformed lease token")
        payload_raw = _b64d(parts[1])
        signature = _b64d(parts[2])
        try:
            payload = json.loads(payload_raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise LeaseTokenError("Malformed lease token payload") from None
        if not isinstance(payload, dict) or any(c not in payload for c in _REQUIRED_CLAIMS):
            raise LeaseTokenError("Lease token is missing required claims")
        if payload.get("v") != 1:
            raise LeaseTokenError("Unsupported lease token version")
        key = self._keys.get(payload.get("kid"))
        if key is None:
            raise LeaseTokenError("Lease token signed by an unknown key")
        try:
            key.verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"))
        except InvalidSignature:
            raise LeaseTokenError("Lease token signature is invalid") from None

        for name in ("lid", "tid", "sub", "act", "res", "nonce", "kid"):
            if not isinstance(payload[name], str) or not payload[name]:
                raise LeaseTokenError("Lease token has invalid claims")
        if payload.get("wid") is not None and not isinstance(payload["wid"], str):
            raise LeaseTokenError("Lease token has invalid claims")
        for name in ("iat", "exp"):
            if isinstance(payload[name], bool) or not isinstance(payload[name], int):
                raise LeaseTokenError("Lease token has invalid claims")

        now = time.time() if now is None else now
        if payload["exp"] <= now:
            raise LeaseTokenError("Lease token has expired")

        return LeaseClaims(
            lease_id=payload["lid"],
            task_id=payload["tid"],
            agent_id=payload["sub"],
            workload_id=payload.get("wid"),
            action=payload["act"],
            resource=payload["res"],
            issued_at=payload["iat"],
            expires_at=payload["exp"],
            nonce=payload["nonce"],
            kid=payload["kid"],
        )


# -- key loading -------------------------------------------------------------


def _load_private_pem(path: str) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise LeaseKeyConfigError(
            f"LEASE_SIGNING_KEY_FILE could not be loaded ({type(exc).__name__})"
        ) from None
    if not isinstance(key, Ed25519PrivateKey):
        raise LeaseKeyConfigError("LEASE_SIGNING_KEY_FILE must contain an Ed25519 private key")
    return key


def _load_public_pem(path: str) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise LeaseKeyConfigError(
            f"Lease public key {Path(path).name} could not be loaded ({type(exc).__name__})"
        ) from None
    if not isinstance(key, Ed25519PublicKey):
        raise LeaseKeyConfigError("Lease public keys must be Ed25519")
    return key


def _is_production(env: Mapping[str, str]) -> bool:
    return (env.get("AGENTCAP_ENV") or "").strip().lower() in {"prod", "production"}


@functools.lru_cache(maxsize=8)
def _signer_cached(key_file: str, key_b64: str, production: bool) -> LeaseSigner:
    if key_file:
        return LeaseSigner(_load_private_pem(key_file))
    if key_b64:
        try:
            seed = base64.b64decode(key_b64, validate=True)
            return LeaseSigner(Ed25519PrivateKey.from_private_bytes(seed))
        except (binascii.Error, ValueError):
            raise LeaseKeyConfigError(
                "LEASE_SIGNING_KEY must be a base64-encoded 32-byte Ed25519 seed"
            ) from None
    if production:
        raise LeaseKeyConfigError(
            "No lease signing key configured; set LEASE_SIGNING_KEY_FILE in production"
        )
    logger.warning(
        "No lease signing key configured; generated an ephemeral development key. "
        "Leases will not survive a restart."
    )
    return LeaseSigner(Ed25519PrivateKey.generate())


def load_signer_from_env(env: Mapping[str, str] | None = None) -> LeaseSigner:
    env = os.environ if env is None else env
    return _signer_cached(
        (env.get("LEASE_SIGNING_KEY_FILE") or "").strip(),
        (env.get("LEASE_SIGNING_KEY") or "").strip(),
        _is_production(env),
    )


def _extra_public_keys(env: Mapping[str, str]) -> list[Ed25519PublicKey]:
    raw = (env.get("LEASE_PREVIOUS_PUBLIC_KEY_FILES") or "").strip()
    return [_load_public_pem(p.strip()) for p in raw.split(",") if p.strip()]


def load_verifier_from_env(
    env: Mapping[str, str] | None = None, *, signer: LeaseSigner | None = None
) -> LeaseVerifier | None:
    """Verifier for the current key plus any rotated-out keys still in their grace period.

    The broker passes its signer. The gateway has no private key and uses
    ``LEASE_PUBLIC_KEY_FILE``; it returns None when that is not configured.
    """
    env = os.environ if env is None else env
    extra = _extra_public_keys(env)
    if signer is not None:
        return signer.verifier(extra)
    public_file = (env.get("LEASE_PUBLIC_KEY_FILE") or "").strip()
    if not public_file:
        return None
    return LeaseVerifier([_load_public_pem(public_file), *extra])
