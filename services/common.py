"""Shared helpers for the ZTNA lab services.

Kept deliberately small and dependency-light so each service stays readable.
Nothing here is production-hardened; it is a teaching implementation whose
behaviour is honest (the checks actually run), not a drop-in security library.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from typing import Any

import jwt  # PyJWT
from cryptography import x509
from cryptography.hazmat.primitives import serialization

# RS256 keypair shared via mounted volume. The IdP signs with the private key;
# the PDP verifies with the public key only (it never sees the private key).
PRIVATE_KEY_PATH = os.environ.get("JWT_PRIVATE_KEY", "/keys/jwt_private.pem")
PUBLIC_KEY_PATH = os.environ.get("JWT_PUBLIC_KEY", "/keys/jwt_public.pem")

ISSUER = "ztna-lab-idp"
AUDIENCE = "ztna-lab"
TOKEN_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", "120"))  # short-lived


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def device_thumbprint(client_cert_pem: str) -> str:
    """Stable fingerprint of a device client certificate.

    Used as the token's confirmation (cnf) claim so a stolen bearer token is
    useless from a different device. Per RFC 8705 the x5t#S256 value is the
    base64url SHA-256 of the certificate's DER encoding, so PEM formatting
    (line endings, trailing whitespace) does not change it.
    """
    cert = x509.load_pem_x509_certificate(client_cert_pem.strip().encode())
    der = cert.public_bytes(serialization.Encoding.DER)
    digest = hashlib.sha256(der).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def issue_token(*, user: str, role: str, mfa: bool, device_id: str,
                cert_thumbprint: str) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": user,
        "role": role,
        "mfa": mfa,
        "device_id": device_id,
        "cnf": {"x5t#S256": cert_thumbprint},  # bind token to the device cert
        "iat": now,
        "nbf": now,
        "exp": now + TOKEN_TTL_SECONDS,
    }
    return jwt.encode(claims, _read(PRIVATE_KEY_PATH), algorithm="RS256")


def verify_token(token: str, *, presented_thumbprint: str | None) -> dict[str, Any]:
    """Verify signature, standard claims, and device binding.

    Raises jwt.InvalidTokenError (or a subclass) on any failure.
    """
    claims = jwt.decode(
        token,
        _read(PUBLIC_KEY_PATH),
        algorithms=["RS256"],
        audience=AUDIENCE,
        issuer=ISSUER,
        options={"require": ["exp", "iat", "nbf", "sub", "aud", "iss"]},
    )
    bound = claims.get("cnf", {}).get("x5t#S256")
    if bound:
        if presented_thumbprint is None:
            raise jwt.InvalidTokenError("token is device-bound but no client cert presented")
        if presented_thumbprint != bound:
            raise jwt.InvalidTokenError("token not bound to the presenting device")
    return claims


def json_log(stream_path: str, record: dict[str, Any]) -> None:
    """Append one JSON line to an audit stream (used by the dashboard)."""
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **record}
    os.makedirs(os.path.dirname(stream_path), exist_ok=True)
    with open(stream_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
