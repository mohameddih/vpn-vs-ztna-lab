"""Policy Decision Point (PDP).

The PEP (nginx) calls this on every request via nginx auth_request. The PDP:
  1. verifies the access token (signature, expiry, audience, issuer),
  2. confirms the token is bound to the device cert the PEP presents,
  3. assembles an input document and asks OPA for an allow/deny decision,
  4. returns 200 (allow) or 403 (deny) plus identity headers for the upstream.

Splitting enforcement (PEP) from decision (PDP + OPA) is the core NIST SP
800-207 pattern. The PDP holds no network path to the protected app; it only
answers yes/no, so compromising it does not itself grant data access.
"""
from __future__ import annotations

import os
import sys
from urllib.parse import unquote

import jwt
import requests
from flask import Flask, jsonify, request

sys.path.append("/app")
from common import device_thumbprint, json_log, verify_token  # noqa: E402

app = Flask(__name__)

OPA_URL = os.environ.get("OPA_URL", "http://opa:8181/v1/data/ztna/authz/decision")
AUDIT = os.environ.get("AUDIT_LOG", "/audit/pdp.log")

# Static resource catalogue: maps the upstream app to its sensitivity label.
RESOURCES = {
    "crown-jewels-api": "high",
    "internal-web": "low",
}


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/authz")
def authz():
    """nginx auth_request target. Reads context from forwarded headers."""
    app_name = request.headers.get("X-Ztna-App", "")
    method = request.headers.get("X-Original-Method", "GET")
    path = request.headers.get("X-Original-URI", "/")
    auth = request.headers.get("Authorization", "")
    # The PEP forwards the client certificate taken from the verified mTLS
    # handshake ($ssl_client_escaped_cert, URL-escaped PEM). The PDP hashes it
    # itself, so the client never supplies the thumbprint it is checked against.
    escaped_cert = request.headers.get("X-Device-Cert", "")
    try:
        presented_tp = device_thumbprint(unquote(escaped_cert)) if escaped_cert else None
    except ValueError:  # malformed certificate -> treat as no device presented
        presented_tp = None
    # Device posture is attested by the agent and relayed by the PEP.
    posture_score = int(request.headers.get("X-Device-Posture-Score", "0") or "0")
    managed = request.headers.get("X-Device-Managed", "false") == "true"
    disk = request.headers.get("X-Device-Disk-Encrypted", "false") == "true"
    patched = request.headers.get("X-Device-Patched", "false") == "true"

    def deny(reason: str, claims: dict | None = None):
        json_log(AUDIT, {"event": "decision", "allow": False, "app": app_name,
                         "path": path, "method": method,
                         "user": (claims or {}).get("sub"), "reason": reason})
        return jsonify(allow=False, reason=reason), 403

    token_valid = True
    claims: dict = {}
    if not auth.startswith("Bearer "):
        return deny("missing bearer token")
    try:
        claims = verify_token(auth[7:], presented_thumbprint=presented_tp)
    except jwt.InvalidTokenError as exc:
        token_valid = False  # let OPA record the specific reason uniformly

    opa_input = {
        "input": {
            "subject": {
                "user": claims.get("sub", "unknown"),
                "role": claims.get("role", "none"),
                "mfa": bool(claims.get("mfa", False)),
            },
            "device": {
                "id": claims.get("device_id", "unknown"),
                "managed": managed,
                "disk_encrypted": disk,
                "patched": patched,
                "posture_score": posture_score,
            },
            "resource": {
                "app": app_name,
                "path": path,
                "method": method,
                "sensitivity": RESOURCES.get(app_name, "high"),
            },
            "context": {
                "token_valid": token_valid,
                "token_bound_to_device": token_valid and claims.get("cnf") is not None,
            },
        }
    }

    try:
        resp = requests.post(OPA_URL, json=opa_input, timeout=3)
        resp.raise_for_status()
        decision = resp.json().get("result", {"allow": False, "reason": "no decision"})
    except requests.RequestException as exc:
        return deny(f"policy engine unreachable: {exc}", claims)

    if not decision.get("allow"):
        return deny(decision.get("reason", "denied by policy"), claims)

    json_log(AUDIT, {"event": "decision", "allow": True, "app": app_name,
                     "path": path, "method": method, "user": claims.get("sub"),
                     "role": claims.get("role"),
                     "obligations": decision.get("obligations", [])})
    out = jsonify(allow=True)
    out.headers["X-Ztna-User"] = claims.get("sub", "")
    out.headers["X-Ztna-Role"] = claims.get("role", "")
    out.headers["X-Ztna-Obligations"] = ",".join(decision.get("obligations", []))
    return out


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9100)
