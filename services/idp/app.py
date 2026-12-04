"""Identity Provider (IdP).

Authenticates a user with password + TOTP (two factors), checks the device
posture presented by the device agent, and only then issues a short-lived,
device-bound access token. This is the "always verify" entry point: no token
is minted unless identity AND device posture both pass.

Users and devices live in small JSON files so the lab is self-contained; a real
IdP would be Entra ID / Okta / Keycloak backed by a directory and an MDM feed.
"""
from __future__ import annotations

import os
import sys
from urllib.parse import unquote

import bcrypt
import pyotp
import yaml
from flask import Flask, jsonify, request

sys.path.append("/app")
from common import device_thumbprint, issue_token, json_log  # noqa: E402

app = Flask(__name__)

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
AUDIT = os.environ.get("AUDIT_LOG", "/audit/idp.log")


def _load(name: str) -> dict:
    with open(os.path.join(DATA_DIR, name), "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.post("/token")
def token():
    """Exchange credentials + device posture for an access token."""
    body = request.get_json(silent=True) or {}
    user = body.get("username", "")
    password = body.get("password", "")
    otp = body.get("otp", "")
    device_id = body.get("device_id", "")
    posture = body.get("posture", {})
    # The PEP forwards the client certificate from the verified mTLS handshake
    # ($ssl_client_escaped_cert). The IdP is only reachable through the PEP, so
    # this header cannot be set by the client.
    client_cert = unquote(request.headers.get("X-Device-Cert", ""))

    users = _load("users.yaml")
    devices = _load("devices.yaml")

    def deny(reason: str, code: int = 401):
        json_log(AUDIT, {"event": "token_denied", "user": user,
                         "device": device_id, "reason": reason})
        return jsonify(error=reason), code

    u = users.get(user)
    if not u or not bcrypt.checkpw(password.encode(), u["password_hash"].encode()):
        return deny("invalid credentials")

    if not pyotp.TOTP(u["totp_secret"]).verify(otp, valid_window=1):
        return deny("invalid or missing TOTP (second factor)")

    dev = devices.get(device_id)
    if not dev or not dev.get("managed"):
        return deny("device is not enrolled/managed", code=403)

    # Device posture is scored; the real gate is enforced centrally by policy,
    # but the IdP refuses to mint a token for an obviously non-compliant device.
    if not posture.get("disk_encrypted") or not posture.get("patched"):
        return deny("device posture check failed", code=403)

    if not client_cert:
        return deny("missing device client certificate", code=400)
    try:
        thumb = device_thumbprint(client_cert)
    except ValueError:
        return deny("malformed device client certificate", code=400)

    tok = issue_token(
        user=user,
        role=u["role"],
        mfa=True,
        device_id=device_id,
        cert_thumbprint=thumb,
    )
    json_log(AUDIT, {"event": "token_issued", "user": user,
                     "role": u["role"], "device": device_id})
    return jsonify(access_token=tok, token_type="Bearer", expires_in=120)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9000)
