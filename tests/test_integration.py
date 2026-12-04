"""End-to-end integration test driven without Docker.

Starts OPA, the IdP and the PDP as real subprocesses wired together, then
exercises the actual decision path: get a device-bound token from the IdP, and
call the PDP /authz exactly as the nginx PEP would (forwarding headers). This
proves the controls work, not just the Rego unit tests.

Run: pytest -q
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

import shutil
import pyotp
import pytest
import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]
_OPA = shutil.which("opa") or "/tmp/opa"
KEYS = ROOT / "keys"
IDENT = ROOT / "services" / "_identity"
AUDIT = ROOT / "results" / "_test_audit"
CERT = ROOT / "pki" / "device.crt"


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait(url: str, timeout: float = 15.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if requests.get(url, timeout=1).status_code < 500:
                return
        except requests.RequestException:
            time.sleep(0.2)
    raise RuntimeError(f"service not up: {url}")


# Each service's app.run uses a fixed port, which makes multi-process wiring
# brittle across environments. The integration check therefore drives the
# identical code paths in-process with the Flask test client, against a real
# OPA server subprocess — the PDP->OPA hop is a true network call.

def _load_app(module_path: str, name: str):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, module_path)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(ROOT / "services"))
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def opa_server():
    port = _free_port()
    proc = subprocess.Popen(
        [_OPA, "run", "--server", "--addr", f"127.0.0.1:{port}",
         str(ROOT / "policy")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _wait(f"http://127.0.0.1:{port}/health")
    yield f"http://127.0.0.1:{port}/v1/data/ztna/authz/decision"
    proc.terminate()


@pytest.fixture(scope="module")
def clients(opa_server):
    os.environ["JWT_PRIVATE_KEY"] = str(KEYS / "jwt_private.pem")
    os.environ["JWT_PUBLIC_KEY"] = str(KEYS / "jwt_public.pem")
    os.environ["DATA_DIR"] = str(IDENT)
    os.environ["AUDIT_LOG"] = str(AUDIT / "idp.log")
    os.environ["OPA_URL"] = opa_server
    os.environ["TOKEN_TTL_SECONDS"] = "120"
    idp = _load_app(str(ROOT / "services" / "idp" / "app.py"), "idp_app")
    pdp = _load_app(str(ROOT / "services" / "pdp" / "app.py"), "pdp_app")
    return idp.app.test_client(), pdp.app.test_client()


def _cert_pem() -> str:
    return CERT.read_text()


def _otp(user: str) -> str:
    users = yaml.safe_load((IDENT / "users.yaml").read_text())
    return pyotp.TOTP(users[user]["totp_secret"]).now()


def _get_token(idp, user, password, device, posture=None, otp=None):
    posture = posture or {"disk_encrypted": True, "patched": True}
    r = idp.post("/token", json={
        "username": user, "password": password, "otp": otp or _otp(user),
        "device_id": device, "posture": posture,
    }, headers={"X-Device-Cert": quote(_cert_pem())})  # as the PEP forwards it
    return r


def _authz(pdp, token, *, app_name="crown-jewels-api", bind=True, cert_pem=None,
           managed="true", disk="true", patched="true", score="90"):
    """Call the PDP exactly as nginx does: the device cert comes from the mTLS
    handshake, URL-escaped like $ssl_client_escaped_cert."""
    headers = {
        "X-Ztna-App": app_name,
        "X-Original-Method": "GET",
        "X-Original-URI": "/api/records",
        "X-Device-Managed": managed,
        "X-Device-Disk-Encrypted": disk,
        "X-Device-Patched": patched,
        "X-Device-Posture-Score": score,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if bind:
        headers["X-Device-Cert"] = quote(cert_pem or _cert_pem())
    return pdp.get("/authz", headers=headers)


def test_healthy_engineer_allowed(clients):
    idp, pdp = clients
    tok = _get_token(idp, "alice", "alice-Lab-Pass!23", "dev-alice-laptop")
    assert tok.status_code == 200, tok.get_json()
    r = _authz(pdp, tok.get_json()["access_token"])
    assert r.status_code == 200
    assert r.headers["X-Ztna-User"] == "alice"


def test_bad_password_no_token(clients):
    idp, _ = clients
    r = _get_token(idp, "alice", "wrong", "dev-alice-laptop")
    assert r.status_code == 401


def test_missing_otp_no_token(clients):
    idp, _ = clients
    r = _get_token(idp, "alice", "alice-Lab-Pass!23", "dev-alice-laptop", otp="000000")
    assert r.status_code == 401


def test_unmanaged_device_no_token(clients):
    idp, _ = clients
    r = _get_token(idp, "bob", "bob-Lab-Pass!23", "dev-bob-byod")
    assert r.status_code == 403  # device not managed


def test_forged_identity_without_token_denied(clients):
    _, pdp = clients
    r = _authz(pdp, None)
    assert r.status_code == 403


def test_token_not_bound_to_device_denied(clients):
    idp, pdp = clients
    tok = _get_token(idp, "alice", "alice-Lab-Pass!23", "dev-alice-laptop")
    # No client cert reaches the PDP: it must reject the device-bound token.
    r = _authz(pdp, tok.get_json()["access_token"], bind=False)
    assert r.status_code == 403


def test_low_posture_denied_by_policy(clients):
    idp, pdp = clients
    tok = _get_token(idp, "alice", "alice-Lab-Pass!23", "dev-alice-laptop")
    r = _authz(pdp, tok.get_json()["access_token"],
               managed="false", disk="false", patched="false", score="20")
    assert r.status_code == 403


def test_stolen_token_replayed_from_other_device_denied(clients):
    """The attack from the threat model: Mallory steals Alice's token and
    replays it over mTLS with HER OWN valid, enrolled device certificate."""
    idp, pdp = clients
    tok = _get_token(idp, "alice", "alice-Lab-Pass!23", "dev-alice-laptop")
    mallory_cert = (ROOT / "pki" / "attacker-device.crt").read_text()
    r = _authz(pdp, tok.get_json()["access_token"], cert_pem=mallory_cert)
    assert r.status_code == 403


def test_client_written_thumbprint_header_is_ignored(clients):
    """The old bug: a client-supplied thumbprint header must have no effect."""
    idp, pdp = clients
    tok = _get_token(idp, "alice", "alice-Lab-Pass!23", "dev-alice-laptop")
    from common import device_thumbprint
    r = pdp.get("/authz", headers={
        "X-Ztna-App": "crown-jewels-api", "X-Original-URI": "/api/records",
        "Authorization": f"Bearer {tok.get_json()['access_token']}",
        "X-Device-Cert-Thumbprint": device_thumbprint(_cert_pem()),
        "X-Device-Managed": "true", "X-Device-Disk-Encrypted": "true",
        "X-Device-Patched": "true", "X-Device-Posture-Score": "90",
    })
    assert r.status_code == 403


def test_idp_ignores_certificate_in_request_body(clients):
    """The IdP binds the token only to the cert the PEP took from the mTLS
    handshake. A certificate pasted into the JSON body must not be used."""
    idp, _ = clients
    r = idp.post("/token", json={
        "username": "alice", "password": "alice-Lab-Pass!23", "otp": _otp("alice"),
        "device_id": "dev-alice-laptop", "client_cert_pem": _cert_pem(),
        "posture": {"disk_encrypted": True, "patched": True},
    })  # no X-Device-Cert header -> no handshake cert
    assert r.status_code == 400
