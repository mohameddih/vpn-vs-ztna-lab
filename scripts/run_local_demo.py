"""Run the whole decision path as local processes (no Docker) and write real
evidence into results/. Used to validate the lab in environments where the
container registry is unreachable; the docker-compose path is the normal one.

It starts OPA + IdP + PDP in-process-friendly subprocesses, then simulates what
the nginx PEP does (auth_request to the PDP, then forward) for several
scenarios, recording each outcome.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

import shutil
import pyotp
import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]
_OPA = shutil.which("opa") or "/tmp/opa"

KEYS = ROOT / "keys"
IDENT = ROOT / "services" / "_identity"
PKI = ROOT / "pki"
RESULTS = ROOT / "results"
AUDIT = RESULTS / "_demo_audit"


def free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def wait(url: str, t=15.0):
    end = time.time() + t
    while time.time() < end:
        try:
            if requests.get(url, timeout=1).status_code < 500:
                return
        except requests.RequestException:
            time.sleep(0.2)
    raise RuntimeError(f"not up: {url}")


def main() -> int:
    AUDIT.mkdir(parents=True, exist_ok=True)
    for f in AUDIT.glob("*.log"):
        f.unlink()
    opa_port, idp_port, pdp_port = free_port(), free_port(), free_port()
    cert_pem = (PKI / "device.crt").read_text()
    mallory_pem = (PKI / "attacker-device.crt").read_text()
    users = yaml.safe_load((IDENT / "users.yaml").read_text())

    base = {
        **os.environ,
        "JWT_PRIVATE_KEY": str(KEYS / "jwt_private.pem"),
        "JWT_PUBLIC_KEY": str(KEYS / "jwt_public.pem"),
        "DATA_DIR": str(IDENT),
        "PYTHONPATH": str(ROOT / "services"),
        "TOKEN_TTL_SECONDS": "120",
    }
    procs = [
        subprocess.Popen([_OPA, "run", "--server", "--addr",
                          f"127.0.0.1:{opa_port}", str(ROOT / "policy")],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        subprocess.Popen([sys.executable, "-c",
                          f"import sys;sys.path.insert(0,'{ROOT/'services'}');"
                          f"import idp.app as a;a.app.run(port={idp_port})"],
                         env={**base, "AUDIT_LOG": str(AUDIT / "idp.log")},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        subprocess.Popen([sys.executable, "-c",
                          f"import sys;sys.path.insert(0,'{ROOT/'services'}');"
                          f"import pdp.app as a;a.app.run(port={pdp_port})"],
                         env={**base, "AUDIT_LOG": str(AUDIT / "pdp.log"),
                              "OPA_URL": f"http://127.0.0.1:{opa_port}/v1/data/ztna/authz/decision"},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
    ]
    out = []
    try:
        wait(f"http://127.0.0.1:{opa_port}/health")
        wait(f"http://127.0.0.1:{idp_port}/healthz")
        wait(f"http://127.0.0.1:{pdp_port}/healthz")
        idp = f"http://127.0.0.1:{idp_port}"
        pdp = f"http://127.0.0.1:{pdp_port}"

        def get_token(user, pw, dev, posture):
            return requests.post(f"{idp}/token", json={
                "username": user, "password": pw,
                "otp": pyotp.TOTP(users[user]["totp_secret"]).now(),
                "device_id": dev, "posture": posture},
                headers={"X-Device-Cert": quote(cert_pem)}, timeout=5)  # as the PEP forwards it

        def pep(token, bind=True, cert=None, managed="true", disk="true", patched="true", score="90"):
            # Simulates nginx: the cert comes from the mTLS handshake, URL-escaped.
            h = {"X-Ztna-App": "crown-jewels-api", "X-Original-Method": "GET",
                 "X-Original-URI": "/api/records", "X-Device-Managed": managed,
                 "X-Device-Disk-Encrypted": disk, "X-Device-Patched": patched,
                 "X-Device-Posture-Score": score}
            if token:
                h["Authorization"] = f"Bearer {token}"
            if bind:
                h["X-Device-Cert"] = quote(cert or cert_pem)
            return requests.get(f"{pdp}/authz", headers=h, timeout=5)

        def rec(name, expect, resp):
            body = resp.json() if resp.headers.get("content-type","").startswith("application/json") else {}
            ok = (resp.status_code == 200) == expect
            out.append({"scenario": name, "expected": "ALLOW" if expect else "DENY",
                        "http": resp.status_code,
                        "result": "ALLOW" if resp.status_code == 200 else "DENY",
                        "reason": body.get("reason"), "pass": ok})

        # Scenarios
        t = get_token("alice", "alice-Lab-Pass!23", "dev-alice-laptop",
                      {"disk_encrypted": True, "patched": True})
        rec("Healthy engineer, managed device", True, pep(t.json()["access_token"]))
        rec("No token, forged identity headers", False, pep(None))
        rec("Valid token but not device-bound", False, pep(t.json()["access_token"], bind=False))
        rec("Stolen token replayed from another enrolled device", False,
            pep(t.json()["access_token"], cert=mallory_pem))
        rec("Valid token, low posture + unmanaged", False,
            pep(t.json()["access_token"], managed="false", disk="false", patched="false", score="20"))

        b = get_token("bob", "bob-Lab-Pass!23", "dev-bob-byod",
                      {"disk_encrypted": False, "patched": False})
        rec("Unmanaged device cannot even get a token",
            False, b)  # b is the IdP response (403), not a PEP call

        bad = get_token("alice", "WRONG", "dev-alice-laptop", {"disk_encrypted": True, "patched": True})
        rec("Wrong password: no token issued", False, bad)

        (RESULTS / "decision-matrix.json").write_text(json.dumps(out, indent=2))
        print(json.dumps(out, indent=2))
        allpass = all(r["pass"] for r in out)
        print("\nALL SCENARIOS AS EXPECTED:", allpass)
        return 0 if allpass else 1
    finally:
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    sys.exit(main())
