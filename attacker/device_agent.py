"""Device agent / ZTNA client (legitimate user side).

A real ZTNA client (WARP, GlobalProtect, etc.) authenticates the user, attests
device posture, holds the device certificate, and attaches a short-lived token
to each request. This script does the same against the lab so the "happy path"
is reproducible:

    python device_agent.py --user alice --password ... --otp 123456 \
        --target https://pep:8443/api/records

It talks to the IdP for a token, then to the PEP with the device client cert.
"""
from __future__ import annotations

import argparse
import json
import sys

import requests

requests.packages.urllib3.disable_warnings()  # self-signed lab CA


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--idp", default="http://idp:9000/token")
    ap.add_argument("--target", default="https://pep:8443/api/records")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--otp", required=True)
    ap.add_argument("--device-id", default="dev-alice-laptop")
    ap.add_argument("--client-cert", default="/certs/device.crt")
    ap.add_argument("--client-key", default="/certs/device.key")
    ap.add_argument("--ca", default="/certs/server-ca.crt")
    # The device cert is proven in the mTLS handshake (cert=...); the PEP
    # derives the binding from that, so the agent sends no thumbprint header.
    # Posture the agent attests to; flags let the attack scripts flip them.
    ap.add_argument("--managed", default="true")
    ap.add_argument("--disk-encrypted", default="true")
    ap.add_argument("--patched", default="true")
    ap.add_argument("--posture-score", default="90")
    args = ap.parse_args()

    cert_pem = open(args.client_cert, encoding="utf-8").read()

    tok_resp = requests.post(args.idp, json={
        "username": args.user, "password": args.password, "otp": args.otp,
        "device_id": args.device_id, "client_cert_pem": cert_pem,
        "posture": {"disk_encrypted": args.disk_encrypted == "true",
                    "patched": args.patched == "true"},
    }, timeout=5)
    if tok_resp.status_code != 200:
        print(json.dumps({"stage": "token", "status": tok_resp.status_code,
                          "body": tok_resp.json()}))
        return 1
    token = tok_resp.json()["access_token"]

    resp = requests.get(
        args.target,
        headers={
            "Authorization": f"Bearer {token}",
            "X-Device-Managed": args.managed,
            "X-Device-Disk-Encrypted": args.disk_encrypted,
            "X-Device-Patched": args.patched,
            "X-Device-Posture-Score": args.posture_score,
        },
        cert=(args.client_cert, args.client_key),
        verify=args.ca,
        timeout=5,
    )
    print(json.dumps({"stage": "resource", "status": resp.status_code,
                      "body": resp.json()}, indent=2))
    return 0 if resp.status_code == 200 else 2


if __name__ == "__main__":
    sys.exit(main())
