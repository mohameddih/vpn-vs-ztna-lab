"""Generate the lab's users.yaml and devices.yaml with real bcrypt hashes and
TOTP secrets, and print the provisioning secrets once so they can be used by the
device agent. Run locally before starting the stack.
"""
from __future__ import annotations

import os
import sys

import bcrypt
import pyotp
import yaml

OUT = sys.argv[1] if len(sys.argv) > 1 else "services/_identity"
os.makedirs(OUT, exist_ok=True)

people = [
    ("alice", "engineer"),
    ("bob", "contractor"),
    ("admin", "admin"),
]

users = {}
print("# Provisioning secrets (store in your authenticator app / password manager):")
for name, role in people:
    password = f"{name}-Lab-Pass!23"  # deterministic lab password
    secret = pyotp.random_base32()
    users[name] = {
        "role": role,
        "password_hash": bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode(),
        "totp_secret": secret,
    }
    print(f"#   {name}: password={password}  totp_secret={secret}")

devices = {
    "dev-alice-laptop": {"managed": True, "owner": "alice"},
    "dev-bob-byod": {"managed": False, "owner": "bob"},  # unmanaged on purpose
}

with open(os.path.join(OUT, "users.yaml"), "w", encoding="utf-8") as fh:
    yaml.safe_dump(users, fh, sort_keys=True)
with open(os.path.join(OUT, "devices.yaml"), "w", encoding="utf-8") as fh:
    yaml.safe_dump(devices, fh, sort_keys=True)

print(f"\nWrote {OUT}/users.yaml and {OUT}/devices.yaml")
