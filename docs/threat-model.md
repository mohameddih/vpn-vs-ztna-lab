# Threat model

## Assets

- **A1** — customer records in MySQL (the "crown jewels").
- **A2** — the protected application (`ztna-api`).
- **A3** — identity secrets (password hashes, TOTP seeds, signing key).

## Trust boundaries

1. Internet / client ↔ PEP (mTLS, TLS termination).
2. PEP ↔ PDP/OPA (decision plane).
3. App ↔ database (`db_tier`).
4. Internet ↔ WireGuard gateway — the legacy perimeter, checked once per tunnel.
5. Flat VPN LAN (`corp_lan`) — a single trust zone in the legacy model.
6. Internet ↔ Cloudflare Access (optional) — managed ZTNA in front of the dashboard.

## Attacker

Someone who has stolen a valid WireGuard client config (for example from an
employee's laptop), or stolen credentials. Once the tunnel is up they are
*already past the perimeter*, which is exactly the case the castle-and-moat
model handles badly. `attack_legacy.sh` plays this attacker from the internet.

## STRIDE

| Category | Flat VPN (legacy) | Zero Trust (this lab) |
|---|---|---|
| **Spoofing** | One password at login; network position then implies identity | Password + TOTP; identity re-asserted per request from a signed, device-bound token |
| **Tampering** | Forged `X-*` identity headers would be trusted by a naive app | Identity is set only by the PEP after a PDP allow; client-supplied identity headers are ignored |
| **Repudiation** | Thin logging; hard to attribute a read | Every decision is logged with user, resource, result and reason |
| **Information disclosure** | Flat network: attacker enumerates hosts and reads the DB/app directly | Micro-segmentation removes the route; the app is dark and refuses unverified identity; DB account is read-only |
| **Denial of service** | VPN concentrator is a choke point | Out of scope for the lab; noted as a real ZTNA design concern (the PEP/PDP must be HA) |
| **Elevation of privilege** | Any authenticated user reaches everything on the LAN | Least-privilege role matrix; high-sensitivity resources additionally require disk encryption + patching |

## How each control is exercised

The attack scripts and `scripts/run_local_demo.py` prove these are real, not
claimed:

- **Lateral movement blocked** — the attacker on `corp_lan` has no route to the
  `db_tier` or the dark app; `attack_ztna.sh` step 1 shows no connection.
- **mTLS required** — hitting the PEP without a device certificate fails the
  TLS handshake (`attack_ztna.sh` step 2).
- **Forged identity ignored** — sending `X-Ztna-User: admin` with no token is
  denied; identity comes from the PDP (`attack_ztna.sh` step 3; integration
  test `test_forged_identity_without_token_denied`).
- **Token theft needs the device** — a valid token presented without a client
  cert, or replayed over mTLS from a *different* enrolled device, is denied
  (`test_token_not_bound_to_device_denied`,
  `test_stolen_token_replayed_from_other_device_denied`). The thumbprint is
  derived from the verified handshake, never from a client header
  (`test_client_written_thumbprint_header_is_ignored`).
- **Posture gating** — an unmanaged, unencrypted, unpatched device is denied by
  policy even with valid credentials (`test_low_posture_denied_by_policy`).
- **Strong auth** — wrong password or missing TOTP yields no token at all.

## Known limitations (honest scope)

- Device posture is **attested by the client**, not independently measured by an
  MDM/EDR. A real deployment must not trust self-reported posture.
- The PKI and identity store are self-contained lab artifacts.
- TOTP replay within the validity window is not mitigated (no nonce cache).
- No rate limiting / lockout on the IdP.
- Availability (DoS) of the PEP/PDP is out of scope.
- WireGuard peer configs contain the peer's private key; in the lab they are
  generated locally and git-ignored, but anyone with file access to the host can
  read them (this is the "stolen config" the attack assumes).
- With the Cloudflare profile, the dashboard trusts Cloudflare Access to have
  authenticated the user; enabling **Protect with Access** on the tunnel route
  makes `cloudflared` verify the Access token too (see `cloudflare.md`).

These are deliberate simplifications so the architecture stays readable; each
is a place a production design would do more.
