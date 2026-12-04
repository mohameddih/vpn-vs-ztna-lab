# Architecture

## Components and NIST SP 800-207 mapping

| Component | 800-207 role | Responsibility |
|---|---|---|
| `pep` (nginx) | Policy Enforcement Point | Terminates TLS, requires a device client cert (mTLS), calls the PDP on every request, forwards only on allow |
| `pdp` (Flask) | Policy Decision Point | Verifies the token (signature, expiry, audience, issuer, device binding), builds the decision input, asks OPA |
| `opa` (Rego) | Policy engine | Evaluates `policy/authz.rego`; default-deny; returns allow/deny + obligations |
| `idp` (Flask) | Policy Information Point / IdP | Authenticates user (password + TOTP), checks device enrollment + posture, mints short-lived device-bound tokens |
| `ztna-api` | Protected resource | "Dark" app; trusts only PEP-asserted identity; reads the DB with a least-privilege account |
| `db` (MySQL) | Resource (data) | Read-only app account; root not remotely reachable; not published to the host |
| `dashboard` | Monitoring | Renders the real audit/decision stream |
| `wireguard` | Legacy perimeter | WireGuard VPN gateway: the only bridge from the internet into `corp_lan` |
| `legacy-api` | Control group | Flat-trust app on the VPN LAN, with no per-request authorization |
| `cloudflared` (optional) | Managed ZTNA connector | Outbound-only Cloudflare Tunnel publishing the dashboard behind Cloudflare Access |

## Request walk-through (Zero Trust path)

1. **Authenticate.** The device agent connects to the PEP over mTLS and calls
   `/auth/token`, sending username + password + TOTP, its device ID and its
   attested posture. The PEP forwards the request to the IdP together with the
   client certificate from the verified handshake.
2. **Token issuance.** The IdP verifies the password (bcrypt) and the TOTP
   (pyotp), confirms the device is enrolled and minimally healthy, then issues
   an RS256 JWT with a 120-second lifetime. The token's `cnf.x5t#S256` claim is
   the SHA-256 thumbprint of the device certificate's DER bytes (RFC 8705) — this binds the token to the
   device (proof-of-possession, RFC 8705 style).
3. **Request.** The agent calls the PEP over TLS, presenting the device client
   certificate (mTLS) and the bearer token, plus posture headers.
4. **Enforcement → decision.** nginx runs `auth_request` to the PDP. The PDP
   verifies the token, hashes the certificate nginx took from the verified mTLS
   handshake, and checks it matches the token's `cnf` claim, then sends an input document (subject,
   device, resource, context) to OPA.
5. **Policy.** OPA evaluates the Rego policy. Default is deny; the request is
   allowed only if every guard passes (valid device-bound token, MFA, managed
   device, posture ≥ threshold, role permitted for the resource, and — for
   high-sensitivity resources — disk encryption + current patches).
6. **Forward.** On allow, the PEP forwards to the dark app with
   `X-Ztna-User`/`X-Ztna-Role` headers the PDP resolved. The app refuses any
   request lacking that PEP-verified identity, so it is not naked even if
   something reaches it on the internal network.
7. **Audit.** Every decision is appended to a shared audit stream the dashboard
   reads.

Because steps 3–6 happen on **every** request, revoking trust (expired token,
posture drop, role change) takes effect immediately — there is no long-lived
session that keeps trusting a client the way a VPN tunnel does.

## Request walk-through (legacy VPN path)

1. The remote client (here, the attacker with a stolen client config) brings up
   a **WireGuard** tunnel to the gateway on UDP 51820. WireGuard authenticates
   the peer by its key, once.
2. The tunnel is split: only `10.10.0.0/24` (the company LAN) goes through it.
   The gateway NATs the client's traffic onto `corp_lan`.
3. From there the client can scan the whole LAN, read the legacy app with no
   token, and reach MySQL's port. Nothing re-checks identity or device after the
   tunnel is up, and every request looks like it comes from the gateway
   (`10.10.0.2`), so the app cannot even tell users apart.

## Micro-segmentation

Four Docker networks:

- `internet` — the outside: attacker/remote user, the WireGuard endpoint, the
  PEP, the dashboard, and the optional `cloudflared` connector.
- `corp_lan` (`10.10.0.0/24`) — the company LAN behind the VPN: WireGuard
  gateway, legacy app, and MySQL (deliberately reachable here to show the
  flat-network failure).
- `ztna_core` — PEP ↔ PDP ↔ IdP ↔ OPA ↔ protected app.
- `db_tier` — only the apps that need data reach MySQL.

The attacker is attached to `internet` only. It reaches `corp_lan` only through
the WireGuard tunnel, and it has **no route at all** to `ztna_core` or `db_tier`:
the only way toward the protected app is the PEP. The protected app declares no
`ports:`, so it is unreachable from the host as well.

## Cloudflare Tunnel (optional)

`cloudflared` opens outbound connections to Cloudflare and publishes the
dashboard on a public hostname, behind a Cloudflare Access login. No inbound
port is opened. Cloudflare ends TLS at its edge, so the device certificate would
never reach the lab's PEP; that is why the tunnel fronts the dashboard and not
the protected API. Setup: [`cloudflare.md`](cloudflare.md).

## Token binding, in detail

A plain bearer token can be replayed if stolen. Here the token is only useful
from the device that holds the matching certificate:

- The IdP records `cnf = { "x5t#S256": base64url(SHA256(DER(device_cert))) }`.
- The PEP terminates mTLS. nginx only accepts the handshake if the client
  signs with the private key matching its certificate, so the certificate is
  **proven**, not claimed. nginx forwards that certificate to the PDP from
  `$ssl_client_escaped_cert` — a handshake variable — and overwrites any
  `X-Device-Cert` header the client tried to send.
- The PDP hashes that certificate itself and rejects the token if the result
  is absent or differs from `cnf`.

The binding must come from the handshake, never from a client-written header.
A certificate (and therefore its thumbprint) is public: an attacker with a
stolen token and *any* enrolled device certificate could otherwise pass mTLS
with their own cert while claiming the victim's thumbprint in a header. An
earlier version of this lab had exactly that flaw;
`test_client_written_thumbprint_header_is_ignored` now guards against it, and
`test_stolen_token_replayed_from_other_device_denied` runs the replay attack.

So exfiltrating the token alone does not grant access — the attacker would also
need the victim device's private key.
