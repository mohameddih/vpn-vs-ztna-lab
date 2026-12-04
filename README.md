# Perimeter VPN vs. Zero Trust Network Access — a hands-on comparison lab

A containerized lab that puts the **"castle-and-moat" VPN model** (a real
**WireGuard** VPN into a flat company LAN) and the **Zero Trust Network Access
(ZTNA)** model side by side, then attacks both, so the difference is something
you can run and measure rather than just read about. Optionally, the dashboard is
published through a **Cloudflare Tunnel** behind **Cloudflare Access**.

The Zero Trust side is built around the roles described in
[NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final): a **Policy
Enforcement Point (PEP)** in front of every request and a separate **Policy
Decision Point (PDP)** that evaluates **policy-as-code**. Access decisions use
identity, a short-lived **device-bound token**, and **device posture** — and
are re-checked on every request.

> **Scope and honesty note.** This is a teaching lab, not a product. The
> cryptography, identity store and posture signals are real and the checks
> actually run (you can watch them pass and fail), but they are intentionally
> simplified: a self-signed PKI, a file-based user directory, and attested
> (not independently measured) device posture. Nothing here is hardened for
> production, and the "vulnerable" side is deliberately weak.

**Author:** Mohamed Eddih

---

## What it demonstrates

| Zero Trust idea (NIST SP 800-207) | How it shows up here |
|---|---|
| Separate enforcement from decision | nginx **PEP** calls a **PDP** (`auth_request`) on every request |
| Policy as code | Decisions come from **OPA / Rego** (`policy/authz.rego`), unit-tested |
| Never trust the network | The protected app is **"dark"**: no published ports, reachable only via the PEP, and it refuses any request without a PEP-verified identity |
| Strong auth | IdP requires **password (bcrypt) + TOTP**; no token otherwise |
| Device-bound tokens | Access tokens carry a `cnf` thumbprint (RFC 8705) of the device **mTLS** client cert; the PEP derives it from the verified handshake, so a stolen token fails from any other device |
| Continuous verification | The PDP re-evaluates identity **and** posture on **every** request, not once per session |
| Least privilege | Role-based access matrix; DB access uses a **read-only** MySQL account, never root |
| Micro-segmentation | Four Docker networks; neither the internet nor the VPN has a route to the protected app or the DB tier |
| No inbound exposure (optional) | **Cloudflare Tunnel** publishes the dashboard with an outbound-only connector, behind a **Cloudflare Access** login |
| Auditability | Every decision is logged; the dashboard renders the **real** decision stream |

The legacy side is the control group: a **WireGuard** VPN checks the client once,
when the tunnel comes up. After that the whole LAN is reachable, the app does no
per-request authorization, and the database port is open to anyone on the LAN.

---

## Architecture

```
                              ┌──────────────────── internet ────────────────────┐
                              │  attacker / remote user        Cloudflare edge   │
                              └──────┬──────────────────┬──────────────▲─────────┘
                    WireGuard 51820  │                  │ https 8443   │ outbound only
                                     ▼                  ▼              │
  ┌──────── LEGACY: perimeter VPN ────────┐   ┌──────────── ZERO TRUST ─────────────────────┐
  │ ┌───────────┐  corp_lan 10.10.0.0/24  │   │ ┌─────────┐ auth_request ┌─────┐   ┌─────┐  │
  │ │ WireGuard │──┬──────────────┐       │   │ │  PEP    │─────────────▶│ PDP │──▶│ OPA │  │
  │ │  gateway  │  ▼              ▼       │   │ │ (nginx, │◀─allow/deny──└─────┘   └─────┘  │
  │ └───────────┘ legacy-api   MySQL:3306 │   │ │  mTLS)  │──login──▶ IdP (pwd+TOTP)        │
  │   (no per-request checks) (open on    │   │ └────┬────┘                                 │
  │                             the LAN)  │   │      ▼ forward only on allow                │
  └───────────────────────────────────────┘   │ ztna-api (dark) ──read-only──▶ MySQL        │
                                              └─────────────────────────────────────────────┘
        dashboard (127.0.0.1:8080) ◀── cloudflared ── Cloudflare Access login   [optional]
```

See [`docs/architecture.md`](docs/architecture.md) for the request walk-through
and [`docs/threat-model.md`](docs/threat-model.md) for the STRIDE analysis and
the control-by-control reasoning.

---

## Quick start (Docker)

```bash
git clone https://github.com/mohameddih/vpn-vs-ztna-lab.git
cd vpn-vs-ztna-lab

cp .env.example .env            # then edit the two passwords and add the TOTP secrets

# Generate the lab crypto and identity (NOT committed — see .gitignore)
bash scripts/gen_keys.sh keys
bash scripts/gen_certs.sh pki
python3 scripts/seed_identity.py services/_identity   # prints the TOTP secrets

docker compose up -d --build    # WireGuard generates its keys on first start
```

- SOC dashboard: <http://localhost:8080> (bound to localhost only)
- The protected app is **not** published; reach it only through the PEP on 8443.
- WireGuard listens on UDP 51820; the generated client config is in
  `wireguard-config/peer_remote/` (git-ignored).

Run the two attack phases and compare:

```bash
docker compose exec attacker bash /app/attack_legacy.sh   # through the WireGuard VPN: succeeds
docker compose exec attacker bash /app/attack_ztna.sh     # ZTNA: blocked, then allowed for the healthy device
```

Evidence is written to `results/` and every decision appears on the dashboard.

### Optional: Cloudflare Tunnel + Access

Publish the dashboard on your own domain behind a Cloudflare Access login, with
no inbound port opened. Put your tunnel token in `.env`, then:

```bash
docker compose --profile cloudflare up -d cloudflared
```

Step-by-step setup and test checklist: [`docs/cloudflare.md`](docs/cloudflare.md).

## Quick start (no Docker)

If you can't pull images, the full decision path still runs as local processes:

```bash
pip install -r requirements.txt            # plus the `opa` binary on PATH
bash scripts/gen_keys.sh keys
bash scripts/gen_certs.sh pki
python3 scripts/seed_identity.py services/_identity
python3 scripts/run_local_demo.py          # writes results/decision-matrix.json
```

---

## Tests

```bash
opa test policy/ -v                        # 11 policy unit tests
pytest -q                                  # 10 end-to-end tests: IdP + PDP + OPA
```

Both run in CI on every push (`.github/workflows/ci.yml`).

---

## Results

`scripts/run_local_demo.py` produces [`results/decision-matrix.json`](results/).
Summary of the seven scenarios:

| Scenario | Expected | Result |
|---|---|---|
| Healthy engineer on a managed device | ALLOW | ALLOW |
| No token, forged `X-Ztna-*` identity headers | DENY | DENY |
| Valid token presented without a device cert | DENY | DENY |
| Stolen token replayed from another enrolled device | DENY | DENY |
| Valid token, unmanaged + low-posture device | DENY | DENY |
| Unmanaged device requesting a token | DENY | DENY (no token issued) |
| Wrong password | DENY | DENY (no token issued) |

---

## Repository layout

```
docker-compose.yml  all services, the 4 networks, WireGuard and the optional cloudflared
policy/           OPA Rego policy + unit tests (the decision logic)
services/
  common.py       JWT issue/verify, device binding, audit logging
  idp/            Identity Provider (password + TOTP + posture -> token)
  pdp/            Policy Decision Point (verifies token, asks OPA)
  ztna-api/       Protected "dark" app (least-privilege DB reads)
  legacy-api/     Flat-VPN app (intentionally trusting) — control group
  dashboard/      SOC view of the real decision stream
pep/              nginx identity-aware proxy (mTLS + auth_request + login route)
attacker/         WireGuard client, device agent, attack_legacy.sh / attack_ztna.sh
mysql/            schema + least-privilege account (init-users.sh)
scripts/          cert/key generation, identity seed, local demo runner
tests/            end-to-end integration test
docs/             architecture, threat model, Cloudflare setup
```

## Security notes

- Secrets (`.env`, including the Cloudflare tunnel token), generated keys
  (`keys/`, `pki/`, `wireguard-config/`) and the identity store are
  **git-ignored**; all private material stays out of version control by design.
- The vulnerable `legacy-api` is for demonstration only. Do not expose it.

## License

MIT — see [LICENSE](LICENSE).
