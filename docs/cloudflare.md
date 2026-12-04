# Cloudflare Tunnel + Access (optional)

This publishes the **SOC dashboard** on a public hostname, protected by a
Cloudflare Access login, **without opening any inbound port** on your machine.
`cloudflared` only makes outbound connections to Cloudflare; the internet never
connects to you directly.

It shows the Zero Trust model a second way: next to the lab's own PEP/PDP, here
a managed ZTNA service (Cloudflare Access) is the enforcement point.

## Why the dashboard, and not the protected API

Cloudflare ends the TLS connection at its edge. The device's client
certificate is therefore presented to Cloudflare, not to the lab's nginx PEP.
The lab's token binding needs that certificate at the PEP (see
`docs/architecture.md`), so the protected API is reached directly on port 8443,
and Cloudflare fronts the dashboard instead.

Cloudflare can also check client certificates at its edge, but then the
certificate check moves to Cloudflare and the lab's own binding would no longer
be what is being demonstrated.

## Prerequisites

- A Cloudflare account with a domain added to it.
- The lab running (`docker compose up -d`).

## 1. Create the tunnel

Menu names in the Cloudflare dashboard change from time to time; these were
current in late 2026.

1. In the Cloudflare dashboard, go to **Networking > Tunnels** and select
   **Create Tunnel**. Name it, for example `ztna-lab`.
2. Choose the **Docker** connector. Cloudflare shows a `docker run` command
   containing `--token eyJ...`. Copy only the token.
3. Put it in your `.env` (never commit it):

   ```
   CLOUDFLARE_TUNNEL_TOKEN=eyJ...
   ```

## 2. Route a hostname to the dashboard

1. Open the tunnel, go to **Routes**, select **Add route**, then
   **Published application**.
2. Hostname: a subdomain such as `lab`, and your domain.
3. Service URL: `http://dashboard:8080`.
   (`cloudflared` runs on the lab's `internet` Docker network, so it reaches the
   dashboard by its service name.)
4. Save.

## 3. Put Cloudflare Access in front of it

1. Go to **Zero Trust > Access controls > Applications** and select
   **Create new application**, then **Self-hosted and private**.
2. Add the public hostname from step 2.
3. Add a policy: action **Allow**, include **Emails** = your email address.
4. For the login method, keep **One-time PIN** (Cloudflare emails you a code).
5. Create the application.
6. Recommended: back in the tunnel route's settings, enable **Protect with
   Access**, so `cloudflared` itself rejects requests that don't carry a valid
   Access token. That stops anyone who finds another path to the connector from
   skipping the login.

## 4. Start the connector

```bash
docker compose --profile cloudflare up -d cloudflared
docker compose logs -f cloudflared      # look for "Registered tunnel connection"
```

Open `https://lab.<your-domain>`: you should get the Access login, receive a
PIN by email, and then see the dashboard.

## What to check when testing

| Test | Expected |
|---|---|
| Open the hostname in a private window | Cloudflare Access login page, not the dashboard |
| Log in with an email not in the policy | Access denied by Cloudflare |
| Log in with your email + PIN | Dashboard loads |
| `docker compose port dashboard 8080` | Bound to `127.0.0.1` only: not reachable from your LAN |
| Look for an inbound port for the tunnel | None: the connector is outbound-only |

## Stopping it

```bash
docker compose --profile cloudflare stop cloudflared
```
