#!/usr/bin/env bash
# PHASE 1 — the perimeter VPN ("castle and moat") model.
#
# The attacker starts on the internet with a stolen WireGuard client config
# (the peer_remote config, as if taken from an employee's laptop).
#   [0] without the VPN, the company LAN is unreachable,
#   [1] the attacker brings up the WireGuard tunnel,
#   [2] scans the LAN through it (lateral movement / reconnaissance),
#   [3] reads application data with no further checks,
#   [4] reaches the database port directly.
# Output is saved to results/phase1-legacy-vpn.txt as evidence.
set -uo pipefail
RESULTS="${RESULTS_DIR:-/results}"
LAN="${LAN_SUBNET:-10.10.0.0/24}"
LEGACY="10.10.0.20"   # legacy-api on the company LAN
DB="10.10.0.30"       # MySQL on the company LAN
mkdir -p "$RESULTS"
LOG="$RESULTS/phase1-legacy-vpn.txt"
: > "$LOG"
say () { echo -e "$*" | tee -a "$LOG"; }

say "=== PHASE 1: Perimeter VPN (WireGuard) ==="
say "Date: $(date -u +%FT%TZ)"

say ""
say "--- [0] Before the VPN: try the company LAN from the internet ---"
if curl -s --max-time 4 "http://$LEGACY:5000/healthz" >/dev/null 2>&1; then
  say "Unexpected: $LEGACY reachable without the VPN."
else
  say "No route to $LEGACY — the LAN is only reachable through the VPN perimeter."
fi

say ""
say "--- [1] Bring up the WireGuard tunnel with the stolen client config ---"
for i in $(seq 1 30); do [ -f /vpn/peer_remote.conf ] && break; sleep 1; done
if [ ! -f /vpn/peer_remote.conf ]; then
  say "peer_remote.conf not found — is the wireguard container running?"; exit 1
fi
mkdir -p /etc/wireguard
# Drop the DNS line: the container has no resolvconf, and the attack uses IPs.
grep -v '^DNS' /vpn/peer_remote.conf > /etc/wireguard/wg0.conf
chmod 600 /etc/wireguard/wg0.conf
wg-quick down wg0 >/dev/null 2>&1 || true
wg-quick up wg0 2>&1 | tail -3 | tee -a "$LOG"
sleep 2
wg show wg0 2>&1 | sed 's/\(private key:\).*/\1 (hidden)/' | tee -a "$LOG"

say ""
say "--- [2] Reconnaissance through the tunnel (nmap) ---"
nmap -sn -n "$LAN" 2>&1 | grep -E "report|Host is up|done" | tee -a "$LOG"
nmap -n -p 3306,5000 --open "$LAN" 2>&1 | grep -E "report|open" | tee -a "$LOG"

say ""
say "--- [3] Read the legacy app's data: no token, no device check ---"
say "GET http://$LEGACY:5000/api/records"
curl -s --max-time 5 "http://$LEGACY:5000/api/records" | tee -a "$LOG"
say ""

say ""
say "--- [4] Reach the database port directly ---"
if nc -z -w2 "$DB" 3306 2>/dev/null; then
  say "$DB:3306 is REACHABLE through the VPN (flat network)."
else
  say "$DB:3306 not reachable."
fi

wg-quick down wg0 >/dev/null 2>&1 || true

say ""
say "RESULT: the VPN checked the client once, at connection time. After that,"
say "everything on the LAN was visible and the data was readable without any"
say "further identity or device check. Note also that the legacy app's log shows"
say "every request coming from the VPN gateway (10.10.0.2), not from a user."
