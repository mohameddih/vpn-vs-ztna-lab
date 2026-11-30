#!/usr/bin/env bash
# PHASE 1 — the flat VPN / castle-and-moat world.
#
# Runs from a container on the corporate LAN (as a compromised VPN client would
# be). It scans the subnet, finds the legacy app and the database, and reads the
# data with no per-request authorization. Output is saved to results/ as proof.
set -uo pipefail
RESULTS="${RESULTS_DIR:-/results}"
mkdir -p "$RESULTS"
LOG="$RESULTS/phase1-legacy-vpn.txt"
: > "$LOG"

say () { echo -e "$*" | tee -a "$LOG"; }

say "=== PHASE 1: Flat VPN trust zone ==="
say "Date: $(date -u +%FT%TZ)"
say ""
say "--- [1] Network reconnaissance (nmap) from the attacker foothold ---"
nmap -sn "${LAN_SUBNET:-10.10.0.0/24}" 2>&1 | tee -a "$LOG" >/dev/null
nmap -p 3306,5000 -oG - "${LAN_SUBNET:-10.10.0.0/24}" 2>&1 | grep -E "Host|open" | tee -a "$LOG"

say ""
say "--- [2] Reach the legacy app with NO credentials or token ---"
say "GET http://legacy-api:5000/api/records"
curl -s "http://legacy-api:5000/api/records" | tee -a "$LOG"
say ""

say ""
say "--- [3] Reach the database host directly on 3306 ---"
if nc -z -w2 db 3306 2>/dev/null; then
  say "db:3306 is REACHABLE from the attacker container (flat network)."
else
  say "db:3306 not reachable via nc test."
fi

say ""
say "RESULT: on the flat VPN network, being on the subnet was enough to"
say "enumerate hosts and read application data with no further checks."
