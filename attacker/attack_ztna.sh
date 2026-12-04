#!/usr/bin/env bash
# PHASE 2 — the same attacker against the Zero Trust side.
#
# Demonstrates that each control actually blocks something:
#   1. the dark app has no reachable port / no route from the attacker LAN,
#   2. hitting the PEP without a device client cert fails at mTLS,
#   3. a forged identity header is ignored (identity comes from the PDP),
#   4. an unmanaged / low-posture device is denied by policy,
#   5. the legitimate device agent (good posture) is allowed.
set -uo pipefail
RESULTS="${RESULTS_DIR:-/results}"
mkdir -p "$RESULTS"
LOG="$RESULTS/phase2-ztna.txt"
: > "$LOG"
say () { echo -e "$*" | tee -a "$LOG"; }

say "=== PHASE 2: Zero Trust Network Access ==="
say "Date: $(date -u +%FT%TZ)"

say ""
say "--- [1] Try to reach the dark app directly (should be no route) ---"
if curl -s --max-time 4 "http://ztna-api:9200/api/records" >/dev/null 2>&1; then
  say "Reached ztna-api directly -> checking it still refuses without identity:"
  curl -s --max-time 4 "http://ztna-api:9200/api/records" | tee -a "$LOG"
else
  say "ztna-api cannot be resolved or reached from the internet network:"
  say "it publishes no port and lives only on ztna_core (micro-segmentation)."
fi

say ""
say "--- [2] Hit the PEP with NO device certificate (mTLS required) ---"
curl -s --max-time 6 -k "https://pep:8443/api/records" 2>&1 | head -3 | tee -a "$LOG"
say "(expected: rejected by nginx — 'No required SSL certificate was sent')"

say ""
say "--- [3] Forge identity headers at the PEP (no token) ---"
curl -s --max-time 6 -k "https://pep:8443/api/records" \
  -H "X-Ztna-User: admin" -H "X-Ztna-Role: admin" 2>&1 | head -3 | tee -a "$LOG"
say "(expected: denied — identity is set by the PDP, forged headers are ignored)"

say ""
say "--- [4] Legitimate creds but an UNMANAGED, low-posture device ---"
python3 /app/device_agent.py --user bob --password 'bob-Lab-Pass!23' \
  --otp "$(oathtool --totp -b "$BOB_TOTP" 2>/dev/null || echo 000000)" \
  --device-id dev-bob-byod --managed false --disk-encrypted false \
  --patched false --posture-score 30 \
  --client-cert /certs/device.crt --client-key /certs/device.key \
  --ca /certs/server-ca.crt --target https://pep:8443/api/records \
  2>&1 | tee -a "$LOG"
say "(expected: denied by policy — device not managed / posture too low)"

say ""
say "--- [5] Legitimate user on a healthy managed device ---"
python3 /app/device_agent.py --user alice --password 'alice-Lab-Pass!23' \
  --otp "$(oathtool --totp -b "$ALICE_TOTP" 2>/dev/null || echo 000000)" \
  --device-id dev-alice-laptop --managed true --disk-encrypted true \
  --patched true --posture-score 90 \
  --client-cert /certs/device.crt --client-key /certs/device.key \
  --ca /certs/server-ca.crt --target https://pep:8443/api/records \
  2>&1 | tee -a "$LOG"
say "(expected: ALLOW — data returned, decision logged by the PDP)"
