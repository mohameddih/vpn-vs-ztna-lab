#!/usr/bin/env bash
# Generate the RS256 JWT signing keypair used by the IdP (private) and PDP
# (public). Lab only.
set -euo pipefail
OUT="${1:-keys}"
mkdir -p "$OUT"
openssl genrsa -out "$OUT/jwt_private.pem" 2048 2>/dev/null
openssl rsa -in "$OUT/jwt_private.pem" -pubout -out "$OUT/jwt_public.pem" 2>/dev/null
echo "JWT keys written to $OUT/"
