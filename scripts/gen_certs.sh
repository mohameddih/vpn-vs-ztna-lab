#!/usr/bin/env bash
# Generate the lab PKI:
#   * a server CA + PEP server cert (TLS),
#   * a device CA + one device client cert (mTLS / device binding).
# Re-runnable; writes into ./pki. These are LAB certificates — never reuse them.
set -euo pipefail
OUT="${1:-pki}"
mkdir -p "$OUT"
cd "$OUT"

gen_ca () { # name CN
  openssl genrsa -out "$1-ca.key" 2048 2>/dev/null
  openssl req -x509 -new -nodes -key "$1-ca.key" -sha256 -days 825 \
    -subj "/CN=$2" -out "$1-ca.crt" 2>/dev/null
}

gen_cert () { # name CN ca san
  openssl genrsa -out "$1.key" 2048 2>/dev/null
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr" 2>/dev/null
  if [ -n "${4:-}" ]; then
    printf 'subjectAltName=%s\n' "$4" > "$1.ext"
    EXT="-extfile $1.ext"
  else EXT=""; fi
  # shellcheck disable=SC2086
  openssl x509 -req -in "$1.csr" -CA "$3-ca.crt" -CAkey "$3-ca.key" \
    -CAcreateserial -days 825 -sha256 $EXT -out "$1.crt" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}

gen_ca server "ZTNA Lab Server CA"
gen_ca device "ZTNA Lab Device CA"
gen_cert server "pep" server "DNS:pep,DNS:localhost"
gen_cert device "dev-alice-laptop" device ""
# A second enrolled device, used to test that a stolen token cannot be
# replayed from another (even valid) device.
gen_cert attacker-device "dev-mallory-laptop" device ""

echo "PKI written to $OUT/:"
ls -1 . | sed 's/^/  /'
