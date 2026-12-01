#!/usr/bin/env bash
# Sign rules.json with the Ed25519 key in $RULES_SIGNING_KEY (PEM). Writes rules.json.sig:
# the raw 64-byte signature, base64. Pulse verifies it with the public key built into the app.
set -euo pipefail
key=$(mktemp); trap 'rm -f "$key" rules.sig.bin' EXIT
printf '%s\n' "$RULES_SIGNING_KEY" > "$key"
openssl pkeyutl -sign -inkey "$key" -rawin -in rules.json -out rules.sig.bin
base64 < rules.sig.bin | tr -d '\n' > rules.json.sig
openssl pkeyutl -verify -inkey "$key" -rawin -in rules.json -sigfile rules.sig.bin >/dev/null
echo "signed rules.json"
