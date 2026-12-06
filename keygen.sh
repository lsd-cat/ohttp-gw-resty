#!/bin/sh
# Generate the gateway keys: an X25519 key, stored as the raw private scalar in
# hex, and an X-Wing (MLKEM768-X25519) key, a 32-byte seed in hex.
set -e
dir="${1:-/etc/ohttp}"
mkdir -p "$dir"
umask 077
openssl genpkey -algorithm X25519 -out "$dir/key.pem"
openssl pkey -in "$dir/key.pem" -text -noout \
  | awk '/^priv:/{f=1;next} /^pub:/{f=0} f' | tr -d ' :\n' > "$dir/key.hex"
openssl rand -hex 32 > "$dir/xwing.hex"
echo "wrote $dir/key.pem, $dir/key.hex and $dir/xwing.hex"
