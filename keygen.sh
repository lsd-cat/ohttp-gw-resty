#!/bin/sh
# Generate an X25519 gateway key and store the raw private scalar as hex.
set -e
dir="${1:-/etc/ohttp}"
mkdir -p "$dir"
umask 077
openssl genpkey -algorithm X25519 -out "$dir/key.pem"
openssl pkey -in "$dir/key.pem" -text -noout \
  | awk '/^priv:/{f=1;next} /^pub:/{f=0} f' | tr -d ' :\n' > "$dir/key.hex"
echo "wrote $dir/key.pem and $dir/key.hex"
