#!/bin/sh
# Build the ohttp-gateway .deb (binary package, Architecture: all).
set -e
src="$(cd "$(dirname "$0")" && pwd)"
# Version: explicit arg > git tag (v1.2 -> 1.2-1; between tags
# v1.2-5-gabc1234 -> 1.2+git5.abc1234-1) > fallback
if [ -n "$1" ]; then
    ver="$1"
elif d="$(git -C "$src" describe --tags --match 'v*' 2>/dev/null)"; then
    ver="$(printf '%s' "$d" | sed -e 's/^v//' -e 's/-\([0-9][0-9]*\)-g/+git\1./')-1"
else
    ver="0.0+unreleased-1"
fi
echo "building version $ver"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

# Lua modules onto the system Lua 5.1 path (shared by lua-nginx and luajit)
install -D -m644 "$src/lua/ohttp/crypto.lua"   "$stage/usr/share/lua/5.1/ohttp/crypto.lua"
install -D -m644 "$src/lua/ohttp/bhttp.lua"    "$stage/usr/share/lua/5.1/ohttp/bhttp.lua"
install -D -m644 "$src/lua/ohttp/upstream.lua" "$stage/usr/share/lua/5.1/ohttp/upstream.lua"
install -D -m644 "$src/lua/ohttp/gateway.lua"  "$stage/usr/share/lua/5.1/ohttp/gateway.lua"

# nginx config snippet (conffile)
install -D -m644 "$src/pkg/conf.d-ohttp-gateway.conf" \
                 "$stage/etc/nginx/conf.d/ohttp-gateway.conf"

# key generation helper
install -D -m755 "$src/keygen.sh" "$stage/usr/sbin/ohttp-keygen"

# docs + examples + tests
docdir="$stage/usr/share/doc/ohttp-gateway"
install -D -m644 "$src/README.md" "$docdir/README.md"
for f in "$src"/examples/*; do install -D -m644 "$f" "$docdir/examples/$(basename "$f")"; done
for f in "$src"/tests/*;    do install -D -m644 "$f" "$docdir/tests/$(basename "$f")"; done

mkdir -p "$stage/DEBIAN"
cat > "$stage/DEBIAN/control" <<EOF
Package: ohttp-gateway
Version: $ver
Section: httpd
Priority: optional
Architecture: all
Depends: nginx, libnginx-mod-http-lua, lua-resty-core, openssl, libssl3t64 (>= 3.5)
Suggests: luajit
Installed-Size: $(du -sk "$stage" --exclude=DEBIAN | cut -f1)
Maintainer: ohttp-gateway <root@localhost>
Description: Oblivious HTTP gateway (RFC 9458) for nginx
 Minimal OHTTP gateway implemented in Lua for lua-nginx-module, using the
 system OpenSSL via LuaJIT FFI. Supports HPKE base mode with DHKEM(X25519,
 HKDF-SHA256) and the post-quantum MLKEM768-X25519 (X-Wing), HKDF-SHA256, and
 AES-128-GCM / ChaCha20-Poly1305. Serves the key configuration on /ohttp-keys
 and the gateway resource on /gateway (port 8080 by default; edit
 /etc/nginx/conf.d/ohttp-gateway.conf).
EOF

cat > "$stage/DEBIAN/conffiles" <<EOF
/etc/nginx/conf.d/ohttp-gateway.conf
EOF

cat > "$stage/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && [ ! -s /etc/ohttp/key.hex ]; then
    /usr/sbin/ohttp-keygen /etc/ohttp
elif [ "$1" = "configure" ] && [ ! -s /etc/ohttp/xwing.hex ]; then
    umask 077; openssl rand -hex 32 > /etc/ohttp/xwing.hex   # upgrade from a pre-X-Wing install
fi
if [ -d /run/systemd/system ] && systemctl is-active --quiet nginx 2>/dev/null; then
    systemctl reload nginx || true
fi
EOF
chmod 755 "$stage/DEBIAN/postinst"

cat > "$stage/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
    rm -rf /etc/ohttp
fi
EOF
chmod 755 "$stage/DEBIAN/postrm"

dpkg-deb --root-owner-group -b "$stage" "$src/ohttp-gateway_${ver}_all.deb"
