# ohttp-gateway

A minimal Oblivious HTTP gateway ([RFC 9458](https://www.rfc-editor.org/rfc/rfc9458))
for nginx/OpenResty (lua-nginx-module). HPKE comes from the system OpenSSL (>= 3.2)
via LuaJIT FFI. Verified against the RFC 9458 Appendix A vectors.

Suites match Cloudflare's privacy gateway: HPKE base mode, DHKEM(X25519,
HKDF-SHA256), HKDF-SHA256, AES-128-GCM and ChaCha20-Poly1305.

## How it works

`handle()` decapsulates the request and re-dispatches the inner request into the
vhost's own locations via `ngx.location.capture(path)`. The destination is fixed
by the nginx config — a pinned `proxy_pass` or a local handler.

Mark content locations `internal` to make them OHTTP-only; omit `internal` to
also expose an endpoint over plain HTTP (that path has no obliviousness).

## Install (Debian 13)

```sh
sh build-deb.sh
apt install ./ohttp-gateway_*_all.deb     # pulls nginx + lua deps; generates the key
```

Installs the Lua modules on the system path, a server on port 8080
(`/etc/nginx/conf.d/ohttp-gateway.conf`, a conffile), and the X25519 key
(`/etc/ohttp/key.hex`, mode 0600). Rotate with `ohttp-keygen /etc/ohttp &&
systemctl reload nginx`. Endpoints: `GET /ohttp-keys` (RFC 9540 key config),
`POST /gateway` (`message/ohttp-req` → `message/ohttp-res`).

## Configuration

The shipped config serves the inner path locally. See
`/usr/share/doc/ohttp-gateway/examples/`:

- `upstream.conf` — pure forwarder to one pinned upstream
- `local.conf` — serve the inner path from this nginx (OpenResty as app server)
- `mixed.conf` — static files + a Lua API + a pinned upstream, routed by path,
  plus a dual-reachable (HTTP + OHTTP) endpoint

`init_by_lua_block` runs once per `http{}`; merge the `require(...).init` line if
you already have one.

## Test

```sh
luajit tests/test_vectors.lua                            # RFC 9458 known-answer tests
luajit tests/fuzz_bhttp.lua http://127.0.0.1:8080        # parser fuzzing (all reject)
luajit examples/client.lua http://127.0.0.1:8080 GET http://h/ohttp-keys "" 1

# proxy conformance (methods, body integrity, status codes, multi-value
# headers, hop-by-hop, gzip passthrough, dead upstream):
nginx -c "$PWD/tests/upstream.conf" && luajit tests/conformance.lua
```

## Files

| path | purpose |
|---|---|
| `lua/ohttp/{crypto,bhttp,gateway}.lua` | HPKE/AEAD FFI, Binary HTTP codec, gateway |
| `pkg/`, `build-deb.sh` | .deb packaging (version from git tags) |
| `examples/` | deployment configs + standalone `client.lua` |
| `tests/` | RFC vectors, parser fuzz, concurrency, proxy conformance |
| `.github/workflows/build-deb.yml` | CI: build, test, release .deb on `v*` tags |
