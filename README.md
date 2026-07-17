# ohttp-gateway

A minimal Oblivious HTTP gateway ([RFC 9458](https://www.rfc-editor.org/rfc/rfc9458))
for nginx/OpenResty (lua-nginx-module). HPKE comes from the system OpenSSL (>= 3.2)
via LuaJIT FFI. Verified against the RFC 9458 Appendix A vectors.

Chunked OHTTP
([draft-ietf-ohai-chunked-ohttp](https://datatracker.ietf.org/doc/draft-ietf-ohai-chunked-ohttp/))
is supported on the same `/gateway` endpoint, selected by the
`message/ohttp-chunked-req` media type; responses use
`message/ohttp-chunked-res`. Inner messages may use known-length or
indeterminate-length Binary HTTP (RFC 9292) framing, so it interoperates with
streaming clients such as the Rust `ohttp`/`bhttp` crates or any other
standards-compliant implementation. Verified against the chunked-ohttp
Appendix A and RFC 9180 Appendix A.1.1 vectors.

Two dispatch modes, chosen in `init()`:

- **Subrequest mode** (default): the inner request is dispatched into this
  vhost's own locations via `ngx.location.capture`, which buffers — keep a
  `client_max_body_size` cap.
- **Streaming mode** (`init(key, id, {upstream = "http://…"})`): the inner
  request goes to one pinned upstream over a cosocket. Chunked OHTTP then
  streams in both directions — each chunk is decrypted/re-encrypted and
  flushed as it arrives, memory stays O(chunk) regardless of body size, and
  no size cap is needed (`client_max_body_size 0`; a 64 MB transfer adds
  ~3.6 MB to worker RSS). The encapsulated request is fully received (nginx
  spools it to disk) and every chunk — including the `"final"` AAD sentinel —
  is verified *before* the upstream sees a byte, so truncated or forged
  streams are never dispatched; the body is then decrypted a second time as
  it streams out. Responses stream truly incrementally: time-to-first-byte
  tracks the upstream's, and if the upstream dies mid-response the gateway
  aborts without a final chunk so clients detect the truncation. RFC 9458
  (single-seal) messages remain necessarily buffered, bounded by
  `buffered_max` (default 16 MiB). See `examples/streaming.conf`.

Suites match Cloudflare's privacy gateway: HPKE base mode, DHKEM(X25519,
HKDF-SHA256), HKDF-SHA256, AES-128-GCM and ChaCha20-Poly1305.

> **Tech debt, drop when OpenSSL lands the fix:** OpenSSL's `OSSL_HPKE_*` API
> rejects zero-length plaintexts (undocumented), but chunked OHTTP requires
> opening the empty final chunk that streaming clients send, so the chunked
> path in `lua/ohttp/crypto.lua` runs the RFC 9180 key schedule by hand over
> libcrypto's EVP primitives (~110 lines, pinned by the RFC 9180 A.1.1 KATs).
> Once [openssl/openssl#31573](https://github.com/openssl/openssl/pull/31573)
> ships in the OpenSSL versions we target, replace that block with plain
> `OSSL_HPKE` context calls.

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
systemctl reload nginx`.

## Configuration

The shipped config serves the inner path locally. See
`/usr/share/doc/ohttp-gateway/examples/`:

- `upstream.conf` — pure forwarder to one pinned upstream (subrequest mode)
- `streaming.conf` — pinned upstream in streaming mode: no size cap, O(chunk) memory
- `local.conf` — serve the inner path from this nginx (OpenResty as app server)
- `mixed.conf` — static files + a Lua API + a pinned upstream, routed by path,
  plus a dual-reachable (HTTP + OHTTP) endpoint

`init_by_lua_block` runs once per `http{}`; merge the `require(...).init` line if
you already have one.

## Test

```sh
luajit tests/test_vectors.lua                            # RFC 9458 + 9180 + chunked-ohttp KATs
luajit tests/fuzz_bhttp.lua http://127.0.0.1:8080        # parser fuzzing (all reject)
luajit examples/client.lua http://127.0.0.1:8080 GET http://h/ohttp-keys "" 1
luajit examples/client.lua http://127.0.0.1:8080 GET http://h/ohttp-keys "" 1 chunked

# proxy conformance (methods, body integrity, status codes, multi-value
# headers, hop-by-hop, gzip passthrough, dead upstream, chunked OHTTP):
nginx -c "$PWD/tests/upstream.conf" && luajit tests/conformance.lua
```

## Files

| path | purpose |
|---|---|
| `lua/ohttp/{crypto,bhttp,upstream,gateway}.lua` | HPKE/AEAD FFI, Binary HTTP codec, cosocket upstream client, gateway |
| `pkg/`, `build-deb.sh` | .deb packaging (version from git tags) |
| `examples/` | deployment configs + standalone `client.lua` |
| `tests/` | RFC vectors, parser fuzz, concurrency, proxy conformance |
| `.github/workflows/build-deb.yml` | CI: build, test, release .deb on `v*` tags |
