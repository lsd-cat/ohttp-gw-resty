-- OHTTP test client (standalone LuaJIT). Usage:
--   luajit examples/client.lua <gateway_base> <method> <target_url> [body] [aead_id] [chunked]
-- Pass "chunked" as the 6th argument to use chunked OHTTP
-- (draft-ietf-ohai-chunked-ohttp) with indeterminate-length bhttp framing.
-- Uses the first key config entry whose KEM it supports (the gateway lists its
-- post-quantum key first); OHTTP_KEM=0020 in the environment forces X25519.
-- Finds the ohttp.* modules from a source checkout (../lua) or a system install.
package.path = arg[0]:gsub("[^/]*$", "") .. "../lua/?.lua;" .. package.path
local crypto = require "ohttp.crypto"
local bhttp  = require "ohttp.bhttp"

local gw      = arg[1] or "http://127.0.0.1:8080"
local method  = arg[2] or "GET"
local target  = arg[3] or (gw .. "/test")
local body    = arg[4] or ""
local aead    = tonumber(arg[5] or 1)
local chunked = arg[6] == "chunked"

local function sh(cmd)
  local f = assert(io.popen(cmd, "r"))
  local out = f:read("*a")
  assert(f:close(), "command failed: " .. cmd)
  return out
end

local function u16be(s, i) return s:byte(i) * 256 + s:byte(i + 1) end

-- 1. fetch and parse the key configuration list (RFC 9540 / RFC 9458 §3)
local keys = sh("curl -fsS " .. gw .. "/ohttp-keys")
local want_kem = os.getenv("OHTTP_KEM") and tonumber(os.getenv("OHTTP_KEM"), 16)
local key_id, kem, pub
local pos = 1
while pos + 1 <= #keys do
  local kc = keys:sub(pos + 2, pos + 1 + u16be(keys, pos))
  local k = u16be(kc, 2)
  if crypto.KEMS[k] and (not want_kem or k == want_kem) then
    key_id, kem, pub = kc:byte(1), k, kc:sub(4, 3 + crypto.KEMS[k].Npk)
    local symoff = 4 + crypto.KEMS[k].Npk
    local supported = {}
    for i = symoff + 2, symoff + 1 + u16be(kc, symoff), 4 do supported[u16be(kc, i) .. "/" .. u16be(kc, i + 2)] = true end
    assert(supported["1/" .. aead], "gateway does not advertise kdf=1 aead=" .. aead)
    break
  end
  pos = pos + 2 + u16be(keys, pos)
end
assert(kem, "no usable key config")
io.stderr:write(string.format("using key id %d, kem 0x%04x\n", key_id, kem))

-- 2. build + encapsulate the inner request
local scheme, authority, path = target:match("^(https?)://([^/]+)(/.*)$")
assert(scheme, "bad target url")
local inner = {
  method = method, scheme = scheme, authority = authority, path = path,
  fields = { { "user-agent", "ohttp-lua-client" }, { "x-inner", "secret" } },
  body = body,
}
local hdr = string.char(key_id, math.floor(kem / 256), kem % 256, 0, 1, 0, aead) -- key_id|kem|kdf|aead
local suite = { kem_id = kem, kdf_id = 1, aead_id = aead }
local enc, hctx, payload
if chunked then
  -- stream shape: split the inner message over two chunks + an empty final
  -- chunk sealed with AAD "final" (draft-ietf-ohai-chunked-ohttp §6.1)
  local req = bhttp.encode_request_indet(inner)
  local ctx
  enc, ctx = crypto.hpke_setup_send(suite, pub, "message/bhttp chunked request\0" .. hdr)
  assert(enc, ctx)
  hctx = ctx
  local cut = math.floor(#req / 2)
  local c1 = assert(crypto.hpke_chunk_seal(hctx, "", req:sub(1, cut)))
  local c2 = assert(crypto.hpke_chunk_seal(hctx, "", req:sub(cut + 1)))
  local fin = assert(crypto.hpke_chunk_seal(hctx, "final", ""))
  payload = hdr .. enc .. bhttp.enc_varint(#c1) .. c1
                .. bhttp.enc_varint(#c2) .. c2 .. bhttp.enc_varint(0) .. fin
else
  local req = bhttp.encode_request(inner)
  local ct
  enc, ct, hctx = crypto.hpke_seal(suite, pub, "message/bhttp request\0" .. hdr, "", req)
  assert(enc, ct)
  payload = hdr .. enc .. ct
end

local f = assert(io.open("/tmp/ohttp_req.bin", "wb"))
f:write(payload); f:close()

-- 3. POST to the gateway
local media = chunked and "message/ohttp-chunked-req" or "message/ohttp-req"
local want  = chunked and "^200 message/ohttp%-chunked%-res" or "^200 message/ohttp%-res"
local res = sh("curl -fsS -X POST --data-binary @/tmp/ohttp_req.bin" ..
               " -H 'content-type: " .. media .. "' -o /tmp/ohttp_res.bin" ..
               " -w '%{http_code} %{content_type}' " .. gw .. "/gateway")
assert(res:match(want), "gateway error: " .. res)
local rf = assert(io.open("/tmp/ohttp_res.bin", "rb"))
local enc_res = rf:read("*a"); rf:close()

-- 4. decapsulate the response (RFC 9458 §4.4 / chunked-ohttp §6.2)
local a = crypto.AEADS[aead]
local nlen = math.max(a.Nk, a.Nn)
local response_nonce = enc_res:sub(1, nlen)
local label = chunked and "message/bhttp chunked response" or "message/bhttp response"
local secret = crypto.hpke_export(hctx, label, nlen)
local prk = crypto.hkdf_extract(enc .. response_nonce, secret)
local key   = crypto.hkdf_expand(prk, "key", a.Nk)
local nonce = crypto.hkdf_expand(prk, "nonce", a.Nn)
local pt, err
if chunked then
  local parts, pos, ctr = {}, nlen + 1, 0
  while true do
    local len, p = bhttp.dec_varint(enc_res, pos)
    assert(len, "truncated chunked response")
    local ct, aad
    if len == 0 then ct, aad = enc_res:sub(p), "final"
    else ct, aad, pos = enc_res:sub(p, p + len - 1), "", p + len end
    local cpt, cerr = crypto.aead_open(aead, key, crypto.nonce_xor(nonce, ctr), aad, ct)
    assert(cpt, cerr)
    parts[#parts + 1] = cpt; ctr = ctr + 1
    if aad == "final" then break end
  end
  pt = table.concat(parts)
else
  pt, err = crypto.aead_open(aead, key, nonce, "", enc_res:sub(nlen + 1))
  assert(pt, err)
end

local resp = assert(bhttp.decode_response(pt))
print("inner status: " .. resp.status)
for _, fl in ipairs(resp.fields) do print("  " .. fl[1] .. ": " .. fl[2]) end
print("inner body: " .. resp.body)
