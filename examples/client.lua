-- OHTTP test client (standalone LuaJIT). Usage:
--   luajit examples/client.lua <gateway_base> <method> <target_url> [body] [aead_id]
-- Finds the ohttp.* modules from a source checkout (../lua) or a system install.
package.path = arg[0]:gsub("[^/]*$", "") .. "../lua/?.lua;" .. package.path
local crypto = require "ohttp.crypto"
local bhttp  = require "ohttp.bhttp"

local gw     = arg[1] or "http://127.0.0.1:8080"
local method = arg[2] or "GET"
local target = arg[3] or (gw .. "/test")
local body   = arg[4] or ""
local aead   = tonumber(arg[5] or 1)

local function sh(cmd)
  local f = assert(io.popen(cmd, "r"))
  local out = f:read("*a")
  assert(f:close(), "command failed: " .. cmd)
  return out
end

local function u16be(s, i) return s:byte(i) * 256 + s:byte(i + 1) end

-- 1. fetch and parse key configuration (RFC 9540 / RFC 9458 §3)
local keys = sh("curl -fsS " .. gw .. "/ohttp-keys")
local cfglen = u16be(keys, 1)
local kc = keys:sub(3, 2 + cfglen)
local key_id = kc:byte(1)
local kem = u16be(kc, 2)
assert(kem == crypto.KEM_X25519_SHA256, "unexpected KEM")
local pub = kc:sub(4, 35)
local symlen = u16be(kc, 36)
local supported = {}
for i = 38, 37 + symlen, 4 do supported[u16be(kc, i) .. "/" .. u16be(kc, i + 2)] = true end
assert(supported["1/" .. aead], "gateway does not advertise kdf=1 aead=" .. aead)

-- 2. build + encapsulate the inner request
local scheme, authority, path = target:match("^(https?)://([^/]+)(/.*)$")
assert(scheme, "bad target url")
local req = bhttp.encode_request{
  method = method, scheme = scheme, authority = authority, path = path,
  fields = { { "user-agent", "ohttp-lua-client" }, { "x-inner", "secret" } },
  body = body,
}
local hdr = string.char(key_id, 0, 0x20, 0, 1, 0, aead) -- key_id|kem|kdf|aead
local info = "message/bhttp request\0" .. hdr
local suite = { kem_id = kem, kdf_id = 1, aead_id = aead }
local enc, ct, hctx = crypto.hpke_seal(suite, pub, info, "", req)
assert(enc, ct)

local f = assert(io.open("/tmp/ohttp_req.bin", "wb"))
f:write(hdr, enc, ct); f:close()

-- 3. POST to the gateway
local res = sh("curl -fsS -X POST --data-binary @/tmp/ohttp_req.bin" ..
               " -H 'content-type: message/ohttp-req' -o /tmp/ohttp_res.bin" ..
               " -w '%{http_code} %{content_type}' " .. gw .. "/gateway")
assert(res:match("^200 message/ohttp%-res"), "gateway error: " .. res)
local rf = assert(io.open("/tmp/ohttp_res.bin", "rb"))
local enc_res = rf:read("*a"); rf:close()

-- 4. decapsulate the response (RFC 9458 §4.4)
local a = crypto.AEADS[aead]
local nlen = math.max(a.Nk, a.Nn)
local response_nonce = enc_res:sub(1, nlen)
local secret = crypto.hpke_export(hctx, "message/bhttp response", a.Nk)
local prk = crypto.hkdf_extract(enc .. response_nonce, secret)
local key   = crypto.hkdf_expand(prk, "key", a.Nk)
local nonce = crypto.hkdf_expand(prk, "nonce", a.Nn)
local pt, err = crypto.aead_open(aead, key, nonce, "", enc_res:sub(nlen + 1))
assert(pt, err)

local resp = assert(bhttp.decode_response(pt))
print("inner status: " .. resp.status)
for _, fl in ipairs(resp.fields) do print("  " .. fl[1] .. ": " .. fl[2]) end
print("inner body: " .. resp.body)
