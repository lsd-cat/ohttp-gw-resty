-- Known-answer test against RFC 9458 Appendix A. Run: luajit tests/test_vectors.lua
package.path = arg[0]:gsub("[^/]*$", "") .. "../lua/?.lua;" .. package.path
local crypto = require "ohttp.crypto"
local bhttp  = require "ohttp.bhttp"

local function h2b(h) return (h:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end)) end
local function b2h(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end
local function eq(name, got, want)
  assert(got == want, name .. " MISMATCH\n got: " .. b2h(got) .. "\nwant: " .. b2h(want))
  print("ok: " .. name)
end

local skR        = h2b("3c168975674b2fa8e465970b79c8dcf09f1c741626480bd4c6162fc5b6a98e1a")
local keycfg     = h2b("01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003")
local enc_req    = h2b("010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e7965e7d86b83dd440b2c0185204b4d63525")
local plain_req  = h2b("00034745540568747470730b6578616d706c652e636f6d012f")
local plain_res  = h2b("0140c8")
local vec_secret = h2b("62d87a6ba569ee81014c2641f52bea36")
local res_nonce  = h2b("c789e7151fcba46158ca84b04464910d")
local vec_prk    = h2b("979aaeae066cf211ab407b31ae49767f344e1501e475c84e8aff547cc5a683db")
local vec_key    = h2b("5d0172a080e428b16d298c4ea0db620d")
local vec_nonce  = h2b("f6bf1aeb88d6df87007fa263")
local enc_res    = h2b("c789e7151fcba46158ca84b04464910d86f9013e404feea014e7be4a441f234f857fbd")

-- 1. key loading + key config encoding (same encoder logic as gateway.init)
local priv, pub = crypto.load_x25519_priv(skR)
local function u16(v) return string.char(math.floor(v / 256), v % 256) end
local sym = u16(1) .. u16(1) .. u16(1) .. u16(3)
eq("key config", string.char(1) .. u16(0x20) .. pub .. u16(#sym) .. sym, keycfg)

-- 2. request decapsulation (gateway receive path)
local hdr = enc_req:sub(1, 7)
local info = "message/bhttp request\0" .. hdr
local enc = enc_req:sub(8, 39)
local suite = { kem_id = 0x20, kdf_id = 1, aead_id = 1 }
local pt, hctx, err = crypto.hpke_open(suite, priv, enc, info, "", enc_req:sub(40))
assert(pt, err)
eq("decapsulated request", pt, plain_req)
local r = assert(bhttp.decode_request(pt))
assert(r.method == "GET" and r.scheme == "https" and r.authority == "example.com" and r.path == "/")
print("ok: bhttp request decode (GET https example.com /)")

-- 3. response encapsulation key schedule (gateway send path)
eq("export secret", crypto.hpke_export(hctx, "message/bhttp response", 16), vec_secret)
local prk = crypto.hkdf_extract(enc .. res_nonce, vec_secret)
eq("hkdf prk", prk, vec_prk)
eq("aead key", crypto.hkdf_expand(prk, "key", 16), vec_key)
eq("aead nonce", crypto.hkdf_expand(prk, "nonce", 12), vec_nonce)
eq("encapsulated response", res_nonce .. crypto.aead_seal(1, vec_key, vec_nonce, "", plain_res), enc_res)

print("\nALL RFC 9458 APPENDIX A VECTORS PASS")
