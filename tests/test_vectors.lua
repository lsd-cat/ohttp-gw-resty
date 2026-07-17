-- Known-answer tests against RFC 9458 Appendix A and the chunked OHTTP draft
-- (draft-ietf-ohai-chunked-ohttp) Appendix A. Run: luajit tests/test_vectors.lua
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

-- 4. hand-rolled HPKE key schedule (used by the chunked path) against
-- RFC 9180 Appendix A.1.1: DHKEM(X25519,SHA256)/HKDF-SHA256/AES-128-GCM, base
local hk_skR  = h2b("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
local hk_pkR  = h2b("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
local hk_enc  = h2b("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
local hk_info = h2b("4f6465206f6e2061204772656369616e2055726e")
local hk_priv, hk_pub = crypto.load_x25519_priv(hk_skR)
eq("9180 receiver pub", hk_pub, hk_pkR)
local hk = assert(crypto.hpke_setup_recv(suite, hk_priv, hk_pub, hk_enc, hk_info))
eq("9180 key", hk.key, h2b("4531685d41d65f03dc48f6b8302c05b0"))
eq("9180 base_nonce", hk.base_nonce, h2b("56d890e5accaaf011cff4b7d"))
eq("9180 exporter_secret", hk.exp, h2b("45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8"))
local hk_pt = h2b("4265617574792069732074727574682c20747275746820626561757479")
for i, want in ipairs({
  "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
  "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
  "498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb72516491588d96a19ad4a683518973dcc180",
}) do
  eq("9180 open seq=" .. (i - 1), assert(crypto.hpke_chunk_open(hk, "Count-" .. (i - 1), h2b(want))), hk_pt)
end
eq("9180 export ctx=TestContext",
   crypto.hpke_export(hk, h2b("54657374436f6e74657874"), 32),
   h2b("e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931"))

-- 5. chunked OHTTP (draft-ietf-ohai-chunked-ohttp Appendix A); same inner
-- request/response plaintexts as the RFC 9458 example
local c_skR     = h2b("1c190d72acdbe4dbc69e680503bb781a932c70a12c8f3754434c67d8640d8698")
local c_keycfg  = h2b("010020668eb21aace159803974a4c67f08b4152d29bed10735fd08f98ccdd6fe09570800080001000100010003")
local c_req     = h2b("01002000010001" ..                                       -- header
  "8811eb457e100811c40a0aa71340a1b81d804bb986f736f2f566a7199761a032" ..         -- enc
  "1c2ad24942d4d692563012f2980c8fef437a336b9b2fc938ef77a5834f" ..               -- chunk 1
  "1d2e33d8fd25577afe31bd1c79d094f76b6250ae6549b473ecd950501311" ..             -- chunk 2
  "001c6c1395d0ef7c1022297966307b8a7f")                                         -- final chunk
local c_ikm     = h2b("1d4484834ae36102a6ac42a5523454d9")
local c_nonce_r = h2b("bcce7f4cb921309ba5d62edf1769ef09")
local c_prk     = h2b("3967884b5f7b4bce4a5320a3e3f79fdc97389f7deba1c1e11c5ea62278187786")
local c_key     = h2b("8209f78f2a1610d80c7125009b00aff0")
local c_nonce   = h2b("fead854635d2d5527d64f546")
local c_enc_res = h2b("bcce7f4cb921309ba5d62edf1769ef09" ..
  "1179bf1cc87fa0e2c02de4546945aa3d1e48" ..
  "12b348b5bd4c594c16b6170b07b475845d1f32" ..
  "00ed9d8a796617a5b27265f4d73247f639")

local c_priv, c_pub = crypto.load_x25519_priv(c_skR)
eq("chunked key config", string.char(1) .. u16(0x20) .. c_pub .. u16(#sym) .. sym, c_keycfg)

-- request decapsulation: walk the chunks like the gateway does
local c_hdr, c_enc = c_req:sub(1, 7), c_req:sub(8, 39)
local hctx2, e2 = crypto.hpke_setup_recv(suite, c_priv, c_pub, c_enc,
                                         "message/bhttp chunked request\0" .. c_hdr)
assert(hctx2, e2)
local parts, pos = {}, 40
while true do
  local len, p = assert(bhttp.dec_varint(c_req, pos))
  local ct, aad
  if len == 0 then ct, aad = c_req:sub(p), "final"
  else ct, aad, pos = c_req:sub(p, p + len - 1), "", p + len end
  local cpt, oe = crypto.hpke_chunk_open(hctx2, aad, ct)
  assert(cpt, oe)
  parts[#parts + 1] = cpt
  if aad == "final" then break end
end
eq("chunked decapsulated request", table.concat(parts), plain_req)

-- response key schedule + per-chunk nonces (base nonce XOR counter)
eq("chunked export secret", crypto.hpke_export(hctx2, "message/bhttp chunked response", 16), c_ikm)
local c_prk2 = crypto.hkdf_extract(c_enc .. c_nonce_r, c_ikm)
eq("chunked hkdf prk", c_prk2, c_prk)
eq("chunked aead key", crypto.hkdf_expand(c_prk2, "key", 16), c_key)
eq("chunked aead nonce", crypto.hkdf_expand(c_prk2, "nonce", 12), c_nonce)
eq("chunk nonce ctr=2", crypto.nonce_xor(c_nonce, 2), h2b("fead854635d2d5527d64f544"))

-- seal the response as the draft does: 1 byte, 2 bytes, empty final chunk
local ch1 = crypto.aead_seal(1, c_key, crypto.nonce_xor(c_nonce, 0), "", plain_res:sub(1, 1))
local ch2 = crypto.aead_seal(1, c_key, crypto.nonce_xor(c_nonce, 1), "", plain_res:sub(2))
local fin = crypto.aead_seal(1, c_key, crypto.nonce_xor(c_nonce, 2), "final", "")
eq("chunked encapsulated response",
   c_nonce_r .. bhttp.enc_varint(#ch1) .. ch1 .. bhttp.enc_varint(#ch2) .. ch2
     .. bhttp.enc_varint(0) .. fin,
   c_enc_res)

-- 5. indeterminate-length bhttp round-trips (RFC 9292 framing 2/3)
local ireq = bhttp.encode_request_indet{
  method = "POST", scheme = "https", authority = "example.com", path = "/x?y=1",
  fields = { { "content-type", "text/plain" }, { "cookie", "a=1" } }, body = "hello",
}
local dreq = assert(bhttp.decode_request(ireq))
assert(dreq.method == "POST" and dreq.path == "/x?y=1" and dreq.body == "hello"
       and #dreq.fields == 2 and dreq.fields[2][2] == "a=1", "indet request round-trip")
local dres = assert(bhttp.decode_response(bhttp.encode_response_indet(200, { { "x-a", "1" } }, "world")))
assert(dres.status == 200 and dres.body == "world" and dres.fields[1][1] == "x-a",
       "indet response round-trip")
local dempty = assert(bhttp.decode_response(bhttp.encode_response_indet(204, {}, "")))
assert(dempty.status == 204 and dempty.body == "", "indet empty-body round-trip")
print("ok: indeterminate-length bhttp round-trips")

-- 6. streaming request parser: same messages, delivered in odd-sized fragments
local function feed(s, n)
  local pos = 1
  return function()
    if pos > #s then return nil end
    local piece = s:sub(pos, pos + n - 1); pos = pos + #piece; return piece
  end
end
for _, framing in ipairs({ "known", "indet" }) do
  local r = { method = "POST", scheme = "https", authority = "example.com",
              path = "/up?q=2", fields = { { "a", "1" }, { "b", "2" } },
              body = string.rep("xyz", 5000) }
  local encoded = framing == "known" and bhttp.encode_request(r) or bhttp.encode_request_indet(r)
  for _, frag in ipairs({ 1, 7, 4096 }) do
    local got = {}
    local head, err = bhttp.parse_request_stream(feed(encoded, frag),
                        function(s) got[#got + 1] = s end)
    assert(head, tostring(err) .. " (framing=" .. framing .. " frag=" .. frag .. ")")
    assert(head.method == "POST" and head.path == "/up?q=2" and #head.fields == 2
           and head.body_len == #r.body and table.concat(got) == r.body,
           "stream parse mismatch (framing=" .. framing .. " frag=" .. frag .. ")")
  end
end
-- empty-body / truncated-at-boundary acceptance
do
  local head = assert(bhttp.parse_request_stream(feed(bhttp.encode_request_indet{
    method = "GET", scheme = "https", authority = "h", path = "/" }, 3), function() end))
  assert(head.body_len == 0, "empty body stream parse")
end
print("ok: streaming request parser (both framings, fragment sizes 1/7/4096)")

print("\nALL RFC 9458 + CHUNKED OHTTP APPENDIX A VECTORS PASS")
