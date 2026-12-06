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

-- 6. X-Wing (MLKEM768-X25519, HPKE KEM 0x647a) against draft-connolly-cfrg-xwing-kem
-- Appendix C, first vector: keygen from the seed, decapsulation, and
-- derandomised encapsulation; then an HPKE round trip over it.
local xw_seed  = h2b("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
local xw_pk    = h2b("e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34244e66969cf15b3b2a785329f61b096b277ea037383479a6b556de7231fe4b7fa9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533ba13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16bf562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869374c05c1aeb1898b6b303cc68be455346ee0af699636224a148ca2aea10463111c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545eae13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7bad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d8392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b2808caafd516cd25052c5c362543c2517e4acd0e60ec07163009b6425fc32277acee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67eb42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14fbd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb333664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb4102cb7b2f9a25b2b4f0615de31decd9ca55026d6da0b65111b16fe52feed8a487e144462a6dba93728f500b6ffc49e515569ef25fed17aff520507368253525860f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d15a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bcf6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8aad4ad64e5c42bb8877c0ebec2b5e387c8a988fdc23beb9e16c8757781e0a1499c61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364d6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a10772429dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73d486f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb57b672972890ac5e7988e7850657116f1b57d0809aaedec0bede1ae148148311c6f7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692ab8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea78411e6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c71716094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034e5617da4c1276585e5774e1f3b9978b09d0e9c44d3bc86151c43aad185712717340223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa8e880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da104dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff7349042581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534")
local xw_eseed = h2b("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2")
local xw_ct    = h2b("b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb831f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221cda70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e4759b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01caa0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f89bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f528f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b841bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf751549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e247f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee09367976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b535175373461b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb88685220f4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b380e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b35fbca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb8943015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547bb2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd507adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600de56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15")
local xw_ss    = h2b("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384")

local xw_key, xw_pub = crypto.load_xwing_priv(xw_seed)
eq("x-wing public key", xw_pub, xw_pk)
eq("x-wing decapsulation", assert(crypto.xwing_decap(xw_key, xw_ct)), xw_ss)
local ss2, ct2 = crypto.xwing_encap(xw_pk, xw_eseed)
eq("x-wing encapsulation ct", assert(ct2, ss2), xw_ct)
eq("x-wing encapsulation ss", ss2, xw_ss)

local xw_suite = { kem_id = crypto.KEM_MLKEM768_X25519, kdf_id = 1, aead_id = 1 }
local xw_info = "message/bhttp chunked request\0" .. string.char(2, 0x64, 0x7a, 0, 1, 0, 1)
local xw_enc, sctx = assert(crypto.hpke_setup_send(xw_suite, xw_pub, xw_info))
assert(#xw_enc == 1120, "x-wing enc size")
local rctx = assert(crypto.hpke_setup_recv(xw_suite, xw_key, nil, xw_enc, xw_info))
eq("x-wing hpke key", rctx.key, sctx.key)
eq("x-wing hpke base_nonce", rctx.base_nonce, sctx.base_nonce)
eq("x-wing hpke export", crypto.hpke_export(rctx, "message/bhttp chunked response", 16),
                         crypto.hpke_export(sctx, "message/bhttp chunked response", 16))
eq("x-wing chunk round trip", assert(crypto.hpke_chunk_open(rctx, "final", assert(crypto.hpke_chunk_seal(sctx, "final", "")))), "")
local xw_enc2, xw_ct2, xw_sctx = assert(crypto.hpke_seal(xw_suite, xw_pub, "i", "", "single-shot"))
eq("x-wing single-shot open", (assert(crypto.hpke_open(xw_suite, xw_key, xw_enc2, "i", "", xw_ct2))), "single-shot")
print("ok: x-wing")
