-- Shared test harness: builds encapsulated requests with FULLY RAW inner fields
-- (no validation) and decrypts the response, so the test scripts can probe the
-- gateway. Loaded by the other tests via dofile; the caller sets package.path.
local crypto = require "ohttp.crypto"
local bhttp  = require "ohttp.bhttp"
local floor, char = math.floor, string.char

local M = {}

local function u16be(s, i) return s:byte(i) * 256 + s:byte(i + 1) end
local function enc_varint(v)
  if v < 64 then return char(v) end
  if v < 16384 then return char(64 + floor(v / 256), v % 256) end
  return char(128 + floor(v / 2 ^ 24), floor(v / 65536) % 256, floor(v / 256) % 256, v % 256)
end
local function enc_str(s) return enc_varint(#s) .. s end

local function sh(cmd)
  local f = assert(io.popen(cmd, "r")); local o = f:read("*a"); f:close(); return o
end

-- key id and public key of the first entry for kem (default X25519) in the
-- gateway's key config list
function M.fetch_pub(gw, kem)
  kem = kem or 0x20
  local keys = sh("curl -fsS " .. gw .. "/ohttp-keys 2>/dev/null")
  local pos = 1
  while pos + 1 <= #keys do
    local len = u16be(keys, pos)
    local kc = keys:sub(pos + 2, pos + 1 + len)
    if u16be(kc, 2) == kem then return kc:byte(1), kc:sub(4, 3 + crypto.KEMS[kem].Npk) end
    pos = pos + 2 + len
  end
  error("no key config for kem " .. kem .. " from " .. gw)
end

local function header(key_id, kem, aead) return char(key_id, floor(kem / 256), kem % 256, 0, 1, 0, aead) end

-- build a raw inner bhttp request; indet selects indeterminate-length framing
local function build_inner(raw, indet)
  local fields = {}
  for _, f in ipairs(raw.fields or {}) do fields[#fields + 1] = enc_str(f[1]) .. enc_str(f[2]) end
  local fb = table.concat(fields)
  local ctl = enc_str(raw.method or "GET") .. enc_str(raw.scheme or "https")
    .. enc_str(raw.authority or "example.com") .. enc_str(raw.path or "/")
  local body = raw.body or ""
  if indet then
    return enc_varint(2) .. ctl .. fb .. enc_varint(0)
      .. (#body > 0 and enc_str(body) or "") .. enc_varint(0) .. enc_varint(0)
  end
  return enc_varint(0) .. ctl .. enc_varint(#fb) .. fb .. enc_str(body) .. enc_varint(0)
end

-- raw = {method, scheme, authority, path, fields = {{n,v},...}, body}
-- any field may contain arbitrary bytes. aead defaults to 1, kem to X25519.
function M.send(gw, raw, aead, kem)
  aead, kem = aead or 1, kem or 0x20
  local key_id, pub = M.fetch_pub(gw, kem)
  local inner = build_inner(raw)
  local hdr = header(key_id, kem, aead)
  local info = "message/bhttp request\0" .. hdr
  local suite = { kem_id = kem, kdf_id = 1, aead_id = aead }
  local enc, ct, hctx = crypto.hpke_seal(suite, pub, info, "", inner)
  assert(enc, ct)
  local fn = os.tmpname()      -- unique per call: safe under concurrent processes
  local rn_file = os.tmpname()
  local f = io.open(fn, "wb"); f:write(hdr, enc, ct); f:close()
  local out = sh("curl -s -X POST --data-binary @" .. fn ..
    " -H 'content-type: message/ohttp-req' -o " .. rn_file ..
    " -w '%{http_code}|%{content_type}' " .. gw .. "/gateway 2>/dev/null")
  os.remove(fn)
  local code, ctype = out:match("^(%d+)|(.*)$")
  code = tonumber(code)
  -- decrypt the inner response when present, so tests see ground truth
  local inner_status, inner_body, inner_fields
  if ctype == "message/ohttp-res" then
    local rf = io.open(rn_file, "rb"); local er = rf:read("*a"); rf:close()
    os.remove(rn_file)
    local a = crypto.AEADS[aead]; local nl = math.max(a.Nk, a.Nn)
    local rn = er:sub(1, nl)
    local secret = crypto.hpke_export(hctx, "message/bhttp response", a.Nk)
    local prk = crypto.hkdf_extract(enc .. rn, secret)
    local k = crypto.hkdf_expand(prk, "key", a.Nk)
    local n = crypto.hkdf_expand(prk, "nonce", a.Nn)
    local pt = crypto.aead_open(aead, k, n, "", er:sub(nl + 1))
    if pt then local r = bhttp.decode_response(pt); if r then inner_status, inner_body, inner_fields = r.status, r.body, r.fields end end
  else
    os.remove(rn_file)
  end
  return code, ctype, inner_status, inner_body, inner_fields
end

-- Chunked OHTTP (draft-ietf-ohai-chunked-ohttp) sender + response decryption.
-- The inner message goes out as two non-final chunks plus an empty final chunk
-- (the shape a streaming client produces). opts:
--   indet     encode the inner request with indeterminate-length bhttp framing
--   single    whole message in the final chunk (non-streaming client shape)
--   bad_final seal the final chunk with the wrong AAD (truncation-attack probe)
--   no_final  omit the final chunk entirely (truncated stream probe)
--   kem       HPKE KEM id (default X25519)
function M.send_chunked(gw, raw, aead, opts)
  aead = aead or 1; opts = opts or {}
  local kem = opts.kem or 0x20
  local key_id, pub = M.fetch_pub(gw, kem)
  local inner = build_inner(raw, opts.indet)
  local hdr = header(key_id, kem, aead)
  local suite = { kem_id = kem, kdf_id = 1, aead_id = aead }
  local enc, hctx = crypto.hpke_setup_send(suite, pub, "message/bhttp chunked request\0" .. hdr)
  assert(enc, hctx)
  local out, final_pt = { hdr, enc }, ""
  if opts.single then
    final_pt = inner
  else
    -- small messages: two halves (exercises multi-chunk); large: 16 KiB chunks
    local pieces = {}
    if #inner <= 16384 then
      local cut = math.floor(#inner / 2)
      pieces = { inner:sub(1, cut), inner:sub(cut + 1) }
    else
      for off = 1, #inner, 16384 do pieces[#pieces + 1] = inner:sub(off, off + 16383) end
    end
    for _, piece in ipairs(pieces) do
      local c = assert(crypto.hpke_chunk_seal(hctx, "", piece))
      out[#out + 1] = bhttp.enc_varint(#c) .. c
    end
  end
  if not opts.no_final then
    local fin = assert(crypto.hpke_chunk_seal(hctx, opts.bad_final and "" or "final", final_pt))
    out[#out + 1] = bhttp.enc_varint(0) .. fin
  end
  local fn, rn_file = os.tmpname(), os.tmpname()
  local f = io.open(fn, "wb"); f:write(table.concat(out)); f:close()
  local res = sh("curl -s -X POST --data-binary @" .. fn ..
    " -H 'content-type: message/ohttp-chunked-req' -o " .. rn_file ..
    " -w '%{http_code}|%{content_type}|%{time_starttransfer}|%{time_total}' " ..
    gw .. "/gateway 2>/dev/null")
  os.remove(fn)
  local code, ctype, ttfb, ttotal = res:match("^(%d+)|([^|]*)|([%d.]+)|([%d.]+)$")
  code = tonumber(code)
  local inner_status, inner_body, inner_fields
  if ctype == "message/ohttp-chunked-res" then
    local rf = io.open(rn_file, "rb"); local er = rf:read("*a"); rf:close()
    os.remove(rn_file)
    local a = crypto.AEADS[aead]; local nl = math.max(a.Nk, a.Nn)
    local rn = er:sub(1, nl)
    local secret = crypto.hpke_export(hctx, "message/bhttp chunked response", nl)
    local prk = crypto.hkdf_extract(enc .. rn, secret)
    local k = crypto.hkdf_expand(prk, "key", a.Nk)
    local n = crypto.hkdf_expand(prk, "nonce", a.Nn)
    local parts, pos, ctr, ok = {}, nl + 1, 0, true
    while true do
      local len, p = bhttp.dec_varint(er, pos)
      if not len then ok = false; break end
      local ct, aad
      if len == 0 then ct, aad = er:sub(p), "final"
      else ct, aad, pos = er:sub(p, p + len - 1), "", p + len end
      local pt = crypto.aead_open(aead, k, crypto.nonce_xor(n, ctr), aad, ct)
      if not pt then ok = false; break end
      parts[#parts + 1] = pt; ctr = ctr + 1
      if aad == "final" then break end
    end
    if ok then
      local r = bhttp.decode_response(table.concat(parts))
      if r then inner_status, inner_body, inner_fields = r.status, r.body, r.fields end
    end
  else
    os.remove(rn_file)
  end
  return code, ctype, inner_status, inner_body, inner_fields,
         tonumber(ttfb), tonumber(ttotal)
end

-- send a fully raw encapsulated request body (bytes after the 7-byte header are
-- attacker-chosen; here we let caller supply the whole inner plaintext)
function M.send_inner_bytes(gw, inner_bytes, aead)
  aead = aead or 1
  local key_id, pub = M.fetch_pub(gw)
  local hdr = header(key_id, 0x20, aead)
  local info = "message/bhttp request\0" .. hdr
  local suite = { kem_id = 0x20, kdf_id = 1, aead_id = aead }
  local enc, ct = crypto.hpke_seal(suite, pub, info, "", inner_bytes)
  assert(enc, ct)
  local fn = os.tmpname()
  local f = io.open(fn, "wb"); f:write(hdr, enc, ct); f:close()
  local out = sh("curl -s -X POST --data-binary @" .. fn ..
    " -H 'content-type: message/ohttp-req' -o /dev/null" ..
    " -w '%{http_code}' " .. gw .. "/gateway 2>/dev/null")
  os.remove(fn)
  return tonumber(out)
end

return M
