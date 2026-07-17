-- Oblivious HTTP gateway for lua-nginx-module: RFC 9458 plus chunked OHTTP
-- (draft-ietf-ohai-chunked-ohttp). HPKE base mode, DHKEM(X25519,HKDF-SHA256),
-- HKDF-SHA256, AES-128-GCM + ChaCha20-Poly1305.

local crypto = require "ohttp.crypto"
local bhttp  = require "ohttp.bhttp"

local _M = {}
local KEM, KDF = crypto.KEM_X25519_SHA256, crypto.KDF_HKDF_SHA256
local AEAD_IDS = { crypto.AEAD_AES128GCM, crypto.AEAD_CHACHA20POLY1305 }
local cfg = {}

local function u16(v) return string.char(math.floor(v / 256), v % 256) end

-- call from init_by_lua_block
function _M.init(key_hex_path, key_id)
  local f = assert(io.open(key_hex_path, "r"), "cannot open key file " .. key_hex_path)
  local hex = f:read("*a"):gsub("%s", ""); f:close()
  local raw = hex:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end)
  cfg.key_id = key_id or 1
  cfg.priv, cfg.pub = crypto.load_x25519_priv(raw)
  local syms = {}
  for _, aead in ipairs(AEAD_IDS) do syms[#syms + 1] = u16(KDF) .. u16(aead) end
  local sym = table.concat(syms)
  local kc = string.char(cfg.key_id) .. u16(KEM) .. cfg.pub .. u16(#sym) .. sym
  cfg.keys_body = u16(#kc) .. kc -- RFC 9458 list format
end

-- GET /ohttp-keys (RFC 9540)
function _M.keys()
  ngx.header.content_type = "application/ohttp-keys"
  ngx.header.cache_control = "max-age=86400"
  ngx.print(cfg.keys_body)
end

local METHODS = {
  GET = ngx.HTTP_GET, HEAD = ngx.HTTP_HEAD, POST = ngx.HTTP_POST, PUT = ngx.HTTP_PUT,
  DELETE = ngx.HTTP_DELETE, OPTIONS = ngx.HTTP_OPTIONS, PATCH = ngx.HTTP_PATCH,
}

local SKIP = { -- hop-by-hop / framing headers, never forwarded
  connection = true, ["keep-alive"] = true, ["proxy-connection"] = true,
  ["transfer-encoding"] = true, te = true, trailer = true, upgrade = true,
  ["content-length"] = true, host = true,
}

local function fail(status, msg)
  ngx.log(ngx.WARN, "ohttp: ", msg)
  ngx.status = status; ngx.header.content_type = "text/plain"
  ngx.say(msg); return ngx.exit(status)
end

-- post-decryption errors stay generic: never echo inner content to the relay
local function fail_inner(status, reason)
  ngx.log(ngx.WARN, "ohttp: ", reason)
  ngx.status = status; ngx.header.content_type = "text/plain"
  ngx.say("oblivious gateway error"); return ngx.exit(status)
end

-- no control bytes: authority becomes the Host header, path the request URI
local function clean(v) return v ~= "" and #v <= 255 and v:match("[%z\1-\31\127]") == nil end
local function valid_path(p) return p:sub(1, 1) == "/" and #p <= 8192 and p:match("[%z\1-\32\127]") == nil end

-- validate the 7-byte encapsulation header (key_id|kem|kdf|aead), return aead id
local function parse_outer(body)
  local b = { body:byte(1, 7) }
  if b[1] ~= cfg.key_id then return fail(400, "unknown key id") end
  local kem, kdf, aead = b[2] * 256 + b[3], b[4] * 256 + b[5], b[6] * 256 + b[7]
  if kem ~= KEM or kdf ~= KDF or not crypto.AEADS[aead] then return fail(400, "unsupported hpke suite") end
  return aead
end

-- Decode the inner request and dispatch it into this vhost's locations via
-- ngx.location.capture(path). The destination is fixed by config (a pinned
-- proxy_pass or a local handler), never derived from the message -- so there
-- is no SSRF surface. Returns inner status, response fields, response body.
local function serve_inner(pt)
  local req, derr = bhttp.decode_request(pt)
  if not req then return fail_inner(400, derr) end
  local method = METHODS[req.method]
  if not method then return fail_inner(400, "unsupported method") end
  if not valid_path(req.path) then return fail_inner(400, "malformed inner path") end
  if not clean(req.authority) then return fail_inner(400, "malformed inner authority") end

  -- swap in the inner headers; the subrequest carries them onward. Group
  -- repeated fields so multiple values (Cookie, X-Forwarded-For, ...) survive
  -- as separate header lines instead of overwriting each other.
  for name in pairs(ngx.req.get_headers(100, true)) do ngx.req.clear_header(name) end
  local seen, order = {}, {}
  for _, f in ipairs(req.fields) do
    local n = f[1]:lower()
    if not SKIP[n] then
      local e = seen[n]
      if e then e.vals[#e.vals + 1] = f[2]
      else e = { name = f[1], vals = { f[2] } }; seen[n] = e; order[#order + 1] = e end
    end
  end
  for _, e in ipairs(order) do
    ngx.req.set_header(e.name, #e.vals == 1 and e.vals[1] or e.vals)
  end
  ngx.req.set_header("Host", req.authority)          -- authority is the canonical host

  local path, query = req.path:match("^([^?]*)%??(.*)$")
  if path == "" then path = "/" end
  if path == ngx.var.uri then return fail_inner(400, "inner request loops to gateway") end
  local res = ngx.location.capture(path, {
    method = method,
    body = #req.body > 0 and req.body or nil,
    always_forward_body = false,
    args = #query > 0 and query or nil,
  })
  -- HEAD has no body by definition, so its truncation is expected. Otherwise a
  -- truncated success is a real read failure; a truncated error (404, dead
  -- upstream) passes its status through with an empty body.
  if res.truncated and method ~= ngx.HTTP_HEAD then
    if res.status < 400 then return fail_inner(502, "upstream read failed") end
    res = { status = res.status, header = {}, body = "" }
  end

  local fields = {}
  for name, v in pairs(res.header) do
    if not SKIP[name:lower()] then
      if type(v) == "table" then
        for _, vv in ipairs(v) do fields[#fields + 1] = { name, tostring(vv) } end
      else
        fields[#fields + 1] = { name, tostring(v) }
      end
    end
  end
  return res.status, fields, res.body or ""
end

-- response-direction AEAD key schedule (RFC 9458 §4.4 / chunked-ohttp §4.2)
local function response_keys(hctx, aead, enc, label)
  local a = crypto.AEADS[aead]
  local nlen = math.max(a.Nk, a.Nn)
  local secret = crypto.hpke_export(hctx, label, nlen)
  local response_nonce = crypto.rand(nlen)
  local prk = crypto.hkdf_extract(enc .. response_nonce, secret)
  return response_nonce, crypto.hkdf_expand(prk, "key", a.Nk), crypto.hkdf_expand(prk, "nonce", a.Nn)
end

-- RFC 9458 single-shot encapsulation
local function handle_std(body)
  if #body < 7 + crypto.NENC + 16 then return fail(400, "truncated request") end
  local aead = parse_outer(body)
  local enc = body:sub(8, 7 + crypto.NENC)
  local info = "message/bhttp request\0" .. body:sub(1, 7)
  local pt, hctx, err = crypto.hpke_open({ kem_id = KEM, kdf_id = KDF, aead_id = aead },
                                         cfg.priv, enc, info, "", body:sub(8 + crypto.NENC))
  if not pt then return fail(400, err) end

  local status, fields, rbody = serve_inner(pt)
  local response = bhttp.encode_response(status, fields, rbody)

  local response_nonce, key, nonce = response_keys(hctx, aead, enc, "message/bhttp response")
  local ct2, serr = crypto.aead_seal(aead, key, nonce, "", response)
  if not ct2 then return fail_inner(500, "seal failed: " .. tostring(serr)) end

  ngx.header.content_type = "message/ohttp-res"
  ngx.print(response_nonce .. ct2)
end

local RES_CHUNK = 16384 -- response plaintext bytes sealed per chunked-OHTTP chunk

-- Chunked OHTTP (draft-ietf-ohai-chunked-ohttp): same header, then a series of
-- varint-length AEAD chunks. A zero length marks the final chunk, which runs
-- to the end of the message and is sealed with AAD "final" so truncation of
-- the stream is detectable. The HPKE context sequence number advances with
-- each open/seal, so chunks decrypt strictly in order.
local function handle_chunked(body)
  if #body < 7 + crypto.NENC + 1 + 16 then return fail(400, "truncated request") end
  local aead = parse_outer(body)
  local enc = body:sub(8, 7 + crypto.NENC)
  local info = "message/bhttp chunked request\0" .. body:sub(1, 7)
  local hctx, err = crypto.hpke_setup_recv({ kem_id = KEM, kdf_id = KDF, aead_id = aead },
                                           cfg.priv, cfg.pub, enc, info)
  if not hctx then return fail(400, err) end

  local parts, pos = {}, 8 + crypto.NENC
  while true do
    local len, p = bhttp.dec_varint(body, pos)
    if not len then return fail(400, "truncated chunk header") end
    local ct, aad
    if len == 0 then                                  -- final chunk indicator
      ct, aad = body:sub(p), "final"
      if #ct < 16 then return fail(400, "truncated final chunk") end
    else
      if p + len - 1 > #body then return fail(400, "truncated chunk") end
      ct, aad, pos = body:sub(p, p + len - 1), "", p + len
    end
    local pt, oerr = crypto.hpke_chunk_open(hctx, aad, ct)
    if not pt then return fail(400, oerr) end
    parts[#parts + 1] = pt
    if aad == "final" then break end
  end

  local status, fields, rbody = serve_inner(table.concat(parts))
  local response = bhttp.encode_response_indet(status, fields, rbody)

  local response_nonce, key, nonce = response_keys(hctx, aead, enc, "message/bhttp chunked response")
  local out, ctr, off = { response_nonce }, 0, 1
  while #response - off + 1 > RES_CHUNK do
    local c, serr = crypto.aead_seal(aead, key, crypto.nonce_xor(nonce, ctr), "",
                                     response:sub(off, off + RES_CHUNK - 1))
    if not c then return fail_inner(500, "seal failed: " .. tostring(serr)) end
    out[#out + 1] = bhttp.enc_varint(#c) .. c
    ctr, off = ctr + 1, off + RES_CHUNK
  end
  local fin, serr = crypto.aead_seal(aead, key, crypto.nonce_xor(nonce, ctr), "final",
                                     response:sub(off))
  if not fin then return fail_inner(500, "seal failed: " .. tostring(serr)) end
  out[#out + 1] = bhttp.enc_varint(0) .. fin

  ngx.header.content_type = "message/ohttp-chunked-res"
  ngx.print(table.concat(out))
end

-- POST /gateway. Dispatches on media type between the RFC 9458 and chunked paths.
function _M.handle()
  if ngx.req.get_method() ~= "POST" then return fail(405, "POST required") end
  local ctype = ngx.req.get_headers()["content-type"]
  if ctype ~= "message/ohttp-req" and ctype ~= "message/ohttp-chunked-req" then
    return fail(400, "expected message/ohttp-req or message/ohttp-chunked-req")
  end

  ngx.req.read_body()
  local body = ngx.req.get_body_data()
  if not body then
    local fn = ngx.req.get_body_file()
    if fn then local f = io.open(fn, "rb"); body = f:read("*a"); f:close() end
  end
  if not body then return fail(400, "truncated request") end

  if ctype == "message/ohttp-req" then return handle_std(body) end
  return handle_chunked(body)
end

return _M
