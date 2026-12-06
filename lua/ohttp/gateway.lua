-- Oblivious HTTP gateway for lua-nginx-module: RFC 9458 plus chunked OHTTP
-- (draft-ietf-ohai-chunked-ohttp). HPKE base mode, DHKEM(X25519,HKDF-SHA256)
-- and optionally the post-quantum MLKEM768-X25519 (X-Wing), HKDF-SHA256,
-- AES-128-GCM + ChaCha20-Poly1305.

local crypto   = require "ohttp.crypto"
local bhttp    = require "ohttp.bhttp"
local upstream = require "ohttp.upstream"

local _M = {}
local KEM, KDF = crypto.KEM_X25519_SHA256, crypto.KDF_HKDF_SHA256
local AEAD_IDS = { crypto.AEAD_AES128GCM, crypto.AEAD_CHACHA20POLY1305 }

local function u16(v) return string.char(math.floor(v / 256), v % 256) end

-- Call from init_by_lua_block. Two dispatch modes:
--   init(path, key_id)                      -- subrequest mode: inner requests go
--                                              through ngx.location.capture (buffered)
--   init(path, key_id, {upstream = "http://127.0.0.1:9090", ...})
--                                           -- pinned-upstream mode: cosocket client;
--                                              chunked OHTTP streams both directions
-- opts: upstream, ssl_name, ssl_verify, connect_ms, send_ms, read_ms,
--       buffered_max (cap for anything that must be held whole; default 16 MiB),
--       head_max (inner request head cap; default 64 KiB),
--       name (register under a name; handle/keys take the same name, so one
--             nginx can run several differently-configured gateways),
--       xwing_key (hex file with a 32-byte seed: also serve a post-quantum
--             X-Wing key, listed first so clients that can use it do),
--       xwing_key_id (default key_id + 1)
local registry = {}

local function read_hex(path)
  local f = assert(io.open(path, "r"), "cannot open key file " .. path)
  local hex = f:read("*a"):gsub("%s", ""); f:close()
  return (hex:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end))
end

function _M.init(key_hex_path, key_id, opts)
  opts = opts or {}
  key_id = key_id or 1
  local cfg = { keys = {} }
  local syms = {}
  for _, aead in ipairs(AEAD_IDS) do syms[#syms + 1] = u16(KDF) .. u16(aead) end
  local sym = table.concat(syms)
  local entries = {}
  local function add(id, kem, priv, pub)
    cfg.keys[id] = { kem = kem, priv = priv, pub = pub }
    local kc = string.char(id) .. u16(kem) .. pub .. u16(#sym) .. sym
    entries[#entries + 1] = u16(#kc) .. kc
  end
  if opts.xwing_key then
    add(opts.xwing_key_id or key_id + 1, crypto.KEM_MLKEM768_X25519, crypto.load_xwing_priv(read_hex(opts.xwing_key)))
  end
  add(key_id, KEM, crypto.load_x25519_priv(read_hex(key_hex_path)))
  cfg.keys_body = table.concat(entries) -- RFC 9458 list format

  cfg.buf_max = opts.buffered_max or 16 * 1024 * 1024
  cfg.head_max = opts.head_max or 65536
  if opts.upstream then
    local up, err = upstream.parse_url(opts.upstream)
    assert(up, err)
    up.ssl_name = opts.ssl_name or up.ssl_name
    up.ssl_verify = opts.ssl_verify
    up.connect_ms, up.send_ms, up.read_ms = opts.connect_ms, opts.send_ms, opts.read_ms
    cfg.up = up
  end
  registry[opts.name or "default"] = cfg
  return cfg
end

local function get_cfg(name)
  local cfg = registry[name or "default"]
  if not cfg then error("ohttp gateway '" .. (name or "default") .. "' not initialized") end
  return cfg
end

-- GET /ohttp-keys (RFC 9540)
function _M.keys(name)
  local cfg = get_cfg(name)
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

-- shared inner-request validation (head = {method, path, authority, ...})
local function validate_head(head)
  if not METHODS[head.method] then return fail_inner(400, "unsupported method") end
  if not valid_path(head.path) then return fail_inner(400, "malformed inner path") end
  if not clean(head.authority) then return fail_inner(400, "malformed inner authority") end
  if head.path:match("^([^?]*)") == ngx.var.uri then
    return fail_inner(400, "inner request loops to gateway")
  end
end

-- validate the 7-byte encapsulation header (key_id|kem|kdf|aead): returns the
-- key it names and the aead id
local function parse_outer(cfg, hdr)
  local b = { hdr:byte(1, 7) }
  if #b < 7 then return fail(400, "truncated request") end
  local key = cfg.keys[b[1]]
  if not key then return fail(400, "unknown key id") end
  local kem, kdf, aead = b[2] * 256 + b[3], b[4] * 256 + b[5], b[6] * 256 + b[7]
  if kem ~= key.kem or kdf ~= KDF or not crypto.AEADS[aead] then return fail(400, "unsupported hpke suite") end
  return key, aead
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

----------------------------------------------------------------------------
-- encapsulated-body access: byte reader over the in-memory body or the file
-- nginx spooled it to, so large bodies never have to be loaded whole
----------------------------------------------------------------------------

-- returns read(n), reset(), close()  (nil if the file cannot be opened)
local function encap_reader(body, fn)
  if body then
    local pos = 1
    return function(n)
        if pos > #body then return nil end
        local s = body:sub(pos, pos + n - 1); pos = pos + #s; return s
      end,
      function() pos = 1 end,
      function() end
  end
  local f = io.open(fn, "rb")
  if not f then return nil end
  return function(n) return f:read(n) end,
         function() f:seek("set", 0) end,
         function() f:close() end
end

local function read_exact(read, n)
  local s = read(n)
  if not s then return nil end
  while #s < n do
    local more = read(n - #s)
    if not more then return nil end
    s = s .. more
  end
  return s
end

-- the header and the encapsulated key, whose size follows the header's KEM
local function read_outer(cfg, read)
  local hdr = read_exact(read, 7)
  if not hdr then return nil end
  local key, aead = parse_outer(cfg, hdr)
  local enc = read_exact(read, crypto.KEMS[key.kem].Nenc)
  if not enc then return nil end
  return key, aead, hdr, enc
end

----------------------------------------------------------------------------
-- chunked OHTTP framing (draft-ietf-ohai-chunked-ohttp): varint-length AEAD
-- chunks; a zero length marks the final chunk, which runs to end of stream
-- and is bound with AAD "final" so truncation is detectable
----------------------------------------------------------------------------

-- receivers MAY reject chunks above the 16 KiB floor; we allow up to 1 MiB
local MAX_CHUNK = 1024 * 1024 + 16
local RES_CHUNK = 16384 -- response plaintext bytes sealed per chunk (the floor)

-- iter() -> pt, is_final | nil, err | nil (finished)
local function chunk_iter(read, hctx)
  local finished = false
  return function()
    if finished then return nil end
    local b1 = read(1)
    if not b1 or #b1 < 1 then return nil, "truncated chunk header" end
    local blen = 2 ^ math.floor(b1:byte() / 64)
    local len = b1:byte() % 64
    if blen > 1 then
      local rest = read_exact(read, blen - 1)
      if not rest then return nil, "truncated chunk header" end
      for i = 1, #rest do len = len * 256 + rest:byte(i) end
    end
    local ct, aad
    if len == 0 then                                    -- final chunk indicator
      local parts, total = {}, 0
      while true do
        local piece = read(65536)
        if not piece then break end
        total = total + #piece
        if total > MAX_CHUNK then return nil, "final chunk too large" end
        parts[#parts + 1] = piece
      end
      ct, aad, finished = table.concat(parts), "final", true
      if #ct < 16 then return nil, "truncated final chunk" end
    else
      if len > MAX_CHUNK then return nil, "chunk too large" end
      ct = read_exact(read, len)
      if not ct then return nil, "truncated chunk" end
      aad = ""
    end
    local pt, err = crypto.hpke_chunk_open(hctx, aad, ct)
    if not pt then return nil, err end
    return pt, aad == "final"
  end
end

----------------------------------------------------------------------------
-- inner-request dispatch: subrequest mode (ngx.location.capture, buffered)
-- or pinned-upstream mode (cosocket client, streamed for chunked OHTTP)
----------------------------------------------------------------------------

-- Subrequest mode. The destination is fixed by nginx config (a pinned
-- proxy_pass or a local handler), never derived from the message -- so there
-- is no SSRF surface. Returns inner status, response fields, response body.
local function dispatch_capture(req)
  validate_head(req)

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
  local res = ngx.location.capture(path, {
    method = METHODS[req.method],
    body = #req.body > 0 and req.body or nil,
    always_forward_body = false,
    args = #query > 0 and query or nil,
  })
  -- HEAD has no body by definition, so its truncation is expected. Otherwise a
  -- truncated success is a real read failure; a truncated error (404, dead
  -- upstream) passes its status through with an empty body.
  if res.truncated and req.method ~= "HEAD" then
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

-- header lists for pinned-upstream mode
local function upstream_headers(head)
  local t = { { "Host", head.authority } }
  for _, f in ipairs(head.fields) do
    if not SKIP[f[1]:lower()] then t[#t + 1] = { f[1], f[2] } end
  end
  return t
end

local function response_fields(headers)
  local t = {}
  for _, h in ipairs(headers) do
    if not SKIP[h[1]:lower()] then t[#t + 1] = { h[1], h[2] } end
  end
  return t
end

-- pinned-upstream mode, buffered (for the single-shot RFC 9458 path, whose
-- response must be sealed as one message and so cannot stream)
local function dispatch_upstream(cfg, req)
  validate_head(req)
  local res, err = upstream.request(cfg.up, {
    method = req.method, path = req.path,
    headers = upstream_headers(req), body = req.body,
  })
  if not res then -- sealed 502, like capture mode: the relay learns nothing
    ngx.log(ngx.WARN, "ohttp: ", err)
    return 502, {}, ""
  end
  local parts, total = {}, 0
  while true do
    local piece, rerr = res.read(65536)
    if rerr then res.close(); return fail_inner(502, rerr) end
    if not piece then break end
    total = total + #piece
    if total > cfg.buf_max then
      res.close(); return fail_inner(502, "response too large for message/ohttp-res")
    end
    parts[#parts + 1] = piece
  end
  res.keepalive()
  return res.status, response_fields(res.headers), table.concat(parts)
end

----------------------------------------------------------------------------
-- request handlers
----------------------------------------------------------------------------

-- RFC 9458 single-shot encapsulation: the whole message is one AEAD seal, so
-- both directions are necessarily buffered (bounded by buffered_max)
local function handle_std(cfg, read, close)
  local key, aead, hdr, enc = read_outer(cfg, read)
  if not key then close(); return fail(400, "truncated request") end
  local parts, total = {}, 0
  while true do
    local piece = read(65536)
    if not piece then break end
    total = total + #piece
    if total > cfg.buf_max then close(); return fail(413, "request too large for message/ohttp-req") end
    parts[#parts + 1] = piece
  end
  close()
  local ct = table.concat(parts)
  if #ct < 16 then return fail(400, "truncated request") end

  local info = "message/bhttp request\0" .. hdr
  local pt, hctx, err = crypto.hpke_open({ kem_id = key.kem, kdf_id = KDF, aead_id = aead },
                                         key.priv, enc, info, "", ct)
  if not pt then return fail(400, err) end

  local req, derr = bhttp.decode_request(pt)
  if not req then return fail_inner(400, derr) end
  local status, fields, rbody
  if cfg.up then status, fields, rbody = dispatch_upstream(cfg, req)
  else status, fields, rbody = dispatch_capture(req) end
  local response = bhttp.encode_response(status, fields, rbody)

  local response_nonce, key, nonce = response_keys(hctx, aead, enc, "message/bhttp response")
  local ct2, serr = crypto.aead_seal(aead, key, nonce, "", response)
  if not ct2 then return fail_inner(500, "seal failed: " .. tostring(serr)) end

  ngx.header.content_type = "message/ohttp-res"
  ngx.print(response_nonce .. ct2)
end

-- read + validate the chunked header, set up the HPKE receive context
local function chunked_setup(cfg, read)
  local key, aead, hdr, enc = read_outer(cfg, read)
  if not key then return fail(400, "truncated request") end
  local info = "message/bhttp chunked request\0" .. hdr
  local hctx, err = crypto.hpke_setup_recv({ kem_id = key.kem, kdf_id = KDF, aead_id = aead },
                                           key.priv, key.pub, enc, info)
  if not hctx then return fail(400, err) end
  return hctx, enc, aead, info, key
end

-- Chunked OHTTP in subrequest mode: bounded buffering (capture cannot stream),
-- but the ciphertext is consumed straight from nginx's body file.
local function handle_chunked_capture(cfg, read, close)
  local hctx, enc, aead = chunked_setup(cfg, read)
  local it = chunk_iter(read, hctx)
  local parts, total = {}, 0
  while true do
    local pt, fin = it()
    if pt == nil then
      close()
      return fail(400, fin or "truncated chunked request") -- fin holds the error here
    end
    total = total + #pt
    if total > cfg.buf_max then close(); return fail(413, "request too large for buffered dispatch") end
    parts[#parts + 1] = pt
    if fin == true then break end
  end
  close()

  local req, derr = bhttp.decode_request(table.concat(parts))
  if not req then return fail_inner(400, derr) end
  local status, fields, rbody
  if cfg.up then status, fields, rbody = dispatch_upstream(cfg, req)
  else status, fields, rbody = dispatch_capture(req) end
  local response = bhttp.encode_response_indet(status, fields, rbody)

  local response_nonce, key, nonce = response_keys(hctx, aead, enc, "message/bhttp chunked response")
  local out, ctr, off = { response_nonce }, 0, 1
  while #response - off + 1 > RES_CHUNK do
    local c = crypto.aead_seal(aead, key, crypto.nonce_xor(nonce, ctr), "",
                               response:sub(off, off + RES_CHUNK - 1))
    if not c then return fail_inner(500, "seal failed") end
    out[#out + 1] = bhttp.enc_varint(#c) .. c
    ctr, off = ctr + 1, off + RES_CHUNK
  end
  local fin = crypto.aead_seal(aead, key, crypto.nonce_xor(nonce, ctr), "final",
                               response:sub(off))
  if not fin then return fail_inner(500, "seal failed") end
  out[#out + 1] = bhttp.enc_varint(0) .. fin

  ngx.header.content_type = "message/ohttp-chunked-res"
  ngx.print(table.concat(out))
end

-- Chunked OHTTP in pinned-upstream mode: streamed both ways, O(chunk) memory,
-- no size cap. The encapsulated body is fully received by nginx before the
-- content phase runs, so pass 1 verifies every chunk (including the "final"
-- AAD sentinel) before anything is dispatched; pass 2 re-decrypts and streams
-- the inner body to the upstream. Truncated or forged streams never reach it.
local function handle_chunked_stream(cfg, read, reset, close)
  local hctx, enc, aead, info, key = chunked_setup(cfg, read)

  -- pass 1: verify every chunk, parse the head, measure the body
  local it, src_err = chunk_iter(read, hctx), nil
  local function next_piece()
    local pt, e = it()
    if pt == nil and e then src_err = e end
    return pt
  end
  local body_len = 0
  local head, perr = bhttp.parse_request_stream(next_piece,
                       function(s) body_len = body_len + #s end, cfg.head_max)
  if src_err then close(); return fail(400, src_err) end
  if not head then close(); return fail_inner(400, perr) end
  while true do -- drain padding/trailers so the final chunk is always verified
    local pt, e = it()
    if pt == nil then
      if e then close(); return fail(400, e) end
      break
    end
  end
  validate_head(head)

  -- pass 2: re-decrypt, streaming the inner body straight to the upstream
  reset()
  local hctx2 = crypto.hpke_setup_recv({ kem_id = key.kem, kdf_id = KDF, aead_id = aead },
                                       key.priv, key.pub, enc, info)
  if not hctx2 then close(); return fail_inner(500, "rekey failed") end
  read_exact(read, 7 + #enc)
  local it2 = chunk_iter(read, hctx2)
  local gen = coroutine.wrap(function()
    bhttp.parse_request_stream(function() return (it2()) end, coroutine.yield, cfg.head_max)
  end)

  local res, uerr = upstream.request(cfg.up, {
    method = head.method, path = head.path,
    headers = upstream_headers(head), body_len = body_len, body_iter = gen,
  })
  close()
  if not res then -- sealed 502, like capture mode: the relay learns nothing
    ngx.log(ngx.WARN, "ohttp: ", uerr)
    res = { status = 502, headers = {}, read = function() return nil end,
            keepalive = function() end, close = function() end }
  end

  -- stream the response out chunk by chunk as the upstream produces it
  local response_nonce, key, nonce = response_keys(hctx, aead, enc, "message/bhttp chunked response")
  local ctr = 0
  local function seal_out(pt, final)
    local c, serr = crypto.aead_seal(aead, key, crypto.nonce_xor(nonce, ctr),
                                     final and "final" or "", pt)
    if not c then return nil, serr end
    ctr = ctr + 1
    return (final and bhttp.enc_varint(0) or bhttp.enc_varint(#c)) .. c
  end

  ngx.header.content_type = "message/ohttp-chunked-res"
  ngx.header["incremental"] = "?1"
  local head_chunk, serr = seal_out(bhttp.encode_response_head_indet(res.status, response_fields(res.headers)))
  if not head_chunk then res.close(); return fail_inner(500, "seal failed: " .. tostring(serr)) end
  ngx.print(response_nonce .. head_chunk)
  ngx.flush(true)

  while true do
    local piece, rerr = res.read(RES_CHUNK)
    if rerr then
      -- the response head is already on the wire: abort without a final chunk
      -- so the client detects the truncation, exactly as the draft prescribes
      res.close()
      ngx.log(ngx.ERR, "ohttp: upstream died mid-response: ", rerr)
      return ngx.exit(ngx.ERROR)
    end
    if not piece then break end
    local c = seal_out(bhttp.enc_varint(#piece) .. piece)
    if not c then res.close(); return ngx.exit(ngx.ERROR) end
    ngx.print(c)
    ngx.flush(true)
  end
  local fin = seal_out(bhttp.RESPONSE_END, true)
  if not fin then res.close(); return ngx.exit(ngx.ERROR) end
  ngx.print(fin)
  res.keepalive()
end

-- POST /gateway. Dispatches on media type between the RFC 9458 and chunked paths.
function _M.handle(name)
  local cfg = get_cfg(name)
  if ngx.req.get_method() ~= "POST" then return fail(405, "POST required") end
  local ctype = ngx.req.get_headers()["content-type"]
  if ctype ~= "message/ohttp-req" and ctype ~= "message/ohttp-chunked-req" then
    return fail(400, "expected message/ohttp-req or message/ohttp-chunked-req")
  end

  ngx.req.read_body()
  local body, fn = ngx.req.get_body_data(), ngx.req.get_body_file()
  if not body and not fn then return fail(400, "truncated request") end
  local read, reset, close = encap_reader(body, fn)
  if not read then return fail(500, "cannot open request body") end

  if ctype == "message/ohttp-req" then return handle_std(cfg, read, close) end
  if cfg.up then return handle_chunked_stream(cfg, read, reset, close) end
  return handle_chunked_capture(cfg, read, close)
end

return _M
