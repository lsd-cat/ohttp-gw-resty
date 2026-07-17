-- ohttp.bhttp: minimal Binary HTTP (RFC 9292), known-length and
-- indeterminate-length framing.

local _M = {}
local floor, char, byte = math.floor, string.char, string.byte

-- QUIC-style variable-length integers (RFC 9000 §16)
local function dec_varint(s, pos)
  local b = byte(s, pos)
  if not b then return nil end
  local len = 2 ^ floor(b / 64)
  if pos + len - 1 > #s then return nil end
  local v = b % 64
  for i = 1, len - 1 do v = v * 256 + byte(s, pos + i) end
  return v, pos + len
end

local function enc_varint(v)
  if v < 64 then return char(v) end
  if v < 16384 then return char(64 + floor(v / 256), v % 256) end
  if v < 2 ^ 30 then
    return char(128 + floor(v / 2 ^ 24), floor(v / 65536) % 256, floor(v / 256) % 256, v % 256)
  end
  local hi = floor(v / 2 ^ 32)
  return char(192 + floor(hi / 2 ^ 24), floor(hi / 65536) % 256, floor(hi / 256) % 256, hi % 256,
              floor(v / 2 ^ 24) % 256, floor(v / 65536) % 256, floor(v / 256) % 256, v % 256)
end

local function dec_str(s, pos)
  local len, p = dec_varint(s, pos)
  if not len or p + len - 1 > #s then return nil end
  return s:sub(p, p + len - 1), p + len
end

local function enc_str(s) return enc_varint(#s) .. s end

local function dec_fields(s, pos)
  -- RFC 9292 allows truncation: missing trailing sections mean "empty"
  if pos > #s then return {}, pos end
  local len, p = dec_varint(s, pos)
  if not len then return {}, pos end
  local fin, fields = p + len, {}
  while p < fin do
    local name, value
    name, p = dec_str(s, p); if not name then return nil end
    value, p = dec_str(s, p); if not value then return nil end
    fields[#fields + 1] = { name, value }
  end
  return fields, fin
end

-- Indeterminate-length field section (RFC 9292 §3.6): field lines up to a zero
-- varint terminator (a name length can never be 0). Absent section = empty.
local function dec_fields_indet(s, pos)
  if pos > #s then return {}, pos end
  local fields = {}
  while true do
    local len, p = dec_varint(s, pos)
    if not len then return nil end
    if len == 0 then return fields, p end
    if p + len - 1 > #s then return nil end
    local name, value = s:sub(p, p + len - 1)
    value, pos = dec_str(s, p + len)
    if not value then return nil end
    fields[#fields + 1] = { name, value }
  end
end

-- Indeterminate-length content (§3.5): non-empty chunks up to a zero terminator.
local function dec_content_indet(s, pos)
  if pos > #s then return "", pos end
  local parts = {}
  while true do
    local len, p = dec_varint(s, pos)
    if not len then return nil end
    if len == 0 then return table.concat(parts), p end
    if p + len - 1 > #s then return nil end
    parts[#parts + 1] = s:sub(p, p + len - 1)
    pos = p + len
  end
end

local function enc_fields(fields)
  local t = {}
  for _, f in ipairs(fields) do
    t[#t + 1] = enc_str(f[1]:lower()) .. enc_str(f[2])
  end
  local s = table.concat(t)
  return enc_varint(#s) .. s
end

-- Decode a known-length (framing 0) or indeterminate-length (framing 2) request.
-- Returns {method, scheme, authority, path, fields, body} or nil, err.
function _M.decode_request(s)
  local fr, p = dec_varint(s, 1)
  if fr ~= 0 and fr ~= 2 then return nil, "unsupported bhttp request framing" end
  local method, scheme, authority, path
  method, p = dec_str(s, p);    if not method then return nil, "bad method" end
  scheme, p = dec_str(s, p);    if not scheme then return nil, "bad scheme" end
  authority, p = dec_str(s, p); if not authority then return nil, "bad authority" end
  path, p = dec_str(s, p);      if not path then return nil, "bad path" end
  local fields, body
  if fr == 0 then
    fields, p = dec_fields(s, p)
    if not fields then return nil, "bad field section" end
    body = ""
    if p <= #s then
      body, p = dec_str(s, p)
      if not body then return nil, "bad content" end
    end
  else
    fields, p = dec_fields_indet(s, p)
    if not fields then return nil, "bad field section" end
    body, p = dec_content_indet(s, p)
    if not body then return nil, "bad content" end
  end
  -- ignore optional trailers and padding
  return { method = method, scheme = scheme, authority = authority,
           path = path, fields = fields, body = body }
end

function _M.encode_request(r)
  return enc_varint(0) .. enc_str(r.method) .. enc_str(r.scheme)
      .. enc_str(r.authority) .. enc_str(r.path)
      .. enc_fields(r.fields or {}) .. enc_str(r.body or "") .. enc_varint(0)
end

-- Encode a known-length final response (informational responses not emitted).
function _M.encode_response(status, fields, body)
  return enc_varint(1) .. enc_varint(status)
      .. enc_fields(fields or {}) .. enc_str(body or "") .. enc_varint(0)
end

-- Decode a known-length (framing 1) or indeterminate-length (framing 3) response.
function _M.decode_response(s)
  local fr, p = dec_varint(s, 1)
  if fr ~= 1 and fr ~= 3 then return nil, "unsupported bhttp response framing" end
  local df = fr == 1 and dec_fields or dec_fields_indet
  local status
  status, p = dec_varint(s, p)
  while status and status >= 100 and status < 200 do -- skip informational responses
    local f; f, p = df(s, p); if not f then return nil, "bad 1xx fields" end
    status, p = dec_varint(s, p)
  end
  if not status then return nil, "bad status" end
  local fields; fields, p = df(s, p)
  if not fields then return nil, "bad field section" end
  local body = ""
  if fr == 1 then
    if p <= #s then body = dec_str(s, p) or "" end
  else
    body = dec_content_indet(s, p) or ""
  end
  return { status = status, fields = fields, body = body }
end

-- Indeterminate-length encoders: chunked OHTTP pairs naturally with this
-- framing since the total message length need not be known up front. Content
-- goes out as a single chunk here (chunked-OHTTP chunk boundaries are
-- independent of bhttp chunk boundaries).
local function enc_fields_indet(fields)
  local t = {}
  for _, f in ipairs(fields or {}) do t[#t + 1] = enc_str(f[1]:lower()) .. enc_str(f[2]) end
  return table.concat(t) .. enc_varint(0)
end

local function enc_content_indet(body)
  if not body or #body == 0 then return enc_varint(0) end
  return enc_varint(#body) .. body .. enc_varint(0)
end

function _M.encode_request_indet(r)
  return enc_varint(2) .. enc_str(r.method) .. enc_str(r.scheme)
      .. enc_str(r.authority) .. enc_str(r.path)
      .. enc_fields_indet(r.fields) .. enc_content_indet(r.body) .. enc_varint(0)
end

function _M.encode_response_indet(status, fields, body)
  return enc_varint(3) .. enc_varint(status)
      .. enc_fields_indet(fields) .. enc_content_indet(body) .. enc_varint(0)
end

-- Response head for streamed (indeterminate-length) responses: everything up
-- to the content section. The caller then emits content chunks
-- (enc_varint(len)..bytes) as they arrive and closes with RESPONSE_END.
function _M.encode_response_head_indet(status, fields)
  return enc_varint(3) .. enc_varint(status) .. enc_fields_indet(fields)
end

-- content terminator + empty trailer section
_M.RESPONSE_END = enc_varint(0) .. enc_varint(0)

-- Streaming request parser. next_piece() returns successive plaintext
-- fragments (nil at end of stream); on_body(bytes) is called with body
-- content as it is uncovered. Only the head (control data + field section)
-- is ever buffered, capped at head_max. Returns
-- {framing, method, scheme, authority, path, fields, body_len} or nil, err.
function _M.parse_request_stream(next_piece, on_body, head_max)
  head_max = head_max or 65536
  local buf, pos, eof, head_used = "", 1, false, 0

  local function need(n)
    while #buf - pos + 1 < n and not eof do
      local piece = next_piece()
      if not piece then eof = true; break end
      if pos > 1 then buf = buf:sub(pos); pos = 1 end
      buf = buf .. piece
    end
    return #buf - pos + 1 >= n
  end
  local function rd_varint()
    if not need(1) then return nil end
    local len = 2 ^ floor(byte(buf, pos) / 64)
    if not need(len) then return nil end
    local v = byte(buf, pos) % 64
    for i = 1, len - 1 do v = v * 256 + byte(buf, pos + i) end
    pos = pos + len; head_used = head_used + len
    return v
  end
  local function rd_str()
    local n = rd_varint()
    if not n or head_used + n > head_max or not need(n) then return nil end
    local s = buf:sub(pos, pos + n - 1)
    pos = pos + n; head_used = head_used + n
    return s
  end
  local function stream_content(n)
    while n > 0 do
      if pos > #buf and not need(1) then return nil end
      local take = #buf - pos + 1
      if take > n then take = n end
      on_body(buf:sub(pos, pos + take - 1))
      pos = pos + take; n = n - take
      if pos > #buf then buf, pos = "", 1 end
    end
    return true
  end

  local fr = rd_varint()
  if fr ~= 0 and fr ~= 2 then return nil, "unsupported bhttp request framing" end
  local method = rd_str();    if not method then return nil, "bad method" end
  local scheme = rd_str();    if not scheme then return nil, "bad scheme" end
  local authority = rd_str(); if not authority then return nil, "bad authority" end
  local path = rd_str();      if not path then return nil, "bad path" end

  local fields, body_len = {}, 0
  if fr == 0 then
    local sect = rd_str()
    if not sect then return nil, "bad field section" end
    local p = 1
    while p <= #sect do
      local name, value
      name, p = dec_str(sect, p);  if not name then return nil, "bad field section" end
      value, p = dec_str(sect, p); if not value then return nil, "bad field section" end
      fields[#fields + 1] = { name, value }
    end
    body_len = rd_varint()
    if body_len == nil then body_len = 0                -- truncated: empty body
    elseif not stream_content(body_len) then return nil, "bad content" end
  else
    while true do
      local n = rd_varint()
      if not n then return nil, "bad field section" end
      if n == 0 then break end
      if head_used + n > head_max or not need(n) then return nil, "bad field section" end
      local name = buf:sub(pos, pos + n - 1)
      pos = pos + n; head_used = head_used + n
      local value = rd_str()
      if not value then return nil, "bad field section" end
      fields[#fields + 1] = { name, value }
    end
    if need(1) then                                     -- absent content = empty
      while true do
        local n = rd_varint()
        if not n then return nil, "bad content" end
        if n == 0 then break end
        if not stream_content(n) then return nil, "bad content" end
        body_len = body_len + n
      end
    end
  end
  -- ignore optional trailers and padding
  return { framing = fr, method = method, scheme = scheme, authority = authority,
           path = path, fields = fields, body_len = body_len }
end

-- exported for the chunked-OHTTP framing in gateway/clients
_M.enc_varint, _M.dec_varint = enc_varint, dec_varint

return _M
