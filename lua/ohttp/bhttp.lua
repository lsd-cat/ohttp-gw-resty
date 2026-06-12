-- ohttp.bhttp: minimal Binary HTTP (RFC 9292), known-length framing only.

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

local function enc_fields(fields)
  local t = {}
  for _, f in ipairs(fields) do
    t[#t + 1] = enc_str(f[1]:lower()) .. enc_str(f[2])
  end
  local s = table.concat(t)
  return enc_varint(#s) .. s
end

-- Decode a known-length request. Returns {method, scheme, authority, path, fields, body} or nil, err.
function _M.decode_request(s)
  local fr, p = dec_varint(s, 1)
  if fr ~= 0 then return nil, "only known-length bhttp requests supported" end
  local method, scheme, authority, path
  method, p = dec_str(s, p);    if not method then return nil, "bad method" end
  scheme, p = dec_str(s, p);    if not scheme then return nil, "bad scheme" end
  authority, p = dec_str(s, p); if not authority then return nil, "bad authority" end
  path, p = dec_str(s, p);      if not path then return nil, "bad path" end
  local fields; fields, p = dec_fields(s, p)
  if not fields then return nil, "bad field section" end
  local body = ""
  if p <= #s then
    body, p = dec_str(s, p)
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

function _M.decode_response(s)
  local fr, p = dec_varint(s, 1)
  if fr ~= 1 then return nil, "only known-length bhttp responses supported" end
  local status
  status, p = dec_varint(s, p)
  while status and status >= 100 and status < 200 do -- skip informational responses
    local f; f, p = dec_fields(s, p); if not f then return nil, "bad 1xx fields" end
    status, p = dec_varint(s, p)
  end
  if not status then return nil, "bad status" end
  local fields; fields, p = dec_fields(s, p)
  if not fields then return nil, "bad field section" end
  local body = ""
  if p <= #s then body = dec_str(s, p) or "" end
  return { status = status, fields = fields, body = body }
end

return _M
