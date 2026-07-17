-- ohttp.upstream: minimal HTTP/1.1 cosocket client for the gateway's pinned
-- upstream. Supports streaming request bodies (iterator + Content-Length) and
-- streaming response bodies (Content-Length, chunked, or close-delimited),
-- so neither direction is ever held in memory whole. Deliberately small:
-- one pinned origin, no redirects, no compression, no expect/continue.

local _M = {}

-- cfg = { host, port, ssl, ssl_name, ssl_verify, connect_ms, send_ms, read_ms,
--         keepalive_ms, pool_size }  (parse_url fills the first four)
function _M.parse_url(url)
  local scheme, host, port, rest = url:match("^(https?)://([^/:]+):?(%d*)(/?.*)$")
  if not scheme then return nil, "bad upstream url: " .. url end
  if rest ~= "" and rest ~= "/" then return nil, "upstream url must not carry a path" end
  return { host = host, port = tonumber(port) or (scheme == "https" and 443 or 80),
           ssl = scheme == "https", ssl_name = host }
end

local function recv_headers(sock)
  local headers = {}
  while true do
    local line, err = sock:receive("*l")
    if not line then return nil, "upstream header read: " .. tostring(err) end
    if line == "" then return headers end
    local k, v = line:match("^([^:%s]+):%s*(.-)%s*$")
    if k then headers[#headers + 1] = { k, v } end
  end
end

local function header_get(headers, name)
  for _, h in ipairs(headers) do
    if h[1]:lower() == name then return h[2] end
  end
end

-- Returns a reader(max) -> piece|nil, err  that yields the response body in
-- pieces of at most max bytes; nil,nil at clean end; nil,err on failure.
local function body_reader(sock, headers, method, status)
  if method == "HEAD" or status == 204 or status == 304 then
    return function() return nil end
  end
  local te = header_get(headers, "transfer-encoding")
  if te and te:lower():find("chunked", 1, true) then
    local remain, done = 0, false
    return function(max)
      if done then return nil end
      if remain == 0 then
        local line, err = sock:receive("*l")
        if not line then return nil, "chunk size read: " .. tostring(err) end
        local n = tonumber(line:match("^%x+"), 16)
        if not n then return nil, "bad chunk size" end
        if n == 0 then
          repeat line = sock:receive("*l") until not line or line == "" -- trailers
          done = true
          return nil
        end
        remain = n
      end
      local take = remain < max and remain or max
      local piece, err = sock:receive(take)
      if not piece then return nil, "chunk read: " .. tostring(err) end
      remain = remain - take
      if remain == 0 then
        local crlf = sock:receive(2)
        if crlf ~= "\r\n" then return nil, "bad chunk framing" end
      end
      return piece
    end
  end
  local cl = tonumber(header_get(headers, "content-length") or "")
  if cl then
    local remain = cl
    return function(max)
      if remain == 0 then return nil end
      local take = remain < max and remain or max
      local piece, err = sock:receive(take)
      if not piece then return nil, "body read: " .. tostring(err) end
      remain = remain - take
      return piece
    end
  end
  -- no framing: body runs to connection close
  return function(max)
    local piece, err, partial = sock:receive(max)
    if piece then return piece end
    if err == "closed" then return partial ~= "" and partial or nil end
    return nil, "body read: " .. tostring(err)
  end, true -- close-delimited: connection is not reusable
end

-- req = { method, path, headers = {{k,v},...}, body = string or nil,
--         body_len = number, body_iter = function() -> piece|nil }
-- Returns { status, headers, read(max), keepalive() } or nil, err.
function _M.request(cfg, req)
  local sock = ngx.socket.tcp()
  sock:settimeouts(cfg.connect_ms or 5000, cfg.send_ms or 60000, cfg.read_ms or 300000)
  local ok, err = sock:connect(cfg.host, cfg.port)
  if not ok then return nil, "upstream connect: " .. tostring(err) end
  if cfg.ssl then
    local sess, serr = sock:sslhandshake(false, cfg.ssl_name or cfg.host,
                                         cfg.ssl_verify ~= false)
    if not sess then sock:close(); return nil, "upstream tls: " .. tostring(serr) end
  end

  local t = { req.method, " ", req.path, " HTTP/1.1\r\n" }
  for _, h in ipairs(req.headers) do
    t[#t + 1] = h[1] .. ": " .. h[2] .. "\r\n"
  end
  t[#t + 1] = "Content-Length: " .. (req.body_len or (req.body and #req.body) or 0) .. "\r\n"
  t[#t + 1] = "Connection: keep-alive\r\n\r\n"
  if req.body then t[#t + 1] = req.body end
  local _, werr = sock:send(t)
  if werr then sock:close(); return nil, "upstream send: " .. werr end
  if req.body_iter then
    for piece in req.body_iter do
      local _, perr = sock:send(piece)
      if perr then sock:close(); return nil, "upstream send: " .. perr end
    end
  end

  local status
  repeat -- skip informational responses
    local line, rerr = sock:receive("*l")
    if not line then sock:close(); return nil, "upstream status read: " .. tostring(rerr) end
    status = tonumber(line:match("^HTTP/1%.%d (%d%d%d)"))
    if not status then sock:close(); return nil, "bad upstream status line" end
    local headers, herr = recv_headers(sock)
    if not headers then sock:close(); return nil, herr end
    if status >= 200 then
      local read, close_delimited = body_reader(sock, headers, req.method, status)
      return {
        status = status, headers = headers, read = read,
        -- call after draining the body to return the connection to the pool
        keepalive = function()
          if close_delimited then sock:close(); return end
          sock:setkeepalive(cfg.keepalive_ms or 60000, cfg.pool_size or 8)
        end,
        close = function() sock:close() end,
      }
    end
  until false
end

return _M
