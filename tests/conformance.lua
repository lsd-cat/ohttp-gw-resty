-- Pre-prod proxy conformance suite. Run against tests/upstream.conf.
--   luajit tests/conformance.lua
-- The same battery runs against both gateway modes: subrequest/capture (8080)
-- and streaming pinned-upstream (8082), plus mode-specific sections.
local here = arg[0]:gsub("[^/]*$", "")
package.path = here .. "../lua/?.lua;" .. package.path
local A = dofile(here .. "harness.lua")
local GW, GW_STREAM = "http://127.0.0.1:8080", "http://127.0.0.1:8082"
local DEAD, DEAD_STREAM = "http://127.0.0.1:8081", "http://127.0.0.1:8083"

local pass, fail = 0, 0
local function check(name, cond, detail)
  if cond then pass = pass + 1; io.write(string.format("ok   %-58s\n", name))
  else fail = fail + 1; io.write(string.format("FAIL %-58s %s\n", name, detail or "")) end
end
local function field(fields, name)
  local out = {}
  for _, f in ipairs(fields or {}) do if f[1]:lower() == name then out[#out+1] = f[2] end end
  return out
end

local function battery(gw, tag)
  local function T(name) return name .. " [" .. tag .. "]" end

  -- methods
  for _, m in ipairs({ "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD" }) do
    local _, _, st, ib, fl = A.send(gw, { method = m, path = "/echo" })
    local recv = field(fl, "x-recv-method")[1]
    check(T("method " .. m), st == 200 and recv == m, "status=" .. tostring(st) .. " recv=" .. tostring(recv))
  end

  -- query string
  do local _, _, _, _, fl = A.send(gw, { method = "GET", path = "/echo?a=1&b=two" })
     check(T("query string forwarded"), field(fl, "x-recv-args")[1] == "a=1&b=two", field(fl,"x-recv-args")[1]) end

  -- request content-type + body echo
  do local _, _, st, ib, fl = A.send(gw, { method = "POST", path = "/echo", body = "payload-123",
       fields = { { "content-type", "application/json" } } })
     check(T("request content-type forwarded"), field(fl, "x-recv-ct")[1] == "application/json")
     check(T("request body echoed"), st == 200 and ib == "payload-123", "body=" .. tostring(ib)) end

  -- binary body round-trip (request)
  do local b = {}; for i = 0, 255 do b[i+1] = string.char(i) end; local bin = table.concat(b)
     local _, _, st, ib = A.send(gw, { method = "POST", path = "/echo", body = bin })
     check(T("binary request body intact (256B)"), st == 200 and ib == bin, "len=" .. #(ib or "")) end

  -- binary response body
  do local _, _, st, ib = A.send(gw, { path = "/binary" })
     local want = {}; for i = 0, 255 do want[i+1] = string.char(i) end
     check(T("binary response body intact (256B)"), st == 200 and ib == table.concat(want), "len=" .. #(ib or "")) end

  -- large bodies
  do local big = string.rep("Z", 200000)
     local _, _, st, ib = A.send(gw, { method = "POST", path = "/echo", body = big })
     check(T("large request body (200KB)"), st == 200 and ib == big, "len=" .. #(ib or "")) end
  do local _, _, st, ib = A.send(gw, { path = "/large/200000" })
     check(T("large response body (200KB)"), st == 200 and #(ib or "") == 200000, "len=" .. #(ib or "")) end

  -- status code fidelity
  for _, s in ipairs({ 201, 204, 301, 404, 418, 500 }) do
    local _, _, st = A.send(gw, { path = "/status/" .. s })
    check(T("status " .. s .. " preserved"), st == s, "got " .. tostring(st))
  end

  -- multi-value response headers (Set-Cookie, X-Multi)
  do local _, _, st, _, fl = A.send(gw, { path = "/setcookie" })
     local sc, xm = field(fl, "set-cookie"), field(fl, "x-multi")
     check(T("two Set-Cookie preserved"), #sc == 2, "#=" .. #sc)
     check(T("multi X-Multi preserved"), #xm == 2, "#=" .. #xm) end

  -- hop-by-hop stripping (response Connection must NOT reach client; X-Keep must)
  do local _, _, _, _, fl = A.send(gw, { path = "/hopbyhop" })
     check(T("response Connection stripped"), #field(fl, "connection") == 0)
     check(T("response normal header kept"), field(fl, "x-keep")[1] == "yes") end

  -- gzip passthrough (gateway must not decode)
  do local _, _, st, ib, fl = A.send(gw, { path = "/gzipped" })
     check(T("gzip Content-Encoding passed"), field(fl, "content-encoding")[1] == "gzip")
     check(T("gzip body not decoded by gateway"), st == 200 and ib:byte(1) == 0x1f and ib:byte(2) == 0x8b, "first=" .. (ib and ib:byte(1) or -1)) end

  -- chunked OHTTP (draft-ietf-ohai-chunked-ohttp)
  do local code, ct, st, _, fl = A.send_chunked(gw, { method = "GET", path = "/echo?a=1" })
     check(T("chunked GET round-trip"), code == 200 and ct == "message/ohttp-chunked-res"
       and st == 200 and field(fl, "x-recv-method")[1] == "GET",
       "code=" .. tostring(code) .. " ct=" .. tostring(ct) .. " st=" .. tostring(st)) end
  do local _, _, st, ib, fl = A.send_chunked(gw, { method = "POST", path = "/echo", body = "chunked-body",
       fields = { { "content-type", "application/json" } } }, 1, { indet = true })
     check(T("chunked POST, indeterminate bhttp"), st == 200 and ib == "chunked-body"
       and field(fl, "x-recv-ct")[1] == "application/json", "st=" .. tostring(st) .. " body=" .. tostring(ib)) end
  do local _, _, st, ib = A.send_chunked(gw, { method = "POST", path = "/echo", body = string.rep("Q", 200000) })
     check(T("chunked large request (200KB)"), st == 200 and ib == string.rep("Q", 200000), "len=" .. #(ib or "")) end
  do local _, _, st, ib = A.send_chunked(gw, { path = "/large/200000" })
     check(T("chunked large response (multi-chunk)"), st == 200 and #(ib or "") == 200000, "len=" .. #(ib or "")) end
  do local _, _, st = A.send_chunked(gw, { path = "/echo" }, 3)
     check(T("chunked chacha20poly1305"), st == 200, "st=" .. tostring(st)) end
  for _, s in ipairs({ 204, 404 }) do
    local _, _, st = A.send_chunked(gw, { path = "/status/" .. s })
    check(T("chunked status " .. s .. " preserved"), st == s, "got " .. tostring(st))
  end
  do local _, _, st, ib = A.send_chunked(gw, { method = "POST", path = "/echo", body = "one-shot" }, 1, { single = true })
     check(T("chunked single final chunk only"), st == 200 and ib == "one-shot", "st=" .. tostring(st)) end
  -- truncation defenses: both must be rejected before any dispatch
  do local code = A.send_chunked(gw, { path = "/echo" }, 1, { bad_final = true })
     check(T("chunked wrong final AAD rejected"), code == 400, "code=" .. tostring(code)) end
  do local code = A.send_chunked(gw, { path = "/echo" }, 1, { no_final = true })
     check(T("chunked missing final chunk rejected"), code == 400, "code=" .. tostring(code)) end

  -- post-quantum X-Wing key (KEM 0x647a): advertised, and usable on both paths
  local XW = 0x647a
  do local _, pub = A.fetch_pub(gw, XW)
     check(T("x-wing key advertised"), #pub == 1216, "len=" .. #pub) end
  do local _, _, st, ib = A.send(gw, { method = "POST", path = "/echo", body = "pq" }, 1, XW)
     check(T("x-wing single-shot round-trip"), st == 200 and ib == "pq", "st=" .. tostring(st) .. " body=" .. tostring(ib)) end
  do local _, _, st, ib = A.send_chunked(gw, { method = "POST", path = "/echo", body = "pq-chunked" }, 3, { kem = XW, indet = true })
     check(T("x-wing chunked round-trip (chacha20poly1305)"), st == 200 and ib == "pq-chunked", "st=" .. tostring(st) .. " body=" .. tostring(ib)) end
  do local _, _, st, ib = A.send_chunked(gw, { method = "POST", path = "/echo", body = string.rep("P", 200000) }, 1, { kem = XW })
     check(T("x-wing chunked large request (200KB)"), st == 200 and ib == string.rep("P", 200000), "len=" .. #(ib or "")) end
  do local code = A.send_chunked(gw, { path = "/echo" }, 1, { kem = XW, bad_final = true })
     check(T("x-wing wrong final AAD rejected"), code == 400, "code=" .. tostring(code)) end
end

battery(GW, "capture")
battery(GW_STREAM, "stream")

-- dead upstream -> graceful, and indistinguishable to the relay in both modes
do local code, ct, st = A.send(DEAD, { path = "/whatever" })
   check("dead upstream graceful [capture]", code == 200 or st ~= nil, "code=" .. tostring(code) .. " st=" .. tostring(st)) end
do local code, ct, st = A.send(DEAD_STREAM, { path = "/whatever" })
   check("dead upstream sealed 502 [stream/std]", code == 200 and st == 502, "code=" .. tostring(code) .. " st=" .. tostring(st)) end
do local code, ct, st = A.send_chunked(DEAD_STREAM, { path = "/whatever" })
   check("dead upstream sealed 502 [stream/chunked]", code == 200 and st == 502, "code=" .. tostring(code) .. " st=" .. tostring(st)) end

-- streaming-specific: no size cap (32 MB each way, past the old 16 MB limit)
do local big = string.rep("W", 32 * 1024 * 1024)
   local _, _, st, ib = A.send_chunked(GW_STREAM, { method = "POST", path = "/echo", body = big })
   check("chunked huge request (32MB, no cap)", st == 200 and ib == big, "st=" .. tostring(st) .. " len=" .. #(ib or "")) end
do local _, _, st, ib = A.send_chunked(GW_STREAM, { path = "/large/" .. (32 * 1024 * 1024) })
   check("chunked huge response (32MB, no cap)", st == 200 and #(ib or "") == 32 * 1024 * 1024, "len=" .. #(ib or "")) end

-- streaming-specific: incremental delivery. /drip flushes 100 bytes, sleeps
-- 1s, sends 100 more; a streaming gateway must emit the first sealed chunk
-- before the upstream finishes.
do local _, _, st, ib, _, ttfb, ttotal = A.send_chunked(GW_STREAM, { path = "/drip" })
   check("streamed response is incremental (TTFB << total)",
     st == 200 and ib == string.rep("A", 100) .. string.rep("B", 100)
     and ttotal >= 0.9 and ttfb < 0.5,
     string.format("st=%s ttfb=%s total=%s", tostring(st), tostring(ttfb), tostring(ttotal))) end

-- streaming-specific: upstream dies mid-response -> truncated stream, client
-- must detect the missing verified final chunk (inner decrypt fails)
do local code, ct, st = A.send_chunked(GW_STREAM, { path = "/die" })
   check("mid-stream upstream death -> detectable truncation",
     code == 200 and st == nil, "code=" .. tostring(code) .. " st=" .. tostring(st)) end

io.write(string.format("\n%d passed, %d failed\n", pass, fail))
os.exit(fail == 0 and 0 or 1)
