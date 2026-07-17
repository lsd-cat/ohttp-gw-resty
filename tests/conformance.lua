-- Pre-prod proxy conformance suite. Run against tests/upstream.conf.
--   luajit tests/conformance.lua
local here = arg[0]:gsub("[^/]*$", "")
package.path = here .. "../lua/?.lua;" .. package.path
local A = dofile(here .. "harness.lua")
local GW, DEAD = "http://127.0.0.1:8080", "http://127.0.0.1:8081"

local pass, fail = 0, 0
local function check(name, cond, detail)
  if cond then pass = pass + 1; io.write(string.format("ok   %-44s\n", name))
  else fail = fail + 1; io.write(string.format("FAIL %-44s %s\n", name, detail or "")) end
end
local function field(fields, name)
  local out = {}
  for _, f in ipairs(fields or {}) do if f[1]:lower() == name then out[#out+1] = f[2] end end
  return out
end

-- methods
for _, m in ipairs({ "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD" }) do
  local _, _, st, ib, fl = A.send(GW, { method = m, path = "/echo" })
  local recv = field(fl, "x-recv-method")[1]
  check("method " .. m, st == 200 and recv == m, "status=" .. tostring(st) .. " recv=" .. tostring(recv))
end

-- query string
do local _, _, _, _, fl = A.send(GW, { method = "GET", path = "/echo?a=1&b=two" })
   check("query string forwarded", field(fl, "x-recv-args")[1] == "a=1&b=two", field(fl,"x-recv-args")[1]) end

-- request content-type + body echo
do local _, _, st, ib, fl = A.send(GW, { method = "POST", path = "/echo", body = "payload-123",
     fields = { { "content-type", "application/json" } } })
   check("request content-type forwarded", field(fl, "x-recv-ct")[1] == "application/json")
   check("request body echoed", st == 200 and ib == "payload-123", "body=" .. tostring(ib)) end

-- binary body round-trip (request)
do local b = {}; for i = 0, 255 do b[i+1] = string.char(i) end; local bin = table.concat(b)
   local _, _, st, ib = A.send(GW, { method = "POST", path = "/echo", body = bin })
   check("binary request body intact (256B)", st == 200 and ib == bin, "len=" .. #(ib or "")) end

-- binary response body
do local _, _, st, ib = A.send(GW, { path = "/binary" })
   local want = {}; for i = 0, 255 do want[i+1] = string.char(i) end
   check("binary response body intact (256B)", st == 200 and ib == table.concat(want), "len=" .. #(ib or "")) end

-- large bodies
do local big = string.rep("Z", 200000)
   local _, _, st, ib = A.send(GW, { method = "POST", path = "/echo", body = big })
   check("large request body (200KB)", st == 200 and ib == big, "len=" .. #(ib or "")) end
do local _, _, st, ib = A.send(GW, { path = "/large/200000" })
   check("large response body (200KB)", st == 200 and #(ib or "") == 200000, "len=" .. #(ib or "")) end

-- status code fidelity
for _, s in ipairs({ 201, 204, 301, 404, 418, 500 }) do
  local _, _, st = A.send(GW, { path = "/status/" .. s })
  check("status " .. s .. " preserved", st == s, "got " .. tostring(st))
end

-- multi-value response headers (Set-Cookie, X-Multi)
do local _, _, st, _, fl = A.send(GW, { path = "/setcookie" })
   local sc, xm = field(fl, "set-cookie"), field(fl, "x-multi")
   check("two Set-Cookie preserved", #sc == 2, "#=" .. #sc)
   check("multi X-Multi preserved", #xm == 2, "#=" .. #xm) end

-- hop-by-hop stripping (response Connection must NOT reach client; X-Keep must)
do local _, _, _, _, fl = A.send(GW, { path = "/hopbyhop" })
   check("response Connection stripped", #field(fl, "connection") == 0)
   check("response normal header kept", field(fl, "x-keep")[1] == "yes") end

-- gzip passthrough (gateway must not decode)
do local _, _, st, ib, fl = A.send(GW, { path = "/gzipped" })
   check("gzip Content-Encoding passed", field(fl, "content-encoding")[1] == "gzip")
   check("gzip body not decoded by gateway", st == 200 and ib:byte(1) == 0x1f and ib:byte(2) == 0x8b, "first=" .. (ib and ib:byte(1) or -1)) end

-- dead upstream -> graceful (no crash, encrypted 502)
do local code, ct, st = A.send(DEAD, { path = "/whatever" })
   check("dead upstream graceful", code == 200 or st ~= nil, "code=" .. tostring(code) .. " st=" .. tostring(st)) end

-- chunked OHTTP (draft-ietf-ohai-chunked-ohttp)
do local code, ct, st, _, fl = A.send_chunked(GW, { method = "GET", path = "/echo?a=1" })
   check("chunked GET round-trip", code == 200 and ct == "message/ohttp-chunked-res"
     and st == 200 and field(fl, "x-recv-method")[1] == "GET",
     "code=" .. tostring(code) .. " ct=" .. tostring(ct) .. " st=" .. tostring(st)) end
do local _, _, st, ib, fl = A.send_chunked(GW, { method = "POST", path = "/echo", body = "chunked-body",
     fields = { { "content-type", "application/json" } } }, 1, { indet = true })
   check("chunked POST, indeterminate bhttp", st == 200 and ib == "chunked-body"
     and field(fl, "x-recv-ct")[1] == "application/json", "st=" .. tostring(st) .. " body=" .. tostring(ib)) end
do local _, _, st, ib = A.send_chunked(GW, { method = "POST", path = "/echo", body = string.rep("Q", 200000) })
   check("chunked large request (200KB)", st == 200 and ib == string.rep("Q", 200000), "len=" .. #(ib or "")) end
do local _, _, st, ib = A.send_chunked(GW, { path = "/large/200000" })
   check("chunked large response (multi-chunk)", st == 200 and #(ib or "") == 200000, "len=" .. #(ib or "")) end
do local _, _, st, ib = A.send_chunked(GW, { path = "/echo" }, 3)
   check("chunked chacha20poly1305", st == 200, "st=" .. tostring(st)) end
for _, s in ipairs({ 204, 404 }) do
  local _, _, st = A.send_chunked(GW, { path = "/status/" .. s })
  check("chunked status " .. s .. " preserved", st == s, "got " .. tostring(st))
end
do local _, _, st, ib = A.send_chunked(GW, { method = "POST", path = "/echo", body = "one-shot" }, 1, { single = true })
   check("chunked single final chunk only", st == 200 and ib == "one-shot", "st=" .. tostring(st)) end
do local code, ct, st = A.send_chunked(DEAD, { path = "/whatever" })
   check("chunked dead upstream graceful", code == 200 or st ~= nil, "code=" .. tostring(code) .. " st=" .. tostring(st)) end
-- truncation defenses: both must be rejected before any dispatch
do local code = A.send_chunked(GW, { path = "/echo" }, 1, { bad_final = true })
   check("chunked wrong final AAD rejected", code == 400, "code=" .. tostring(code)) end
do local code = A.send_chunked(GW, { path = "/echo" }, 1, { no_final = true })
   check("chunked missing final chunk rejected", code == 400, "code=" .. tostring(code)) end

io.write(string.format("\n%d passed, %d failed\n", pass, fail))
os.exit(fail == 0 and 0 or 1)
