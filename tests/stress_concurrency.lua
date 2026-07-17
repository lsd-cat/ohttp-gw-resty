-- FFI scratch-buffer / HPKE-context concurrency stress. Each iteration picks an
-- AEAD, round-trips through /ohttp-keys and fully decrypts the response; any
-- shared-buffer corruption surfaces as a decrypt failure. Run copies in
-- parallel so worker coroutines interleave at the capture yield:
--   for i in 1 2 3 4 5 6 7 8; do luajit tests/stress_concurrency.lua "$URL" 150 w$i & done; wait
local here = arg[0]:gsub("[^/]*$", "")
package.path = here .. "../lua/?.lua;" .. package.path
local A = dofile(here .. "harness.lua")
local gw   = arg[1] or "http://127.0.0.1:8080"
local n    = tonumber(arg[2]) or 150
local path = arg[4] or "/ohttp-keys" -- must exist behind the gateway under test
local fails = 0
for i = 1, n do
  local aead = (i % 2 == 0) and 1 or 3
  local raw = { scheme = "https", authority = "h", path = path }
  local _, _, ist
  if i % 3 == 0 then _, _, ist = A.send_chunked(gw, raw, aead, { indet = i % 2 == 0 })
  else _, _, ist = A.send(gw, raw, aead) end
  if ist ~= 200 then
    fails = fails + 1
    io.write(string.format("FAIL i=%d aead=%d chunked=%s inner=%s\n",
                           i, aead, tostring(i % 3 == 0), tostring(ist)))
  end
end
io.write(string.format("[%s] %d/%d ok, %d failures\n", arg[3] or "?", n - fails, n, fails))
os.exit(fails == 0 and 0 or 1)
