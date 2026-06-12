-- FFI scratch-buffer / HPKE-context concurrency stress. Each iteration picks an
-- AEAD, round-trips through /ohttp-keys and fully decrypts the response; any
-- shared-buffer corruption surfaces as a decrypt failure. Run copies in
-- parallel so worker coroutines interleave at the capture yield:
--   for i in 1 2 3 4 5 6 7 8; do luajit tests/stress_concurrency.lua "$URL" 150 w$i & done; wait
local here = arg[0]:gsub("[^/]*$", "")
package.path = here .. "../lua/?.lua;" .. package.path
local A = dofile(here .. "harness.lua")
local gw = arg[1] or "http://127.0.0.1:8080"
local n  = tonumber(arg[2]) or 150
local fails = 0
for i = 1, n do
  local aead = (i % 2 == 0) and 1 or 3
  local _, _, ist = A.send(gw, { scheme = "https", authority = "h", path = "/ohttp-keys" }, aead)
  if ist ~= 200 then
    fails = fails + 1
    io.write(string.format("FAIL i=%d aead=%d inner=%s\n", i, aead, tostring(ist)))
  end
end
io.write(string.format("[%s] %d/%d ok, %d failures\n", arg[3] or "?", n - fails, n, fails))
os.exit(fails == 0 and 0 or 1)
