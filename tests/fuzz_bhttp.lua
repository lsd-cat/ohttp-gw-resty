-- bhttp parser fuzzing: feed arbitrary decrypted plaintext, expect graceful
-- 400 rejection, never a 5xx or a worker crash. Run inside the test container:
--   luajit tests/fuzz_bhttp.lua http://127.0.0.1:8081
local here = arg[0]:gsub("[^/]*$", "")            -- tests/ dir
package.path = here .. "../lua/?.lua;" .. package.path  -- repo checkout; system path covers installs
local A = dofile(here .. "harness.lua")
local gw = arg[1] or "http://127.0.0.1:8081"
local char = string.char
local function fz(label, bytes)
  local ok, code = pcall(A.send_inner_bytes, gw, bytes)
  if not ok then io.write(string.format("%-44s ERROR %s\n", label, tostring(code))); return end
  local verdict = code == 400 and "OK(reject)" or code == 200 and "(parsed/served)" or "<-- INSPECT"
  io.write(string.format("%-44s outer=%s %s\n", label, tostring(code), verdict))
end

print("== bhttp malformed-input fuzzing (want 400 reject, never 5xx) ==")
fz("single zero byte",               char(0))
fz("framing=1 (response frame)",     char(1, 0xc8))
fz("framing=2 truncated control",    char(2, 0, 0))
fz("framing=3 (response frame)",     char(3, 0x40, 0xc8))
fz("truncated method varint",        char(0, 0x40))
fz("method len=0x3fff, short",       char(0, 0x7f, 0xff) .. "GET")
fz("8-byte varint length claim",     char(0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))
fz("field-section len overruns buf", char(0, 3) .. "GET" .. char(4) .. "http" .. char(1) .. "h" .. char(1) .. "/" .. char(0x7f, 0xff))
fz("odd field section name-no-value",char(0, 3) .. "GET" .. char(4) .. "http" .. char(1) .. "h" .. char(1) .. "/" .. char(3) .. char(1) .. "a")
fz("valid minimal GET slash",        char(0, 3) .. "GET" .. char(4) .. "http" .. char(9) .. "127.0.0.1" .. char(1) .. "/" .. char(0, 0, 0))
fz("unknown method FOO",             char(0, 3) .. "FOO" .. char(4) .. "http" .. char(9) .. "127.0.0.1" .. char(1) .. "/" .. char(0, 0, 0))

local ictl = char(2, 3) .. "GET" .. char(4) .. "http" .. char(9) .. "127.0.0.1" .. char(1) .. "/"
fz("indet valid minimal GET",        ictl .. char(0, 0))
fz("indet unterminated fields",      ictl .. char(1) .. "a" .. char(1) .. "b")
fz("indet field name-no-value",      ictl .. char(1) .. "a")
fz("indet content chunk overrun",    ictl .. char(0, 5) .. "ab")
fz("indet unterminated content",     ictl .. char(0, 2) .. "ab")
