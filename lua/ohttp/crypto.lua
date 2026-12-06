-- HPKE (RFC 9180) + AEAD/HKDF via OpenSSL >= 3.2 libcrypto over LuaJIT FFI
-- (>= 3.5 for the post-quantum X-Wing KEM).
-- No ngx dependency: usable from nginx workers and CLI scripts alike.

local ffi = require "ffi"

ffi.cdef[[
typedef struct { uint16_t kem_id; uint16_t kdf_id; uint16_t aead_id; } OSSL_HPKE_SUITE;

void *OSSL_HPKE_CTX_new(int mode, OSSL_HPKE_SUITE suite, int role, void *libctx, const char *propq);
void  OSSL_HPKE_CTX_free(void *ctx);
int   OSSL_HPKE_encap(void *ctx, unsigned char *enc, size_t *enclen,
                      const unsigned char *pub, size_t publen,
                      const unsigned char *info, size_t infolen);
int   OSSL_HPKE_seal(void *ctx, unsigned char *ct, size_t *ctlen,
                     const unsigned char *aad, size_t aadlen,
                     const unsigned char *pt, size_t ptlen);
int   OSSL_HPKE_decap(void *ctx, const unsigned char *enc, size_t enclen,
                      void *recippriv, const unsigned char *info, size_t infolen);
int   OSSL_HPKE_open(void *ctx, unsigned char *pt, size_t *ptlen,
                     const unsigned char *aad, size_t aadlen,
                     const unsigned char *ct, size_t ctlen);
int   OSSL_HPKE_export(void *ctx, unsigned char *secret, size_t secretlen,
                       const unsigned char *label, size_t labellen);

void *EVP_PKEY_new_raw_private_key(int type, void *e, const unsigned char *key, size_t keylen);
void *EVP_PKEY_new_raw_public_key(int type, void *e, const unsigned char *key, size_t keylen);
int   EVP_PKEY_get_raw_public_key(const void *pkey, unsigned char *pub, size_t *len);
void  EVP_PKEY_free(void *pkey);

void *EVP_PKEY_CTX_new(void *pkey, void *e);
void *EVP_PKEY_CTX_new_id(int id, void *e);
void  EVP_PKEY_CTX_free(void *ctx);
int   EVP_PKEY_derive_init(void *ctx);
int   EVP_PKEY_derive_set_peer(void *ctx, void *peer);
int   EVP_PKEY_derive(void *ctx, unsigned char *key, size_t *keylen);
int   EVP_PKEY_keygen_init(void *ctx);
int   EVP_PKEY_keygen(void *ctx, void **ppkey);

const void *EVP_sha256(void);
unsigned char *HMAC(const void *evp_md, const void *key, int key_len,
                    const unsigned char *d, size_t n,
                    unsigned char *md, unsigned int *md_len);
int RAND_bytes(unsigned char *buf, int num);

typedef struct { const char *key; unsigned int data_type; void *data; size_t data_size; size_t return_size; } OSSL_PARAM;
void *EVP_PKEY_CTX_new_from_name(void *libctx, const char *name, const char *propq);
int   EVP_PKEY_fromdata_init(void *ctx);
int   EVP_PKEY_fromdata(void *ctx, void **ppkey, int selection, OSSL_PARAM params[]);
int   EVP_PKEY_get_octet_string_param(const void *pkey, const char *key_name,
                                      unsigned char *buf, size_t max_buf_sz, size_t *out_len);
int   EVP_PKEY_encapsulate_init(void *ctx, const OSSL_PARAM params[]);
int   EVP_PKEY_encapsulate(void *ctx, unsigned char *wrappedkey, size_t *wrappedkeylen,
                           unsigned char *genkey, size_t *genkeylen);
int   EVP_PKEY_decapsulate_init(void *ctx, const OSSL_PARAM params[]);
int   EVP_PKEY_decapsulate(void *ctx, unsigned char *unwrapped, size_t *unwrappedlen,
                           const unsigned char *wrapped, size_t wrappedlen);

void *EVP_MD_CTX_new(void);
void  EVP_MD_CTX_free(void *ctx);
const void *EVP_sha3_256(void);
const void *EVP_shake256(void);
int   EVP_DigestInit_ex(void *ctx, const void *type, void *impl);
int   EVP_DigestUpdate(void *ctx, const void *d, size_t cnt);
int   EVP_DigestFinal_ex(void *ctx, unsigned char *md, unsigned int *s);
int   EVP_DigestFinalXOF(void *ctx, unsigned char *md, size_t len);

void *EVP_CIPHER_CTX_new(void);
void  EVP_CIPHER_CTX_free(void *ctx);
const void *EVP_aes_128_gcm(void);
const void *EVP_chacha20_poly1305(void);
int EVP_CipherInit_ex(void *ctx, const void *cipher, void *impl,
                      const unsigned char *key, const unsigned char *iv, int enc);
int EVP_CipherUpdate(void *ctx, unsigned char *out, int *outl,
                     const unsigned char *in, int inl);
int EVP_CipherFinal_ex(void *ctx, unsigned char *outm, int *outl);
int EVP_CIPHER_CTX_ctrl(void *ctx, int type, int arg, void *ptr);
]]

-- "crypto" goes last: on macOS it resolves to Apple's stub, which aborts the
-- process on load, so the explicit names must win when they exist
local C
local names = { "libcrypto.so.3", "/opt/homebrew/lib/libcrypto.3.dylib",
                "/usr/local/lib/libcrypto.3.dylib", "crypto" }
if os.getenv("OHTTP_LIBCRYPTO") then table.insert(names, 1, os.getenv("OHTTP_LIBCRYPTO")) end
for _, name in ipairs(names) do
  local ok, lib = pcall(ffi.load, name)
  if ok then C = lib; break end
end
assert(C, "libcrypto >= 3.2 not found (set OHTTP_LIBCRYPTO to its path)")

local MODE_BASE, ROLE_SENDER, ROLE_RECEIVER = 0, 0, 1
local EVP_PKEY_X25519 = 1034
local CTRL_SET_IVLEN, CTRL_GET_TAG, CTRL_SET_TAG = 0x9, 0x10, 0x11
local TAGLEN = 16

local _M = {
  KEM_X25519_SHA256     = 0x0020,
  KEM_MLKEM768_X25519   = 0x647a, -- X-Wing (draft-ietf-hpke-pq)
  KDF_HKDF_SHA256       = 0x0001,
  AEAD_AES128GCM        = 0x0001,
  AEAD_CHACHA20POLY1305 = 0x0003,
}

-- encapsulated key / public key sizes per KEM (RFC 9180 §7.1, draft-ietf-hpke-pq)
_M.KEMS = {
  [0x0020] = { Nenc = 32,   Npk = 32 },
  [0x647a] = { Nenc = 1120, Npk = 1216 },
}

-- AEAD parameters per RFC 9180 (Nk = key len, Nn = nonce len)
_M.AEADS = {
  [0x0001] = { Nk = 16, Nn = 12, cipher = function() return C.EVP_aes_128_gcm() end },
  [0x0003] = { Nk = 32, Nn = 12, cipher = function() return C.EVP_chacha20_poly1305() end },
}

-- shared scratch: only ever set and read within one function, no ngx yield
-- between, so safe under lua-nginx's cooperative scheduling
local szp  = ffi.new("size_t[1]")
local intp = ffi.new("int[1]")

function _M.rand(n)
  local buf = ffi.new("unsigned char[?]", n)
  assert(C.RAND_bytes(buf, n) == 1, "RAND_bytes failed")
  return ffi.string(buf, n)
end

function _M.load_x25519_priv(raw32)
  assert(#raw32 == 32, "X25519 private key must be 32 bytes")
  local pkey = C.EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nil, raw32, 32)
  assert(pkey ~= nil, "EVP_PKEY_new_raw_private_key failed")
  ffi.gc(pkey, C.EVP_PKEY_free)
  local pub = ffi.new("unsigned char[32]")
  szp[0] = 32
  assert(C.EVP_PKEY_get_raw_public_key(pkey, pub, szp) == 1, "get_raw_public_key failed")
  return pkey, ffi.string(pub, 32)
end

local function new_ctx(suite_t, role)
  local suite = ffi.new("OSSL_HPKE_SUITE", suite_t)
  local ctx = C.OSSL_HPKE_CTX_new(MODE_BASE, suite, role, nil, nil)
  if ctx == nil then return nil, "OSSL_HPKE_CTX_new failed (unsupported suite?)" end
  return ffi.gc(ctx, C.OSSL_HPKE_CTX_free)
end

-- Receiver: decapsulate enc with our private key, then open the ciphertext.
-- Returns plaintext + the still-open context (for exporting the response secret).
function _M.hpke_open(suite_t, priv, enc, info, aad, ct)
  if suite_t.kem_id == _M.KEM_MLKEM768_X25519 then -- OSSL_HPKE has no post-quantum KEM
    local ctx, err = _M.hpke_setup_recv(suite_t, priv, nil, enc, info)
    if not ctx then return nil, nil, err end
    local pt, oerr = _M.hpke_chunk_open(ctx, aad, ct)
    if not pt then return nil, nil, oerr end
    return pt, ctx
  end
  local ctx, err = new_ctx(suite_t, ROLE_RECEIVER)
  if not ctx then return nil, nil, err end
  if C.OSSL_HPKE_decap(ctx, enc, #enc, priv, info, #info) ~= 1 then
    return nil, nil, "HPKE decap failed"
  end
  local pt = ffi.new("unsigned char[?]", #ct)
  szp[0] = #ct
  if C.OSSL_HPKE_open(ctx, pt, szp, aad, #aad, ct, #ct) ~= 1 then
    return nil, nil, "HPKE open failed"
  end
  return ffi.string(pt, tonumber(szp[0])), ctx
end

-- Sender: encapsulate to pub, seal pt. Returns enc, ct, context.
function _M.hpke_seal(suite_t, pub, info, aad, pt)
  if suite_t.kem_id == _M.KEM_MLKEM768_X25519 then
    local enc, ctx = _M.hpke_setup_send(suite_t, pub, info)
    if not enc then return nil, nil, nil, ctx end
    local ct, err = _M.hpke_chunk_seal(ctx, aad, pt)
    if not ct then return nil, nil, nil, err end
    return enc, ct, ctx
  end
  local ctx, err = new_ctx(suite_t, ROLE_SENDER)
  if not ctx then return nil, nil, nil, err end
  local nenc = _M.KEMS[suite_t.kem_id].Nenc
  local enc = ffi.new("unsigned char[?]", nenc)
  szp[0] = nenc
  if C.OSSL_HPKE_encap(ctx, enc, szp, pub, #pub, info, #info) ~= 1 then
    return nil, nil, nil, "HPKE encap failed"
  end
  local enclen = tonumber(szp[0])
  local ct = ffi.new("unsigned char[?]", #pt + TAGLEN)
  szp[0] = #pt + TAGLEN
  if C.OSSL_HPKE_seal(ctx, ct, szp, aad, #aad, pt, #pt) ~= 1 then
    return nil, nil, nil, "HPKE seal failed"
  end
  return ffi.string(enc, enclen), ffi.string(ct, tonumber(szp[0])), ctx
end

-- chunked OHTTP responses: per-chunk nonce = base nonce XOR big-endian counter
local bit = require "bit"
function _M.nonce_xor(nonce, ctr)
  local b = { nonce:byte(1, #nonce) }
  local i = #b
  while ctr > 0 and i >= 1 do
    b[i] = bit.bxor(b[i], ctr % 256)
    ctr = math.floor(ctr / 256)
    i = i - 1
  end
  return string.char(unpack(b))
end

local function hmac_sha256(key, data)
  local md = ffi.new("unsigned char[32]")
  local mdl = ffi.new("unsigned int[1]")
  assert(C.HMAC(C.EVP_sha256(), key, #key, data, #data, md, mdl) ~= nil, "HMAC failed")
  return ffi.string(md, 32)
end

function _M.hkdf_extract(salt, ikm) return hmac_sha256(salt, ikm) end

function _M.hkdf_expand(prk, info, len)
  local t, out = "", {}
  local i, n = 1, 0
  while n < len do
    t = hmac_sha256(prk, t .. info .. string.char(i))
    out[#out + 1] = t
    n = n + 32; i = i + 1
  end
  return table.concat(out):sub(1, len)
end

-- HPKE key schedule (RFC 9180 §4/§5, base mode) done by hand: chunked OHTTP
-- seals zero-length chunks (the common empty final chunk), which
-- OSSL_HPKE_{seal,open} reject as invalid arguments (undocumented; fix pending
-- upstream as openssl/openssl#31573), so the chunked path derives the AEAD key
-- itself and drives one AEAD call per chunk. Verified against RFC 9180
-- Appendix A.1.1 and the chunked-ohttp Appendix A vectors.
local function i2osp2(v) return string.char(math.floor(v / 256) % 256, v % 256) end

local function labeled_extract(salt, suite_id, label, ikm)
  return _M.hkdf_extract(salt, "HPKE-v1" .. suite_id .. label .. ikm)
end

local function labeled_expand(prk, suite_id, label, info, len)
  return _M.hkdf_expand(prk, i2osp2(len) .. "HPKE-v1" .. suite_id .. label .. info, len)
end

local function x25519_dh(priv, peer_pub_raw)
  local peer = C.EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nil, peer_pub_raw, #peer_pub_raw)
  if peer == nil then return nil, "bad peer public key" end
  ffi.gc(peer, C.EVP_PKEY_free)
  local pctx = C.EVP_PKEY_CTX_new(priv, nil)
  if pctx == nil then return nil, "EVP_PKEY_CTX_new failed" end
  ffi.gc(pctx, C.EVP_PKEY_CTX_free)
  if C.EVP_PKEY_derive_init(pctx) ~= 1 or C.EVP_PKEY_derive_set_peer(pctx, peer) ~= 1 then
    return nil, "X25519 derive init failed"
  end
  local out = ffi.new("unsigned char[32]")
  szp[0] = 32
  -- OpenSSL rejects all-zero shared secrets here (low-order peer points)
  if C.EVP_PKEY_derive(pctx, out, szp) ~= 1 then return nil, "X25519 derive failed" end
  return ffi.string(out, 32)
end

local KEM_SUITE_ID = "KEM" .. i2osp2(0x0020)

local function kem_shared_secret(dh, kem_context)
  local eae_prk = labeled_extract("", KEM_SUITE_ID, "eae_prk", dh)
  return labeled_expand(eae_prk, KEM_SUITE_ID, "shared_secret", kem_context, 32)
end

-- MLKEM768-X25519 (X-Wing, draft-connolly-cfrg-xwing-kem): ML-KEM-768 from
-- OpenSSL >= 3.5 plus X25519, combined with SHA3-256. The private key is a
-- 32-byte seed, expanded with SHAKE256 into the ML-KEM d||z and the X25519
-- scalar. Pinned by the draft's Appendix C vector in tests/test_vectors.lua.
local XWING_LABEL = "\\.//^\\"
local OSSL_PARAM_OCTET_STRING, EVP_PKEY_PUBLIC_KEY, EVP_PKEY_KEYPAIR = 5, 0x02, 0x03

local function digest(md, data, xof_len)
  local ctx = ffi.gc(C.EVP_MD_CTX_new(), C.EVP_MD_CTX_free)
  assert(C.EVP_DigestInit_ex(ctx, md, nil) == 1 and C.EVP_DigestUpdate(ctx, data, #data) == 1, "digest failed")
  if xof_len then
    local out = ffi.new("unsigned char[?]", xof_len)
    assert(C.EVP_DigestFinalXOF(ctx, out, xof_len) == 1, "xof failed")
    return ffi.string(out, xof_len)
  end
  local out, len = ffi.new("unsigned char[64]"), ffi.new("unsigned int[1]")
  assert(C.EVP_DigestFinal_ex(ctx, out, len) == 1, "digest failed")
  return ffi.string(out, len[0])
end

-- one-entry OSSL_PARAM list with an octet string; keep the returned buffer alive across the call
local function octet_param(name, s)
  local buf = ffi.new("unsigned char[?]", #s + 1, s) -- string init also writes a trailing NUL
  local p = ffi.new("OSSL_PARAM[2]")
  p[0].key, p[0].data_type, p[0].data, p[0].data_size = name, OSSL_PARAM_OCTET_STRING, buf, #s
  return p, buf
end

local function mlkem_from(params, selection)
  local raw = C.EVP_PKEY_CTX_new_from_name(nil, "ML-KEM-768", nil)
  if raw == nil then return nil, "ML-KEM-768 unavailable (OpenSSL >= 3.5 needed)" end
  local ctx = ffi.gc(raw, C.EVP_PKEY_CTX_free)
  local pk = ffi.new("void*[1]")
  if C.EVP_PKEY_fromdata_init(ctx) ~= 1 or C.EVP_PKEY_fromdata(ctx, pk, selection, params) ~= 1 then
    return nil, "ML-KEM-768 key import failed"
  end
  return ffi.gc(pk[0], C.EVP_PKEY_free)
end

-- returns the key (a table: pass it where the X25519 EVP key goes) and the 1216-byte public key
function _M.load_xwing_priv(seed)
  assert(#seed == 32, "X-Wing private key must be a 32-byte seed")
  local expanded = digest(C.EVP_shake256(), seed, 96)
  local params, buf = octet_param("seed", expanded:sub(1, 64))
  local mlkem = assert(mlkem_from(params, EVP_PKEY_KEYPAIR))
  local pk_m = ffi.new("unsigned char[1184]")
  szp[0] = 1184
  assert(C.EVP_PKEY_get_octet_string_param(mlkem, "pub", pk_m, 1184, szp) == 1 and szp[0] == 1184, "ML-KEM pub failed")
  local x, pk_x = _M.load_x25519_priv(expanded:sub(65, 96))
  local key = { mlkem = mlkem, x = x, pk_x = pk_x, pub = ffi.string(pk_m, 1184) .. pk_x }
  return key, key.pub
end

local function xwing_combine(ss_m, ss_x, ct_x, pk_x)
  return digest(C.EVP_sha3_256(), ss_m .. ss_x .. ct_x .. pk_x .. XWING_LABEL)
end

local function xwing_decap(key, ct)
  local ct_m, ct_x = ct:sub(1, 1088), ct:sub(1089)
  local raw = C.EVP_PKEY_CTX_new(key.mlkem, nil)
  if raw == nil then return nil, "EVP_PKEY_CTX_new failed" end
  local ctx = ffi.gc(raw, C.EVP_PKEY_CTX_free)
  local ss_m = ffi.new("unsigned char[32]")
  szp[0] = 32
  if C.EVP_PKEY_decapsulate_init(ctx, nil) ~= 1 or C.EVP_PKEY_decapsulate(ctx, ss_m, szp, ct_m, #ct_m) ~= 1 then
    return nil, "ML-KEM decapsulation failed"
  end
  local ss_x, err = x25519_dh(key.x, ct_x)
  if not ss_x then return nil, err end
  return xwing_combine(ffi.string(ss_m, 32), ss_x, ct_x, key.pk_x)
end

-- eseed (64 bytes: ML-KEM m || X25519 secret) derandomises, for the test vector only
local function xwing_encap(pub, eseed)
  if #pub ~= 1216 then return nil, nil, "bad X-Wing public key" end
  local pk_m, pk_x = pub:sub(1, 1184), pub:sub(1185)
  local ek, ct_x = _M.load_x25519_priv(eseed and eseed:sub(33, 64) or _M.rand(32))
  local ss_x, err = x25519_dh(ek, pk_x)
  if not ss_x then return nil, nil, err end
  local params, buf = octet_param("pub", pk_m)
  local mpub, merr = mlkem_from(params, EVP_PKEY_PUBLIC_KEY)
  if not mpub then return nil, nil, merr end
  local raw = C.EVP_PKEY_CTX_new(mpub, nil)
  if raw == nil then return nil, nil, "EVP_PKEY_CTX_new failed" end
  local ctx = ffi.gc(raw, C.EVP_PKEY_CTX_free)
  local ikme, ibuf
  if eseed then ikme, ibuf = octet_param("ikme", eseed:sub(1, 32)) end
  local ct_m, ss_m = ffi.new("unsigned char[1088]"), ffi.new("unsigned char[32]")
  local ctl, ssl = ffi.new("size_t[1]", 1088), ffi.new("size_t[1]", 32)
  if C.EVP_PKEY_encapsulate_init(ctx, ikme) ~= 1 or C.EVP_PKEY_encapsulate(ctx, ct_m, ctl, ss_m, ssl) ~= 1 then
    return nil, nil, "ML-KEM encapsulation failed"
  end
  return xwing_combine(ffi.string(ss_m, 32), ss_x, ct_x, pk_x), ffi.string(ct_m, 1088) .. ct_x
end
_M.xwing_encap, _M.xwing_decap = xwing_encap, xwing_decap

local function key_schedule(suite_t, shared_secret, info)
  local a = _M.AEADS[suite_t.aead_id]
  local suite_id = "HPKE" .. i2osp2(suite_t.kem_id) .. i2osp2(suite_t.kdf_id) .. i2osp2(suite_t.aead_id)
  local ksctx = "\0" .. labeled_extract("", suite_id, "psk_id_hash", "")
                     .. labeled_extract("", suite_id, "info_hash", info)
  local secret = labeled_extract(shared_secret, suite_id, "secret", "")
  return {
    aead_id    = suite_t.aead_id,
    key        = labeled_expand(secret, suite_id, "key", ksctx, a.Nk),
    base_nonce = labeled_expand(secret, suite_id, "base_nonce", ksctx, a.Nn),
    exp        = labeled_expand(secret, suite_id, "exp", ksctx, 32),
    suite_id   = suite_id,
    seq        = 0,
  }
end

-- Receiver setup for chunked messages. Takes the private key (EVP X25519 key,
-- or the X-Wing key table) plus the raw public key (X25519 kem_context =
-- enc || pkRm). Returns a context table.
function _M.hpke_setup_recv(suite_t, priv, pub, enc, info)
  if #enc ~= _M.KEMS[suite_t.kem_id].Nenc then return nil, "bad enc length" end
  local ss, err
  if suite_t.kem_id == _M.KEM_MLKEM768_X25519 then
    ss, err = xwing_decap(priv, enc)
  else
    local dh
    dh, err = x25519_dh(priv, enc)
    if dh then ss = kem_shared_secret(dh, enc .. pub) end
  end
  if not ss then return nil, err end
  return key_schedule(suite_t, ss, info)
end

-- Sender setup: fresh ephemeral key; enc is its encapsulation.
function _M.hpke_setup_send(suite_t, pkR, info)
  if suite_t.kem_id == _M.KEM_MLKEM768_X25519 then
    local ss, enc, err = xwing_encap(pkR)
    if not ss then return nil, err end
    return enc, key_schedule(suite_t, ss, info)
  end
  local pctx = C.EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nil)
  if pctx == nil then return nil, "EVP_PKEY_CTX_new_id failed" end
  ffi.gc(pctx, C.EVP_PKEY_CTX_free)
  if C.EVP_PKEY_keygen_init(pctx) ~= 1 then return nil, "keygen init failed" end
  local pk = ffi.new("void*[1]")
  if C.EVP_PKEY_keygen(pctx, pk) ~= 1 then return nil, "X25519 keygen failed" end
  local eph = ffi.gc(pk[0], C.EVP_PKEY_free)
  local buf = ffi.new("unsigned char[32]")
  szp[0] = 32
  if C.EVP_PKEY_get_raw_public_key(eph, buf, szp) ~= 1 then return nil, "get pub failed" end
  local enc = ffi.string(buf, 32)
  local dh, err = x25519_dh(eph, pkR)
  if not dh then return nil, err end
  return enc, key_schedule(suite_t, kem_shared_secret(dh, enc .. pkR), info)
end

-- Seal/open one chunk; the per-context sequence number feeds the nonce, so
-- chunks are bound to their position in the stream.
function _M.hpke_chunk_seal(ctx, aad, pt)
  local ct, err = _M.aead_seal(ctx.aead_id, ctx.key, _M.nonce_xor(ctx.base_nonce, ctx.seq), aad, pt)
  if not ct then return nil, err end
  ctx.seq = ctx.seq + 1
  return ct
end

function _M.hpke_chunk_open(ctx, aad, ct)
  local pt, err = _M.aead_open(ctx.aead_id, ctx.key, _M.nonce_xor(ctx.base_nonce, ctx.seq), aad, ct)
  if not pt then return nil, err end
  ctx.seq = ctx.seq + 1
  return pt
end

-- works on both context kinds: OSSL_HPKE (cdata) and the table contexts above
function _M.hpke_export(ctx, label, len)
  if type(ctx) == "table" then
    return labeled_expand(ctx.exp, ctx.suite_id, "sec", label, len)
  end
  local out = ffi.new("unsigned char[?]", len)
  assert(C.OSSL_HPKE_export(ctx, out, len, label, #label) == 1, "HPKE export failed")
  return ffi.string(out, len)
end

local function aead(cipher, key, nonce, aad, input, encrypt, tag)
  local raw = C.EVP_CIPHER_CTX_new()
  if raw == nil then return nil, "EVP_CIPHER_CTX_new failed" end
  local ctx = ffi.gc(raw, C.EVP_CIPHER_CTX_free)
  local e = encrypt and 1 or 0
  if C.EVP_CipherInit_ex(ctx, cipher, nil, nil, nil, e) ~= 1 then return nil, "init" end
  C.EVP_CIPHER_CTX_ctrl(ctx, CTRL_SET_IVLEN, #nonce, nil)
  if C.EVP_CipherInit_ex(ctx, nil, nil, key, nonce, e) ~= 1 then return nil, "init key" end
  if #aad > 0 then
    if C.EVP_CipherUpdate(ctx, nil, intp, aad, #aad) ~= 1 then return nil, "aad" end
  end
  local out = ffi.new("unsigned char[?]", #input + TAGLEN)
  local outlen = 0
  if #input > 0 then
    if C.EVP_CipherUpdate(ctx, out, intp, input, #input) ~= 1 then return nil, "update" end
    outlen = intp[0]
  end
  if not encrypt then
    local tbuf = ffi.new("unsigned char[16]", tag)
    C.EVP_CIPHER_CTX_ctrl(ctx, CTRL_SET_TAG, TAGLEN, tbuf)
  end
  if C.EVP_CipherFinal_ex(ctx, out + outlen, intp) ~= 1 then return nil, "final/tag mismatch" end
  outlen = outlen + intp[0]
  if encrypt then
    local tbuf = ffi.new("unsigned char[16]")
    C.EVP_CIPHER_CTX_ctrl(ctx, CTRL_GET_TAG, TAGLEN, tbuf)
    return ffi.string(out, outlen) .. ffi.string(tbuf, TAGLEN)
  end
  return ffi.string(out, outlen)
end

function _M.aead_seal(aead_id, key, nonce, aad, pt)
  return aead(_M.AEADS[aead_id].cipher(), key, nonce, aad, pt, true)
end

function _M.aead_open(aead_id, key, nonce, aad, ct)
  if #ct < TAGLEN then return nil, "ciphertext too short" end
  return aead(_M.AEADS[aead_id].cipher(), key, nonce, aad,
              ct:sub(1, #ct - TAGLEN), false, ct:sub(#ct - TAGLEN + 1))
end

return _M
