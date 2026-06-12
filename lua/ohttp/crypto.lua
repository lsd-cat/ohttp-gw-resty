-- HPKE (RFC 9180) + AEAD/HKDF via OpenSSL >= 3.2 libcrypto over LuaJIT FFI.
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
int   EVP_PKEY_get_raw_public_key(const void *pkey, unsigned char *pub, size_t *len);
void  EVP_PKEY_free(void *pkey);

const void *EVP_sha256(void);
unsigned char *HMAC(const void *evp_md, const void *key, int key_len,
                    const unsigned char *d, size_t n,
                    unsigned char *md, unsigned int *md_len);
int RAND_bytes(unsigned char *buf, int num);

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

local ok, C = pcall(ffi.load, "libcrypto.so.3")
if not ok then C = ffi.load("crypto") end

local MODE_BASE, ROLE_SENDER, ROLE_RECEIVER = 0, 0, 1
local EVP_PKEY_X25519 = 1034
local CTRL_SET_IVLEN, CTRL_GET_TAG, CTRL_SET_TAG = 0x9, 0x10, 0x11
local TAGLEN = 16

local _M = {
  KEM_X25519_SHA256 = 0x0020,
  KDF_HKDF_SHA256   = 0x0001,
  AEAD_AES128GCM    = 0x0001,
  AEAD_CHACHA20POLY1305 = 0x0003,
  NENC = 32, -- X25519 encapsulated key / public key size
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
  local ctx, err = new_ctx(suite_t, ROLE_SENDER)
  if not ctx then return nil, nil, nil, err end
  local enc = ffi.new("unsigned char[?]", _M.NENC)
  szp[0] = _M.NENC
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

function _M.hpke_export(ctx, label, len)
  local out = ffi.new("unsigned char[?]", len)
  assert(C.OSSL_HPKE_export(ctx, out, len, label, #label) == 1, "HPKE export failed")
  return ffi.string(out, len)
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
