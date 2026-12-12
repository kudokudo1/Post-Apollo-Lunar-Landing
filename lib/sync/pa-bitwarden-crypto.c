/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _DEFAULT_SOURCE
#include "pa-bitwarden-crypto.h"
#include <gcrypt.h>
#include <nettle/aes.h>
#include <nettle/base64.h>
#include <nettle/cbc.h>
#include <nettle/hmac.h>
#include <nettle/memops.h>
#include <nettle/pbkdf2.h>
#include <nettle/version.h>
#include <stdlib.h>
#include <string.h>

#define MAX_CIPHER (16u * 1024u * 1024u)
#define MAX_ENC (BASE64_ENCODE_RAW_LENGTH(MAX_CIPHER) + 80u)
#define MAX_ITERATIONS 2000000u

void
pa_bw_plaintext_clear(PaBwPlaintext *plain)
{
  if (!plain)
    return;
  if (plain->bytes) {
    explicit_bzero(plain->bytes, plain->allocation);
    free(plain->bytes);
  }
  memset(plain, 0, sizeof *plain);
}

/* Require canonical padded base64 as emitted by the supported exporter. */
static PaBwResult
decode(const char *src, size_t n, size_t limit, PaBwPlaintext *out)
{
  struct base64_decode_ctx ctx;
  size_t cap, got, encoded;
  char *canonical = NULL;
  PaBwResult status = PA_BW_INVALID;

  if (!n || n % 4 || n > BASE64_ENCODE_RAW_LENGTH(limit))
    return PA_BW_INVALID;
  cap = BASE64_DECODE_LENGTH(n) + 1;
  out->bytes = malloc(cap);
  if (!out->bytes)
    return PA_BW_NO_MEMORY;
  out->allocation = cap;
  base64_decode_init(&ctx);
  /* Nettle 4 treats dst_length as input capacity and output length.
   * Nettle 3 ignores the initial value. Reserve one byte for termination. */
  got = cap - 1;
  if (!base64_decode_update(&ctx, &got, out->bytes, n, src) ||
      !base64_decode_final(&ctx) || !got || got > cap - 1 || got > limit)
    goto done;
  encoded = BASE64_ENCODE_RAW_LENGTH(got);
  if (encoded != n)
    goto done;
  canonical = malloc(encoded);
  if (!canonical) {
    status = PA_BW_NO_MEMORY;
    goto done;
  }
  base64_encode_raw(canonical, got, out->bytes);
  if (memcmp(canonical, src, n) != 0)
    goto done;
  out->length = got;
  status = PA_BW_OK;
done:
  free(canonical);
  if (status != PA_BW_OK)
    pa_bw_plaintext_clear(out);
  return status;
}

/* Nettle 4 removed the digest length argument. Both versions must
 * produce the full 32-byte SHA-256 authentication tag. */
static void
pa_bw_hmac_digest(struct hmac_sha256_ctx *ctx, uint8_t output[32])
{
#if NETTLE_VERSION_MAJOR >= 4
  hmac_sha256_digest(ctx, output);
#else
  hmac_sha256_digest(ctx, 32, output);
#endif
}

static void
stretch(const uint8_t key[32], const char info[3], uint8_t output[32])
{
  /* HKDF-Expand, one SHA-256 output block, no second Extract step. */
  struct hmac_sha256_ctx ctx;
  uint8_t counter = 1;
  hmac_sha256_set_key(&ctx, 32, key);
  hmac_sha256_update(&ctx, 3, (const uint8_t *)info);
  hmac_sha256_update(&ctx, 1, &counter);
  pa_bw_hmac_digest(&ctx, output);
  explicit_bzero(&ctx, sizeof ctx);
}

static PaBwResult
decrypt_string(const char *input, size_t limit, const uint8_t enc[32],
               const uint8_t mac[32], PaBwPlaintext *out)
{
  size_t n, pad, i;
  const char *a, *b;
  PaBwPlaintext iv = {0}, cipher = {0}, tag = {0};
  struct hmac_sha256_ctx hmac = {0};
  struct aes256_ctx aes = {0};
  uint8_t expected[32] = {0};
  PaBwResult status = PA_BW_INVALID;

  if (!input)
    return status;
  n = strnlen(input, MAX_ENC + 1);
  if (n > MAX_ENC || n < 2 || strncmp(input, "2.", 2))
    return status;
  a = strchr(input + 2, '|');
  b = a ? strchr(a + 1, '|') : NULL;
  if (!a || !b || strchr(b + 1, '|'))
    return status;
  status = decode(input + 2, (size_t)(a - input - 2), 16, &iv);
  if (status != PA_BW_OK) goto done;
  status = decode(a + 1, (size_t)(b - a - 1), limit, &cipher);
  if (status != PA_BW_OK) goto done;
  status = decode(b + 1, strlen(b + 1), 32, &tag);
  if (status != PA_BW_OK) goto done;
  status = PA_BW_INVALID;
  if (iv.length != 16 || tag.length != 32 || cipher.length % 16)
    goto done;
  hmac_sha256_set_key(&hmac, 32, mac);
  hmac_sha256_update(&hmac, iv.length, iv.bytes);
  hmac_sha256_update(&hmac, cipher.length, cipher.bytes);
  pa_bw_hmac_digest(&hmac, expected);
  status = PA_BW_AUTH_FAILED;
  if (!memeql_sec(expected, tag.bytes, sizeof expected))
    goto done;
  /* No unauthenticated bytes are decrypted. */
  aes256_set_decrypt_key(&aes, enc);
  cbc_decrypt(&aes, (nettle_cipher_func *)aes256_decrypt, 16, iv.bytes,
              cipher.length, cipher.bytes, cipher.bytes);
  pad = cipher.bytes[cipher.length - 1];
  if (!pad || pad > 16 || pad > cipher.length)
    goto done;
  for (i = 0; i < pad; i++)
    if (cipher.bytes[cipher.length - 1 - i] != pad)
      goto done;
  cipher.length -= pad;
  explicit_bzero(cipher.bytes + cipher.length, cipher.allocation - cipher.length);
  *out = cipher;
  memset(&cipher, 0, sizeof cipher);
  status = PA_BW_OK;
done:
  explicit_bzero(&hmac, sizeof hmac);
  explicit_bzero(&aes, sizeof aes);
  explicit_bzero(expected, sizeof expected);
  pa_bw_plaintext_clear(&iv);
  pa_bw_plaintext_clear(&tag);
  pa_bw_plaintext_clear(&cipher);
  return status;
}

static int
is_uuid(const PaBwPlaintext *p)
{
  size_t i;
  if (p->length != 36) return 0;
  for (i = 0; i < 36; i++) {
    uint8_t c = p->bytes[i];
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (c != '-') return 0;
    } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F'))) return 0;
  }
  return 1;
}

PaBwResult
pa_bw_decrypt_with_kdf(unsigned kdf_type, unsigned iterations,
              unsigned memory_mib, unsigned parallelism, const char *salt,
              const uint8_t *password, size_t password_len,
              const char *validation, const char *data, PaBwPlaintext *out)
{
  uint8_t key[32] = {0}, enc[32] = {0}, mac[32] = {0};
  PaBwPlaintext salt_bytes = {0}, check = {0}, plain = {0};
  PaBwResult status = PA_BW_INVALID;
  size_t salt_len;
  uint8_t salt_hash[32] = {0};
  unsigned long params[4] = {32, iterations, 0, parallelism};
  gcry_kdf_hd_t handle = NULL;
  gcry_error_t error;

  if (!out || out->bytes || out->length || out->allocation)
    return status;
  if (kdf_type > 1)
    return PA_BW_UNSUPPORTED_KDF;
  if (kdf_type == 0 && (memory_mib || parallelism || iterations < 5000 || iterations > MAX_ITERATIONS))
    return status;
  /* Bound untrusted work factors before invoking the library. */
  if (kdf_type == 1 && (iterations < 2 || iterations > 10 ||
      memory_mib < 16 || memory_mib > 256 || !parallelism || parallelism > 8))
    return status;
  if (!salt || !password || !password_len || password_len > 4096 ||
      !validation || !data)
    return status;
  salt_len = strnlen(salt, 89);
  if (salt_len > 88) return status;
  status = decode(salt, salt_len, 64, &salt_bytes);
  if (status != PA_BW_OK) goto done;
  if (salt_bytes.length < 16) { status = PA_BW_INVALID; goto done; }
  /* Bitwarden exports use the ASCII base64 salt string, not decoded bytes. */
  if (kdf_type == 0) {
    pbkdf2_hmac_sha256(password_len, password, iterations, salt_len,
                       (const uint8_t *)salt, sizeof key, key);
  } else {
    status = PA_BW_KDF_FAILED;
    if (!gcry_check_version("1.10.0")) goto done;
    params[2] = (unsigned long)memory_mib * 1024ul;
    gcry_md_hash_buffer(GCRY_MD_SHA256, salt_hash, salt, salt_len);
    error = gcry_kdf_open(&handle, GCRY_KDF_ARGON2, GCRY_KDF_ARGON2ID,
                          params, 4, password, password_len,
                          salt_hash, sizeof salt_hash, NULL, 0, NULL, 0);
    if (error) { handle = NULL; goto done; }
    /* NULL thread ops: compute serially, preserving the encoded lane count. */
    if (gcry_kdf_compute(handle, NULL) || gcry_kdf_final(handle, sizeof key, key))
      goto done;
    gcry_kdf_close(handle);
    handle = NULL;
  }
  stretch(key, "enc", enc);
  stretch(key, "mac", mac);
  status = decrypt_string(validation, 64, enc, mac, &check);
  if (status != PA_BW_OK) goto done;
  if (!is_uuid(&check)) { status = PA_BW_AUTH_FAILED; goto done; }
  status = decrypt_string(data, MAX_CIPHER, enc, mac, &plain);
  if (status != PA_BW_OK) goto done;
  if (!plain.length || memchr(plain.bytes, 0, plain.length)) {
    status = PA_BW_INVALID;
    goto done;
  }
  *out = plain;
  memset(&plain, 0, sizeof plain);
done:
  if (handle) gcry_kdf_close(handle);
  explicit_bzero(salt_hash, sizeof salt_hash);
  explicit_bzero(key, sizeof key);
  explicit_bzero(enc, sizeof enc);
  explicit_bzero(mac, sizeof mac);
  pa_bw_plaintext_clear(&salt_bytes);
  pa_bw_plaintext_clear(&check);
  pa_bw_plaintext_clear(&plain);
  return status;
}

/* Preserve the previous PBKDF2-only API for existing callers. */
PaBwResult
pa_bw_decrypt(unsigned kdf_type, unsigned iterations, const char *salt,
              const uint8_t *password, size_t password_len,
              const char *validation, const char *data, PaBwPlaintext *out)
{
  if (kdf_type != 0) return PA_BW_UNSUPPORTED_KDF;
  return pa_bw_decrypt_with_kdf(kdf_type, iterations, 0, 0, salt, password,
                                password_len, validation, data, out);
}
