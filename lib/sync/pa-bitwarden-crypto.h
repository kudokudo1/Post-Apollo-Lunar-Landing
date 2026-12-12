/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PA_BITWARDEN_CRYPTO_H
#define PA_BITWARDEN_CRYPTO_H
#include <stddef.h>
#include <stdint.h>

typedef enum {
  PA_BW_OK = 0,
  PA_BW_INVALID,
  PA_BW_UNSUPPORTED_KDF,
  PA_BW_AUTH_FAILED,
  PA_BW_NO_MEMORY,
  PA_BW_KDF_FAILED
} PaBwResult;

typedef struct {
  uint8_t *bytes;
  size_t length;
  size_t allocation;
} PaBwPlaintext;

/* Internal compatibility core, not a file importer. Caller must validate JSON
 * envelope types/duplicate keys and mode flags before invoking it. Output must
 * be zero-initialized; clear with pa_bw_plaintext_clear on every exit path.
 * Passphrase is borrowed; caller owns its lifetime and clearing. */
PaBwResult pa_bw_decrypt(unsigned kdf_type, unsigned iterations,
                        const char *salt, const uint8_t *password,
                        size_t password_len, const char *validation,
                        const char *data, PaBwPlaintext *out);
/* Extended API: memory_mib and parallelism must be zero for PBKDF2.
 * Argon2id uses v1.3 and SHA-256 of the ASCII export salt. Call from a
 * bounded worker, not the GTK event loop. Initialize Libgcrypt before
 * starting threads in the final application integration. */
PaBwResult pa_bw_decrypt_with_kdf(unsigned kdf_type, unsigned iterations,
                        unsigned memory_mib, unsigned parallelism,
                        const char *salt, const uint8_t *password,
                        size_t password_len, const char *validation,
                        const char *data, PaBwPlaintext *out);
void pa_bw_plaintext_clear(PaBwPlaintext *plain);
#endif
