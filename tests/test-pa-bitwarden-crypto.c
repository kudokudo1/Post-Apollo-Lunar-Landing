/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Fixed synthetic interoperability vectors generated independently using
 * Python hashlib/hmac and cryptography AES. No real vault data. */
#include "pa-bitwarden-crypto.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static const char fixture_salt[] = "AAECAwQFBgcICQoLDA0ODw==";
static const char fixture_password[] = "fixture-export-passphrase";
static const char fixture_plaintext[] = "{\"encrypted\":false,\"folders\":[],\"items\":[{\"type\":1,\"login\":{\"username\":\"fixture\",\"password\":\"fictional-only\",\"uris\":[{\"uri\":\"https://example.invalid\"}]}}]}";
static const char fixture_validation[] = "2.EBESExQVFhcYGRobHB0eHw==|GTCMpcrTHkb2uPkNEj4VomwqT/Z4Uf3B2g9PbhJ3A7i1PgWcBY9x4sc8voX0E8fF|CwgNP3exlXzOLUyuUXV2k2jfuqwMpcb6UDjw1gEhLHE=";
static const char fixture_data[] = "2.ICEiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=";
static const char fixture_tamper_iv[] = "2.ACEiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=";
static const char fixture_tamper_ct[] = "2.ICEiIyQlJicoKSorLC0uLw==|A63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=";
static const char fixture_tamper_mac[] = "2.ICEiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|ABxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=";
static const char fixture_invalid_padding[] = "2.MDEyMzQ1Njc4OTo7PD0+Pw==|ZaGoDgY5ycsg12GfMJ96xA==|r+MraiUdqYobnYqwW+rIZBWVG3VliNNRgtArw6bKWPY=";
static const char fixture_invalid_uuid[] = "2.QEFCQ0RFRkdISUpLTE1OTw==|Od/DvF+xMEZ4xkmU5P5lwg==|vJ03FD/jrk7wUytjwwRew1Mehm684grd5Byq4XfQn3s=";
static const char fixture_embedded_nul[] = "2.UFFSU1RVVldYWVpbXF1eXw==|lnZZytSycj7D0QF9wgNzrg==|Nt8sSH8XKv/gpflrFHd+54+j3JyeryBsDFTCXtuzF/o=";
static const char fixture_empty_data[] = "2.YGFiY2RlZmdoaWprbG1ubw==|NxMTgdlVqocgmX4jUgRqiA==|wXoml1f4b9+RGw90P73svapNhAUwQFnlaRalxTt8QuU=";
static const char fixture_wrong_salt[] = "AQIDBAUGBwgJCgsMDQ4PEA==";
static const char fixture_malformed[] = "2.ICEiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=|extra";
static const char fixture_wrong_type[] = "0.ICEiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=";
static const char fixture_noncanonical[] = "2.I EiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=";

static void expect(const char *name, PaBwResult expected, unsigned kdf,
                   unsigned iterations, const char *salt, const char *pw,
                   const char *validation, const char *data)
{
  PaBwPlaintext out = {0};
  PaBwResult got = pa_bw_decrypt(kdf, iterations, salt,
                    (const uint8_t *)pw, strlen(pw), validation, data, &out);
  if (got != expected) {
    fprintf(stderr, "FAIL: %s (expected %d, got %d)\n", name, expected, got);
    exit(1);
  }
  if (expected == PA_BW_OK) {
    assert(out.length == strlen(fixture_plaintext));
    assert(memcmp(out.bytes, fixture_plaintext, out.length) == 0);
    assert(out.bytes[out.length] == 0);
  } else {
    assert(!out.bytes && !out.length && !out.allocation);
  }
  pa_bw_plaintext_clear(&out);
  assert(!out.bytes && !out.length && !out.allocation);
  pa_bw_plaintext_clear(&out);
  printf("PASS: %s\n", name);
}
/* Independent Argon2id v1.3 vectors; generated with libargon2, not Libgcrypt. */
static const char arg_validation[] = "2.EBESExQVFhcYGRobHB0eHw==|88ixzqHLNyBOPJ3YGHnhYVL/Zhp0GjLfFJcgL6qlsOmBZsUIj9U42ojeDHZcPrAP|Bhns4OqoByg6eR8MGxWyb0S8KPZDV3hmBtZNuPF0mxs=";
static const char arg_data[] = "2.ICEiIyQlJicoKSorLC0uLw==|lO/c1WfnNOW+ABC9UJeT9lVHZlsuph5SfqFH3J/R/rQeKlL61gpgKiYO6AolC9kO2HzNiwno6NmkWfTrI/mt0O0AkOBSqHrNJMzdhguAky/eIu9W6N7fzRtEQGh+RB+9K+lCWhS1PfzlE4e91vV4op0dn9vWfBd7oppwk5PREXAY26+HZrZvjZYKBoKj98dc/NPhYA14q324gk10esqOqA==|lh00LP6DjPmC1u7aeK8OVensQvQ8nc5AevqecqvfpcA=";
static const char arg_tampered[] = "2.ICEiIyQlJicoKSorLC0uLw==|lO/c1WfnNOW+ABC9UJeT9lVHZlsuph5SfqFH3J/R/rQeKlL61gpgKiYO6AolC9kO2HzNiwno6NmkWfTrI/mt0O0AkOBSqHrNJMzdhguAky/eIu9W6N7fzRtEQGh+RB+9K+lCWhS1PfzlE4e91vV4op0dn9vWfBd7oppwk5PREXAY26+HZrZvjZYKBoKj98dc/NPhYA14q324gk10esqOqA==|Ah00LP6DjPmC1u7aeK8OVensQvQ8nc5AevqecqvfpcA=";
static const char arg_validation_2[] = "2.EBESExQVFhcYGRobHB0eHw==|tHiue6gH4UguEXJfeKbl2H+ntecYdkB7D1vjHmylMLq0zu4UkuLiqgQ6of7Kjz63|NJ2bUXcvTdcci9ehAtv7G6wudB3U+8w4fR5U2mRB2r4=";
static const char arg_data_2[] = "2.ICEiIyQlJicoKSorLC0uLw==|OWjhI4odSk+aZKkPMhPjpHKSCC6C1yjXArUaA17zXaMr7aUl8j/UsqxGclYQjgBjg3wfgKg7xOMpcMBoLCcmz+VG9CPANRyDR8+VfSEsHavPSVSfUeKuTBk2snN9gXt+T+GNMnE9yfI6wTYs187z7uNQwhtMRXtH6pO62M3IRJJm+XP794EtmbxY1iicw8P1iKWPSDJgOPYK31FNEqNd3g==|5sVtarUbm6eHHhhL7tbJgZnnPLYMnmQ85m5QkYoQpRU=";
static void expect_arg(const char *name, PaBwResult expected, unsigned kdf,
                       unsigned rounds, unsigned mem, unsigned lanes,
                       const char *salt, const char *pw, const char *validation,
                       const char *data)
{
  PaBwPlaintext out = {0};
  PaBwResult got = pa_bw_decrypt_with_kdf(kdf, rounds, mem, lanes, salt,
                    (const uint8_t *)pw, strlen(pw), validation, data, &out);
  if (got != expected) {
    fprintf(stderr, "FAIL: %s (expected %d, got %d)\n", name, expected, got);
    exit(1);
  }
  if (expected == PA_BW_OK) {
    assert(out.length == strlen(fixture_plaintext));
    assert(memcmp(out.bytes, fixture_plaintext, out.length) == 0);
    assert(out.bytes[out.length] == 0);
  } else {
    assert(!out.bytes && !out.length && !out.allocation);
  }
  pa_bw_plaintext_clear(&out);
  assert(!out.bytes && !out.length && !out.allocation);
  printf("PASS: %s\n", name);
}
int main(void)
{
  const unsigned rounds = 600000;
  expect("independent PBKDF2/AES/HMAC vector", PA_BW_OK, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_data);
  expect("incorrect export password", PA_BW_AUTH_FAILED, 0, rounds, fixture_salt, "wrong-fixture-only", fixture_validation, fixture_data);
  expect("changed salt", PA_BW_AUTH_FAILED, 0, rounds, fixture_wrong_salt, fixture_password, fixture_validation, fixture_data);
  expect("modified IV rejected", PA_BW_AUTH_FAILED, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_tamper_iv);
  expect("modified ciphertext rejected", PA_BW_AUTH_FAILED, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_tamper_ct);
  expect("modified MAC rejected", PA_BW_AUTH_FAILED, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_tamper_mac);
  expect("authenticated invalid padding rejected", PA_BW_AUTH_FAILED, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_invalid_padding);
  expect("invalid validation record rejected", PA_BW_AUTH_FAILED, 0, rounds, fixture_salt, fixture_password, fixture_invalid_uuid, fixture_data);
  expect("embedded NUL rejected", PA_BW_INVALID, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_embedded_nul);
  expect("empty payload rejected", PA_BW_INVALID, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_empty_data);
  expect("malformed cipher string rejected", PA_BW_INVALID, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_malformed);
  expect("unauthenticated cipher type rejected", PA_BW_INVALID, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_wrong_type);
  expect("noncanonical base64 rejected", PA_BW_INVALID, 0, rounds, fixture_salt, fixture_password, fixture_validation, fixture_noncanonical);
  expect("empty password refused", PA_BW_INVALID, 0, rounds, fixture_salt, "", fixture_validation, fixture_data);
  expect("excessive KDF work refused", PA_BW_INVALID, 0, 2000001, fixture_salt, fixture_password, fixture_validation, fixture_data);
  expect("insufficient KDF work refused", PA_BW_INVALID, 0, 4999, fixture_salt, fixture_password, fixture_validation, fixture_data);
  expect("Argon2id unsupported, no fallback", PA_BW_UNSUPPORTED_KDF, 1, rounds, fixture_salt, fixture_password, fixture_validation, fixture_data);
  expect_arg("Argon2id 64 MiB, 3 rounds, 4 lanes", PA_BW_OK, 1, 3, 64, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id 32 MiB, 6 rounds, 1 lane", PA_BW_OK, 1, 6, 32, 1, fixture_salt, fixture_password, arg_validation_2, arg_data_2);
  expect_arg("Argon2id wrong password", PA_BW_AUTH_FAILED, 1, 3, 64, 4, fixture_salt, "wrong-fixture", arg_validation, arg_data);
  expect_arg("Argon2id wrong salt", PA_BW_AUTH_FAILED, 1, 3, 64, 4, fixture_wrong_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id modified MAC", PA_BW_AUTH_FAILED, 1, 3, 64, 4, fixture_salt, fixture_password, arg_validation, arg_tampered);
  expect_arg("Argon2id changed lane count", PA_BW_AUTH_FAILED, 1, 3, 64, 2, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id changed iteration count", PA_BW_AUTH_FAILED, 1, 2, 64, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id changed memory cost", PA_BW_AUTH_FAILED, 1, 3, 32, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id excessive memory", PA_BW_INVALID, 1, 3, 257, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id insufficient memory", PA_BW_INVALID, 1, 3, 15, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id excessive iterations", PA_BW_INVALID, 1, 11, 64, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id insufficient iterations", PA_BW_INVALID, 1, 1, 64, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id excessive lanes", PA_BW_INVALID, 1, 3, 64, 9, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id zero lanes", PA_BW_INVALID, 1, 3, 64, 0, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id overflow memory rejected", PA_BW_INVALID, 1, 3, 4294967295, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Argon2id overflow lanes rejected", PA_BW_INVALID, 1, 3, 64, 4294967295, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("Unknown KDF rejected", PA_BW_UNSUPPORTED_KDF, 2, 3, 64, 4, fixture_salt, fixture_password, arg_validation, arg_data);
  expect_arg("PBKDF2 with Argon2 parameters rejected", PA_BW_INVALID, 0, 600000, 64, 4, fixture_salt, fixture_password, fixture_validation, fixture_data);
  puts("PASS: 35 synthetic compatibility checks; no credential storage accessed");
  return 0;
}
