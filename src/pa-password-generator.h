/* Post Apollo P3d: local password generation, no credential-store access. */
#pragma once
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <sys/random.h>

#define PA_PASSWORD_MIN 12u
#define PA_PASSWORD_MAX 128u
#define PA_PASSWORD_ALL 15u

static inline void
pa_password_wipe (void *data, size_t n)
{
  volatile unsigned char *p = data;
  while (n--)
    *p++ = 0;
}

typedef ssize_t (*PaRandomRead) (void *, size_t, unsigned int);

static inline bool
pa_random_index (unsigned int count, unsigned int *index, PaRandomRead random_read)
{
  unsigned char byte;
  unsigned int limit;
  unsigned int tries;
  ssize_t n;

  if (!count || count > 256 || !index || !random_read)
    return false;
  limit = 256u - 256u % count;
  for (tries = 0; tries < 1024; tries++) {
    n = random_read (&byte, 1, 0);
    if (n < 0 && errno == EINTR)
      continue;
    if (n != 1)
      return false;
    if (byte < limit) {
      *index = byte % count;
      return true;
    }
  }
  return false;
}

static inline bool
pa_password_generate_with_rng (char out[PA_PASSWORD_MAX + 1],
                               unsigned int length,
                               unsigned int mask,
                               bool exclude_ambiguous,
                               PaRandomRead random_read)
{
  static const char *const groups[] = {
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789", "!@#$%^&*()-_=+[]{}:,.?"
  };
  static const char ambiguous[] = "0O1Il|";
  char alphabet[128];
  unsigned int classes[128];
  unsigned int count = 0;
  unsigned int seen;
  unsigned int group, i, attempt, index;
  const char *p;

  if (!out)
    return false;
  pa_password_wipe (out, PA_PASSWORD_MAX + 1);
  if (length < PA_PASSWORD_MIN || length > PA_PASSWORD_MAX ||
      !mask || (mask & ~PA_PASSWORD_ALL) || !random_read)
    return false;
  for (group = 0; group < 4; group++) {
    if (!(mask & (1u << group)))
      continue;
    for (p = groups[group]; *p; p++) {
      if (exclude_ambiguous && strchr (ambiguous, *p))
        continue;
      alphabet[count] = *p;
      classes[count++] = 1u << group;
    }
  }
  /* Uniformly sample full strings, rejecting any missing a selected class. */
  for (attempt = 0; attempt < 1024; attempt++) {
    seen = 0;
    for (i = 0; i < length; i++) {
      if (!pa_random_index (count, &index, random_read))
        goto fail;
      out[i] = alphabet[index];
      seen |= classes[index];
    }
    if (seen == mask) {
      out[length] = '\0';
      return true;
    }
  }
fail:
  pa_password_wipe (out, PA_PASSWORD_MAX + 1);
  return false;
}

static inline bool
pa_password_generate (char out[PA_PASSWORD_MAX + 1], unsigned int length,
                      unsigned int mask, bool exclude_ambiguous)
{
  return pa_password_generate_with_rng (out, length, mask, exclude_ambiguous, getrandom);
}
