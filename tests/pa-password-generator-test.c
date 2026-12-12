#include "pa-password-generator.h"
#include <assert.h>
#include <stdio.h>

static ssize_t fail_rng (void *p, size_t n, unsigned int flags)
{
  (void)p; (void)n; (void)flags;
  errno = EIO;
  return -1;
}
static ssize_t reject_then_accept (void *p, size_t n, unsigned int flags)
{
  static unsigned int calls;
  (void)n; (void)flags;
  if (calls++ == 0) { errno = EINTR; return -1; }
  *(unsigned char *)p = calls == 2 ? 255 : 7;
  return 1;
}
static unsigned int classify (char c)
{
  if (c >= 'A' && c <= 'Z') return 1;
  if (c >= 'a' && c <= 'z') return 2;
  if (c >= '0' && c <= '9') return 4;
  if (strchr ("!@#$%^&*()-_=+[]{}:,.?", c)) return 8;
  return 0;
}
int main (void)
{
  char value[PA_PASSWORD_MAX + 1];
  unsigned int lengths[] = {12, 24, 128};
  unsigned int mask, mode, j, k, i, seen, type, index;
  unsigned int total = 0;

  assert (pa_random_index (10, &index, reject_then_accept) && index == 7);
  puts ("PASS: EINTR retry and unbiased index rejection");
  memset (value, 'X', sizeof value);
  assert (!pa_password_generate (value, 11, 15, false));
  assert (!pa_password_generate (value, 129, 15, false));
  assert (!pa_password_generate (value, 24, 0, false));
  assert (!pa_password_generate (value, 24, 16, false));
  puts ("PASS: invalid lengths and class masks refused");
  memset (value, 'X', sizeof value);
  assert (!pa_password_generate_with_rng (value, 24, 15, false, fail_rng));
  for (i = 0; i < sizeof value; i++) assert (!value[i]);
  puts ("PASS: RNG failure leaves empty output");
  for (mask = 1; mask <= 15; mask++) {
    for (mode = 0; mode < 2; mode++) {
      for (j = 0; j < 3; j++) {
        for (k = 0; k < 20; k++) {
          assert (pa_password_generate (value, lengths[j], mask, mode));
          assert (strlen (value) == lengths[j]);
          seen = 0;
          for (i = 0; i < lengths[j]; i++) {
            type = classify (value[i]);
            assert (type && (type & mask));
            assert (!mode || !strchr ("0O1Il|", value[i]));
            seen |= type;
          }
          assert (seen == mask);
          total++;
          pa_password_wipe (value, sizeof value);
        }
      }
    }
  }
  printf ("PASS: %u generated values checked for length, classes and exclusions\n", total);
  return 0;
}
