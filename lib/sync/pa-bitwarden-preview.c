/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-preview.h"
#include <stdlib.h>
#include <string.h>

#define MAX_SOURCE 10000u
#define MAX_EXISTING 100000u

typedef struct {
  const char *origin;
  const char *username;
  size_t index;
  bool existing;
} Key;

static int key_cmp(const void *a, const void *b)
{
  const Key *x = a, *y = b;
  int c = strcmp(x->origin, y->origin);
  return c ? c : strcmp(x->username, y->username);
}

PaBwPreviewEntry *pa_bw_preview_build(const PaBwPreviewSource *source,
                                    size_t count,
                                    const PaBwExistingLogin *existing,
                                    size_t existing_count,
                                    bool snapshot_complete)
{
  PaBwPreviewEntry *plan;
  Key *keys;
  size_t used = 0, i, end, n_source, n_existing, j;
  if (!snapshot_complete || count > MAX_SOURCE || existing_count > MAX_EXISTING ||
      (count && !source) || (existing_count && !existing))
    return NULL;
  plan = calloc(count ? count : 1, sizeof *plan);
  keys = calloc(count + existing_count ? count + existing_count : 1, sizeof *keys);
  if (!plan || !keys) goto fail;
  for (i = 0; i < count; i++) {
    plan[i].index = i;
    plan[i].candidate = source[i].candidate;
    plan[i].extra_data = source[i].extra_data;
    plan[i].default_match = source[i].default_match;
    if (!source[i].candidate) continue;
    if (!source[i].origin || !*source[i].origin || strlen(source[i].origin) > 2048 ||
        !source[i].username || !*source[i].username || strlen(source[i].username) > 1024)
      goto fail;
    keys[used++] = (Key){source[i].origin, source[i].username, i, false};
  }
  for (i = 0; i < existing_count; i++) {
    if (!existing[i].origin || !*existing[i].origin) goto fail;
    /* A missing or empty stored username cannot equal a nonempty candidate. */
    if (!existing[i].username || !*existing[i].username) continue;
    keys[used++] = (Key){existing[i].origin, existing[i].username, 0, true};
  }
  qsort(keys, used, sizeof *keys, key_cmp);
  for (i = 0; i < used; i = end) {
    n_source = n_existing = 0;
    for (end = i; end < used && !key_cmp(&keys[i], &keys[end]); end++) {
      if (keys[end].existing) n_existing++;
      else n_source++;
    }
    for (j = i; j < end; j++) {
      if (keys[j].existing) continue;
      plan[keys[j].index].source_conflict = n_source > 1;
      plan[keys[j].index].existing_conflict = n_existing > 0;
    }
  }
  free(keys);
  return plan;
fail:
  free(keys);
  free(plan);
  return NULL;
}

bool pa_bw_preview_can_import(const PaBwPreviewEntry *entry, bool selected,
                              bool match_ack, bool extra_ack)
{
  return entry && entry->candidate && !entry->source_conflict &&
    !entry->existing_conflict && selected && match_ack &&
    (!entry->extra_data || extra_ack);
}
