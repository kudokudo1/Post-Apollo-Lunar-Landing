/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-preview-adapter.h"
PaBwPreviewEntry *pa_bw_preview_from_rows(const GPtrArray *rows,
                                        const PaBwExistingLogin *existing,
                                        size_t existing_count,
                                        bool snapshot_complete)
{
  g_autofree PaBwPreviewSource *source = NULL;
  if (!snapshot_complete || !rows || rows->len > 10000u) return NULL;
  source = g_try_new0(PaBwPreviewSource, rows->len ? rows->len : 1);
  if (!source) return NULL;
  for (guint i = 0; i < rows->len; i++) {
    const PaBwRow *r = g_ptr_array_index(rows, i);
    if (!r || r->index != i || (unsigned)r->status > PA_BW_ROW_REPROMPT) return NULL;
    source[i] = (PaBwPreviewSource){r->status == PA_BW_ROW_CANDIDATE,
      r->origin, r->username, r->extra_data, r->default_match};
  }
  return pa_bw_preview_build(source, rows->len, existing, existing_count, true);
}
