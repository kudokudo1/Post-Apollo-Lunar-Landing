/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <glib.h>

typedef enum {
  PA_BW_ROW_CANDIDATE, PA_BW_ROW_NOT_LOGIN, PA_BW_ROW_MALFORMED,
  PA_BW_ROW_SHARED_OR_DELETED, PA_BW_ROW_MULTIPLE_URIS,
  PA_BW_ROW_UNSUPPORTED_URI, PA_BW_ROW_MATCH_POLICY, PA_BW_ROW_REPROMPT
} PaBwRowStatus;

typedef struct {
  guint index;
  PaBwRowStatus status;
  gboolean extra_data; /* Password-only migration omits other vault fields. */
  gboolean default_match; /* Original default matching setting is unknown. */
  char *origin;
  char *username;
  char *password;
} PaBwRow;

/* Internal payload parser, not an importer. Input is borrowed authenticated
 * plaintext, not the encrypted envelope. Return NULL on invalid document;
 * otherwise one row per item. Free using g_ptr_array_unref. No I/O. */
GPtrArray *pa_bw_parse_records (const guint8 *data, gsize length);
