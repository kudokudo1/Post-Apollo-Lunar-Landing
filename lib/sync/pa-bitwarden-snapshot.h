/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <gio/gio.h>
#include "pa-bitwarden-preview.h"

typedef struct {
  PaBwExistingLogin *logins;
  gsize count;
} PaBwSnapshot;

/* Worker-only. Caller supplies an authorized session-bus connection and the
 * exact browser schema name from its credential manager. No service activation,
 * unlock, secret retrieval, or mutation. NULL on any incomplete read. */
PaBwSnapshot *pa_bw_snapshot_read(GDBusConnection *bus, const char *schema,
                                  GCancellable *cancel, GError **error);
void pa_bw_snapshot_free(PaBwSnapshot *snapshot);
G_DEFINE_AUTOPTR_CLEANUP_FUNC(PaBwSnapshot, pa_bw_snapshot_free)
