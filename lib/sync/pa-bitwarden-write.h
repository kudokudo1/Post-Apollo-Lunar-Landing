/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <gio/gio.h>
#include "ephy-password-manager.h"
#include "pa-bitwarden-preview-adapter.h"
/* Main-context only. Rows must be the immutable authenticated parser output
 * from the reviewed preview; this API retains a reference until completion.
 * One explicitly selected row per call. Cancellation only before the write
 * starts; an acknowledged write must never be reported as cancelled. */
void pa_bw_write_one_async(EphyPasswordManager *manager, GPtrArray *rows,
                           const PaBwPreviewEntry *reviewed, gboolean selected,
                           gboolean match_ack, gboolean extra_ack,
                           GCancellable *cancel, GAsyncReadyCallback callback,
                           gpointer user_data);
gboolean pa_bw_write_one_finish(EphyPasswordManager *manager, GAsyncResult *result,
                               GError **error);
