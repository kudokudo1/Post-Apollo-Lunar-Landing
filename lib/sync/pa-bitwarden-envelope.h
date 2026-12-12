/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <gio/gio.h>
#include "pa-bitwarden-records.h"

typedef enum {
  PA_BW_OPEN_OK = 0, PA_BW_OPEN_IO, PA_BW_OPEN_LIMIT,
  PA_BW_OPEN_FORMAT, PA_BW_OPEN_UNSUPPORTED, PA_BW_OPEN_AUTH,
  PA_BW_OPEN_CRYPTO, PA_BW_OPEN_PAYLOAD, PA_BW_OPEN_CANCELLED
} PaBwOpenResult;

/* Worker-only operation. Caller owns stream and passphrase; no close, file
 * selection, credential storage, or logging. Output must initially be NULL.
 * Cancellation is checked during I/O and before/after bounded KDF execution;
 * the KDF itself is not interruptible. Rows own sensitive password strings. */
PaBwOpenResult pa_bw_open_stream (GInputStream *stream,
                                 const guint8 *password, gsize password_len,
                                 GCancellable *cancel, GPtrArray **rows);
