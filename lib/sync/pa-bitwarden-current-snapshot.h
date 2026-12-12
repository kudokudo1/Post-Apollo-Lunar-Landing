/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "pa-bitwarden-snapshot.h"
/* Worker-only. Uses the same libsecret backend as native writes. On the
 * file backend, unfiltered metadata discovery refuses ambiguous entries.
 * No explicit password retrieval; libsecret may decrypt records internally. */
PaBwSnapshot *pa_bw_snapshot_current(const char *schema, GCancellable *cancel, GError **error);
