/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "pa-bitwarden-snapshot.h"
/* Worker-only. Restricted Flatpak Secret portal policy, no shared-keyring
 * fallback. Refuses incomplete metadata. No explicit password retrieval;
 * libsecret may decrypt records internally. */
PaBwSnapshot *pa_bw_snapshot_current(const char *schema, GCancellable *cancel, GError **error);
