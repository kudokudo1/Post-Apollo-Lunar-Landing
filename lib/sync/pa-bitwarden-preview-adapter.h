/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "pa-bitwarden-records.h"
#include "pa-bitwarden-preview.h"
/* Keep the original parser rows for the UI's skip reasons. This adapter
 * borrows metadata only; the resulting plan is freed with free(). */
PaBwPreviewEntry *pa_bw_preview_from_rows(const GPtrArray *rows,
                                        const PaBwExistingLogin *existing,
                                        size_t existing_count,
                                        bool snapshot_complete);
