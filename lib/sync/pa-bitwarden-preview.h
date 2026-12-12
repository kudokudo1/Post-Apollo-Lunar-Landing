/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdbool.h>
#include <stddef.h>

/* Borrowed metadata only; passwords are never passed to this component. */
typedef struct {
  bool candidate;
  const char *origin;
  const char *username;
  bool extra_data;
  bool default_match;
} PaBwPreviewSource;

typedef struct {
  const char *origin;
  const char *username;
} PaBwExistingLogin;

typedef struct {
  size_t index;
  bool candidate;
  bool source_conflict;
  bool existing_conflict;
  bool extra_data;
  bool default_match;
} PaBwPreviewEntry;

/* Caller must have a successful, complete metadata-only snapshot, NOT an
 * empty list returned on error. Borrow input strings during this call only.
 * Output is in source order, contains no credential strings, and is freed
 * with free(). NULL on failure. A successful empty plan is non-NULL. */
PaBwPreviewEntry *pa_bw_preview_build(const PaBwPreviewSource *source,
                                    size_t count,
                                    const PaBwExistingLogin *existing,
                                    size_t existing_count,
                                    bool snapshot_complete);
/* A UI gate only, not authorization to write. Recheck storage immediately
 * before each acknowledged create. All candidates require acknowledgment of
 * origin-only matching; password-only loss requires separate acknowledgment. */
bool pa_bw_preview_can_import(const PaBwPreviewEntry *entry, bool selected,
                              bool match_ack, bool extra_ack);
