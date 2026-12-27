#pragma once
#include "pa-theme-palette.h"

/* Private browser-owned directory; all writers must use this API.
 * These synchronous operations belong on a worker thread in the UI. */
gboolean pa_theme_store_load (const gchar *directory, const gchar *id,
                              PaThemePalette *result, GError **error);
/* NULL expected creates a new custom theme at revision zero.
 * Otherwise compare the entire saved baseline and require a newer revision. */
gboolean pa_theme_store_save (const gchar *directory,
                              const PaThemePalette *expected,
                              const PaThemePalette *draft, GError **error);
gboolean pa_theme_store_duplicate (const gchar *directory,
                                   const PaThemePalette *source,
                                   const gchar *new_id,
                                   PaThemePalette *result, GError **error);

/* B3b active snapshot API: trusted private directory, cooperative writers. */
gboolean pa_theme_store_validate (const PaThemePalette *value,
                                  PaThemePalette *normalized, GError **error);
gboolean pa_theme_store_active_load (const gchar *directory,
                                     PaThemePalette *result, GError **error);
gboolean pa_theme_store_active_save (const gchar *directory,
                                     const PaThemePalette *expected,
                                     const PaThemePalette *value, GError **error);

/* Returns owned array of validated custom theme IDs, sorted by ID. */
GPtrArray *pa_theme_store_list (const gchar *directory, guint *skipped, GError **error);
