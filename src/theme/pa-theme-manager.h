#pragma once
#include "pa-theme-palette.h"

/* One manager per browser profile; synchronous IO belongs off the UI thread.
 * The original is trusted application data, not an imported file. */
typedef struct _PaThemeManager PaThemeManager;
PaThemeManager *pa_theme_manager_new (const gchar *directory,
                                      const PaThemePalette *original,
                                      GError **error);
void pa_theme_manager_free (PaThemeManager *manager);
const PaThemePalette *pa_theme_manager_effective (PaThemeManager *manager);
const PaThemePalette *pa_theme_manager_committed (PaThemeManager *manager);
const gchar *pa_theme_manager_recovery_reason (PaThemeManager *manager);
gboolean pa_theme_manager_preview (PaThemeManager *manager,
                                   const PaThemePalette *draft, GError **error);
/* Prepare a strict portable Hologram v1 recipe against the committed
 * browser theme. Never changes the manager, renderer or profile. A pending
 * local preview or incompatible shared slot mapping is refused. */
gboolean pa_theme_manager_prepare_portable (PaThemeManager *manager,
                                             const gchar *data, gsize length,
                                             PaThemePalette *draft, gboolean *changed,
                                             GError **error);
void pa_theme_manager_cancel (PaThemeManager *manager);
gboolean pa_theme_manager_apply (PaThemeManager *manager, GError **error);
gboolean pa_theme_manager_restore (PaThemeManager *manager, GError **error);
