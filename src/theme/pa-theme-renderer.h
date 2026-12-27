#pragma once
#include <gtk/gtk.h>
#include "pa-theme-palette.h"

/* One provider per display/owner. Call on the GTK main thread. */
typedef struct _PaThemeRenderer PaThemeRenderer;
PaThemeRenderer *pa_theme_renderer_new (GdkDisplay *display);
void pa_theme_renderer_free (PaThemeRenderer *renderer);
gboolean pa_theme_renderer_apply (PaThemeRenderer *renderer,
    const PaThemePalette *palette, GError **error);
/* Existing browser token format, for a later controlled CSS migration. */
gchar *pa_theme_renderer_tokens (const PaThemePalette *palette, GError **error);
