#pragma once
#include "pa-theme-palette.h"

guint pa_theme_asset_count (void);
const gchar *pa_theme_asset_name (guint index);
gchar *pa_theme_asset_render (const gchar *name,
                             const PaThemePalette *palette,
                             GError **error);
