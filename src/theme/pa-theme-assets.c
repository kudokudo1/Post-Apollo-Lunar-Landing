#include "pa-theme-assets.h"
#include "pa-theme-store.h"
#include <gio/gio.h>
#include <string.h>

typedef struct {
    const gchar *literal;
    gint color_index;
    const gchar *original;
} AssetPart;

typedef struct {
    const gchar *name;
    const AssetPart *parts;
    gsize count;
} AssetTemplate;

#include "pa-theme-asset-data.h"

guint
pa_theme_asset_count (void)
{
    return G_N_ELEMENTS (assets);
}

const gchar *
pa_theme_asset_name (guint index)
{
    return index < G_N_ELEMENTS (assets) ? assets[index].name : NULL;
}

gchar *
pa_theme_asset_render (const gchar *name,
                       const PaThemePalette *palette,
                       GError **error)
{
    PaThemePalette p;
    const AssetTemplate *asset = NULL;
    GString *out;

    if (!name || !palette) {
        g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                             "Missing asset name or palette");
        return NULL;
    }
    if (!pa_theme_store_validate (palette, &p, error))
        return NULL;
    for (guint i = 0; i < G_N_ELEMENTS (assets); i++) {
        if (g_str_equal (name, assets[i].name)) {
            asset = &assets[i];
            break;
        }
    }
    if (!asset) {
        g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                             "Unknown theme asset");
        return NULL;
    }
    out = g_string_new (NULL);
    for (gsize i = 0; i < asset->count; i++) {
        const AssetPart *part = &asset->parts[i];
        g_string_append (out, part->literal);
        if (part->color_index >= 0) {
            guint index = (guint) part->color_index;
            g_assert (index < PA_THEME_COLOR_COUNT);
            g_string_append (out, g_str_equal (p.colors[index], original_colors[index])
                                  ? part->original : p.colors[index]);
        }
    }
    return g_string_free (out, FALSE);
}
