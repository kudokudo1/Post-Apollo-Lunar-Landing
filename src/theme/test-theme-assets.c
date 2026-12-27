#include "pa-theme-assets.h"
#include <gio/gio.h>
#include <string.h>

int
main (int argc, char **argv)
{
    PaThemePalette original, changed, invalid;
    g_autofree gchar *seed = NULL;
    gsize size;
    g_autoptr(GError) error = NULL;
    g_autofree gchar *output = NULL;
    guint count;

    if (argc != 2) return 1;
    g_assert_true (g_file_get_contents ("appearance/themes/original-post-apollo.json", &seed, &size, NULL));
    g_assert_true (pa_theme_palette_parse (seed, size, &original, NULL));
    changed = original;
    g_strlcpy (changed.id, "asset-test", sizeof changed.id);
    changed.revision = 1;
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++)
        g_snprintf (changed.colors[i], sizeof changed.colors[i], "#%02X0203", i + 1);
    count = pa_theme_asset_count ();
    g_assert_cmpuint (count, >=, 3);
    for (guint i = 0; i < count; i++) {
        const gchar *name = pa_theme_asset_name (i);
        g_autofree gchar *source = NULL;
        g_autofree gchar *expected = NULL;
        g_autofree gchar *actual = NULL;
        g_autofree gchar *number = g_strdup_printf ("%u", i);
        g_autofree gchar *path = g_build_filename (argv[1], number, NULL);
        gsize source_length, expected_length;
        g_assert_true (g_file_get_contents (name, &source, &source_length, NULL));
        g_assert_true (g_file_get_contents (path, &expected, &expected_length, NULL));
        actual = pa_theme_asset_render (name, &original, &error);
        g_assert_no_error (error);
        g_assert_nonnull (actual);
        g_assert_cmpmem (actual, strlen (actual), source, source_length);
        g_clear_pointer (&actual, g_free);
        actual = pa_theme_asset_render (name, &changed, &error);
        g_assert_no_error (error);
        g_assert_nonnull (actual);
        g_assert_cmpmem (actual, strlen (actual), expected, expected_length);
        g_print ("PASS: %s (original + alternate)\n", name);
    }
    invalid = original;
    g_strlcpy (invalid.colors[0], "invalid", sizeof invalid.colors[0]);
    output = pa_theme_asset_render (pa_theme_asset_name (0), &invalid, &error);
    g_assert_null (output);
    g_assert_nonnull (error);
    g_clear_error (&error);
    output = pa_theme_asset_render ("../../unknown", &original, &error);
    g_assert_null (output);
    g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
    g_assert_null (pa_theme_asset_name (count));
    g_print ("PASS: %u assets; invalid palette and unknown asset refused.\n", count);
    return 0;
}
