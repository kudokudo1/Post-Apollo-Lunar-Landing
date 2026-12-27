#include "pa-theme-store.h"
#include <gio/gio.h>
#include <glib/gstdio.h>
#include <string.h>
#include <unistd.h>

static PaThemePalette original;
static gchar *dir;

static void
roundtrip (void)
{
    PaThemePalette first, loaded, edited;
    g_assert_true (pa_theme_store_duplicate (dir, &original, "roundtrip", &first, NULL));
    g_assert_true (pa_theme_store_load (dir, "roundtrip", &loaded, NULL));
    g_assert_cmpstr (loaded.colors[0], ==, original.colors[0]);
    g_assert_true (pa_theme_palette_edit (&loaded, 0, "red", "#ff0000", &edited, NULL));
    g_assert_true (pa_theme_store_save (dir, &loaded, &edited, NULL));
    g_assert_true (pa_theme_store_load (dir, "roundtrip", &first, NULL));
    g_assert_cmpstr (first.colors[0], ==, "#FF0000");
    g_assert_cmpint (first.revision, ==, 1);
}

static void
conflict (void)
{
    PaThemePalette base, a, b, loaded;
    g_assert_true (pa_theme_store_duplicate (dir, &original, "conflict", &base, NULL));
    g_assert_true (pa_theme_palette_edit (&base, 0, "red", "#123456", &a, NULL));
    g_assert_true (pa_theme_palette_edit (&base, 0, "red", "#ABCDEF", &b, NULL));
    g_assert_true (pa_theme_store_save (dir, &base, &a, NULL));
    g_assert_false (pa_theme_store_save (dir, &base, &b, NULL));
    g_assert_true (pa_theme_store_load (dir, "conflict", &loaded, NULL));
    g_assert_cmpstr (loaded.colors[0], ==, "#123456");
}

static void
collision (void)
{
    PaThemePalette copy;
    g_assert_true (pa_theme_store_duplicate (dir, &original, "collision", &copy, NULL));
    g_assert_false (pa_theme_store_duplicate (dir, &original, "collision", &copy, NULL));
}

static void
protected_original (void)
{
    PaThemePalette copy;
    g_assert_false (pa_theme_store_save (dir, NULL, &original, NULL));
    g_assert_false (pa_theme_store_duplicate (dir, &original, original.id, &copy, NULL));
    g_assert_false (pa_theme_store_load (dir, original.id, &copy, NULL));
}

static void
invalid_path (void)
{
    PaThemePalette copy;
    g_assert_false (pa_theme_store_duplicate (dir, &original, "../escape", &copy, NULL));
    g_assert_false (pa_theme_store_load (dir, "../escape", &copy, NULL));
}

static void
corrupt_file (void)
{
    PaThemePalette copy, edited;
    g_autofree gchar *path = g_build_filename (dir, "corrupt.json", NULL);
    g_assert_true (pa_theme_store_duplicate (dir, &original, "corrupt", &copy, NULL));
    g_assert_true (pa_theme_palette_edit (&copy, 0, "red", "#123456", &edited, NULL));
    g_assert_true (g_file_set_contents (path, "broken", -1, NULL));
    g_assert_false (pa_theme_store_load (dir, "corrupt", &copy, NULL));
    g_assert_false (pa_theme_store_save (dir, &copy, &edited, NULL));
    g_autofree gchar *raw = NULL;
    g_assert_true (g_file_get_contents (path, &raw, NULL, NULL));
    g_assert_cmpstr (raw, ==, "broken");
}

static void
symlink_file (void)
{
    PaThemePalette copy;
    g_autofree gchar *target = g_build_filename (dir, "outside", NULL);
    g_autofree gchar *link = g_build_filename (dir, "linked.json", NULL);
    g_assert_true (g_file_set_contents (target, "untouched", -1, NULL));
    g_assert_cmpint (symlink (target, link), ==, 0);
    g_assert_false (pa_theme_store_load (dir, "linked", &copy, NULL));
    g_assert_false (pa_theme_store_duplicate (dir, &original, "linked", &copy, NULL));
    g_autofree gchar *raw = NULL;
    g_assert_true (g_file_get_contents (target, &raw, NULL, NULL));
    g_assert_cmpstr (raw, ==, "untouched");
}

int main (int argc, char **argv)
{
    g_test_init (&argc, &argv, NULL);
    g_autofree gchar *raw = NULL;
    gsize size;
    g_assert_true (g_file_get_contents ("appearance/themes/original-post-apollo.json", &raw, &size, NULL));
    g_assert_true (pa_theme_palette_parse (raw, size, &original, NULL));
    dir = g_dir_make_tmp ("pa-theme-store-XXXXXX", NULL);
    g_assert_nonnull (dir);
    g_test_add_func ("/store/roundtrip", roundtrip);
    g_test_add_func ("/store/conflict", conflict);
    g_test_add_func ("/store/collision", collision);
    g_test_add_func ("/store/protected-original", protected_original);
    g_test_add_func ("/store/invalid-path", invalid_path);
    g_test_add_func ("/store/corrupt-file", corrupt_file);
    g_test_add_func ("/store/symlink-file", symlink_file);
    int result = g_test_run ();
    GDir *entries = g_dir_open (dir, 0, NULL);
    const gchar *name;
    while ((name = g_dir_read_name (entries))) {
        g_autofree gchar *path = g_build_filename (dir, name, NULL);
        g_unlink (path);
    }
    g_dir_close (entries);
    g_rmdir (dir);
    g_free (dir);
    return result;
}
