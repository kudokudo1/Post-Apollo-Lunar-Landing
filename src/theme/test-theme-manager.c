#include "pa-theme-manager.h"
#include "pa-theme-store.h"
#include <gio/gio.h>
#include <glib/gstdio.h>
#include <string.h>

static PaThemePalette original;
static gchar *dir;
static PaThemeManager *open_manager (void)
{
    PaThemeManager *m = pa_theme_manager_new (dir, &original, NULL);
    g_assert_nonnull (m);
    return m;
}
static void setup (void)
{
    dir = g_dir_make_tmp ("pa-theme-active-XXXXXX", NULL);
    g_assert_nonnull (dir);
}
static void cleanup (void)
{
    GDir *d = g_dir_open (dir, 0, NULL);
    const gchar *name;
    while ((name = g_dir_read_name (d))) {
        g_autofree gchar *p = g_build_filename (dir, name, NULL);
        g_assert_cmpint (g_unlink (p), ==, 0);
    }
    g_dir_close (d);
    g_assert_cmpint (g_rmdir (dir), ==, 0);
    g_free (dir);
}
static PaThemePalette custom (void)
{
    PaThemePalette p, draft;
    g_assert_true (pa_theme_store_duplicate (dir, &original, "custom", &p, NULL));
    g_assert_true (pa_theme_palette_edit (&p, 0, "red", "#FF0000", &draft, NULL));
    return draft;
}
static void preview_cancel (void)
{
    setup ();
    PaThemeManager *m = open_manager ();
    PaThemePalette p = custom ();
    g_assert_null (pa_theme_manager_recovery_reason (m));
    g_assert_true (pa_theme_manager_preview (m, &p, NULL));
    g_assert_cmpstr (pa_theme_manager_effective (m)->colors[0], ==, "#FF0000");
    g_assert_cmpstr (pa_theme_manager_committed (m)->id, ==, original.id);
    pa_theme_manager_cancel (m);
    g_assert_cmpstr (pa_theme_manager_effective (m)->id, ==, original.id);
    g_autofree gchar *path = g_build_filename (dir, ".active.json", NULL);
    g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
    pa_theme_manager_free (m); cleanup ();
}
static void apply_restart_restore (void)
{
    setup ();
    PaThemeManager *m = open_manager ();
    PaThemePalette p = custom (), stored;
    g_assert_true (pa_theme_manager_preview (m, &p, NULL));
    g_assert_true (pa_theme_manager_apply (m, NULL));
    pa_theme_manager_free (m);
    m = open_manager ();
    g_assert_cmpstr (pa_theme_manager_effective (m)->colors[0], ==, "#FF0000");
    g_assert_true (pa_theme_store_load (dir, "custom", &stored, NULL));
    g_assert_cmpstr (stored.colors[0], ==, original.colors[0]);
    g_assert_true (pa_theme_manager_restore (m, NULL));
    pa_theme_manager_free (m);
    m = open_manager ();
    g_assert_cmpstr (pa_theme_manager_effective (m)->id, ==, original.id);
    g_assert_true (pa_theme_store_load (dir, "custom", &stored, NULL));
    pa_theme_manager_free (m); cleanup ();
}
static void competing_managers (void)
{
    setup ();
    PaThemeManager *a = open_manager (), *b = open_manager ();
    PaThemePalette p = custom ();
    g_assert_true (pa_theme_manager_preview (a, &p, NULL));
    g_assert_true (pa_theme_manager_apply (a, NULL));
    g_assert_false (pa_theme_manager_restore (b, NULL));
    pa_theme_manager_free (b);
    b = open_manager ();
    g_assert_true (pa_theme_manager_restore (a, NULL));
    g_assert_false (pa_theme_manager_restore (b, NULL));
    pa_theme_manager_free (a); pa_theme_manager_free (b); cleanup ();
}
static void corrupt_fallback (void)
{
    setup ();
    g_autofree gchar *path = g_build_filename (dir, ".active.json", NULL);
    g_assert_true (g_file_set_contents (path, "broken", -1, NULL));
    PaThemeManager *m = open_manager ();
    g_assert_nonnull (pa_theme_manager_recovery_reason (m));
    g_assert_cmpstr (pa_theme_manager_effective (m)->id, ==, original.id);
    g_assert_false (pa_theme_manager_restore (m, NULL));
    g_autofree gchar *raw = NULL;
    g_assert_true (g_file_get_contents (path, &raw, NULL, NULL));
    g_assert_cmpstr (raw, ==, "broken");
    pa_theme_manager_free (m); cleanup ();
}
static void protected_builtin (void)
{
    setup ();
    PaThemeManager *m = open_manager ();
    PaThemePalette draft;
    g_assert_true (pa_theme_palette_edit (&original, 0, "red", "#FF0000", &draft, NULL));
    g_assert_false (pa_theme_manager_preview (m, &draft, NULL));
    g_assert_false (pa_theme_manager_apply (m, NULL));
    g_assert_cmpstr (pa_theme_manager_effective (m)->colors[0], ==, original.colors[0]);
    pa_theme_manager_free (m); cleanup ();
}
int main (int argc, char **argv)
{
    g_test_init (&argc, &argv, NULL);
    g_autofree gchar *raw = NULL;
    gsize length;
    g_assert_true (g_file_get_contents ("appearance/themes/original-post-apollo.json", &raw, &length, NULL));
    g_assert_true (pa_theme_palette_parse (raw, length, &original, NULL));
    g_test_add_func ("/manager/preview-cancel", preview_cancel);
    g_test_add_func ("/manager/apply-restart-restore", apply_restart_restore);
    g_test_add_func ("/manager/competing-managers", competing_managers);
    g_test_add_func ("/manager/corrupt-fallback", corrupt_fallback);
    g_test_add_func ("/manager/protected-builtin", protected_builtin);
    return g_test_run ();
}
