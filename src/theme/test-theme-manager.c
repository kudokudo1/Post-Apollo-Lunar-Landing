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
static void portable_preview (void)
{
    setup ();
    PaThemeManager *m = open_manager ();
    PaThemePalette draft, custom_theme = original;
    g_autofree gchar *recipe = NULL;
    gsize length;
    gboolean changed = FALSE;
    g_assert_true (g_file_get_contents ("appearance/tests/fixtures/hologram-portable-preview.json", &recipe, &length, NULL));
    g_assert_true (pa_theme_manager_prepare_portable (m, recipe, length, &draft, &changed, NULL));
    g_assert_true (changed);
    g_assert_cmpstr (draft.id, ==, "browser-custom");
    g_assert_cmpint (draft.revision, ==, 1);
    g_assert_cmpstr (draft.colors[5], ==, "#123456");
    g_assert_cmpstr (pa_theme_manager_effective (m)->id, ==, original.id);
    g_assert_true (pa_theme_manager_preview (m, &draft, NULL));
    g_assert_false (pa_theme_manager_prepare_portable (m, recipe, length, &draft, &changed, NULL));
    pa_theme_manager_cancel (m);
    g_assert_cmpstr (pa_theme_manager_effective (m)->colors[5], ==, original.colors[5]);
    g_autofree gchar *path = g_build_filename (dir, ".active.json", NULL);
    g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));

    /* Fixture-only explicit setup of independently authored browser theme:
     * cyan uses an extra slot also referenced by a component, so the existing
     * assignment follows the shared role. An unrelated extra slot remains
     * untouched, as do names and geometry. */
    g_strlcpy (custom_theme.id, "custom-appearance", sizeof custom_theme.id);
    custom_theme.revision = 4;
    custom_theme.extra_count = 2;
    g_strlcpy (custom_theme.colors[12], "#AABBCC", sizeof custom_theme.colors[12]);
    g_strlcpy (custom_theme.colors[13], "#112233", sizeof custom_theme.colors[13]);
    g_strlcpy (custom_theme.slot_names[12], "linked cyan", sizeof custom_theme.slot_names[12]);
    custom_theme.role_slots[5] = 13;
    custom_theme.component_slots[0] = 13;
    custom_theme.component_slots[1] = 14;
    custom_theme.geometry[1] = 4;
    g_assert_true (pa_theme_manager_preview (m, &custom_theme, NULL));
    g_assert_true (pa_theme_manager_apply (m, NULL));
    g_autofree gchar *before = NULL, *after = NULL;
    gsize before_len, after_len;
    g_assert_true (g_file_get_contents (path, &before, &before_len, NULL));
    g_assert_true (pa_theme_manager_prepare_portable (m, recipe, length, &draft, &changed, NULL));
    g_assert_true (changed);
    g_assert_cmpstr (draft.id, ==, custom_theme.id);
    g_assert_cmpint (draft.revision, ==, 5);
    g_assert_cmpstr (draft.colors[5], ==, original.colors[5]);
    g_assert_cmpstr (draft.colors[12], ==, "#123456");
    g_assert_cmpstr (draft.colors[13], ==, "#112233");
    g_assert_cmpstr (draft.slot_names[12], ==, "linked cyan");
    g_assert_cmpint (draft.role_slots[5], ==, 13);
    g_assert_cmpint (draft.component_slots[0], ==, 13);
    g_assert_cmpint (draft.component_slots[1], ==, 14);
    g_assert_cmpint (draft.geometry[1], ==, 4);
    g_assert_true (pa_theme_manager_preview (m, &draft, NULL));
    pa_theme_manager_cancel (m);
    g_assert_cmpstr (pa_theme_manager_effective (m)->colors[12], ==, "#AABBCC");
    g_assert_true (g_file_get_contents (path, &after, &after_len, NULL));
    g_assert_cmpmem (before, before_len, after, after_len);

    custom_theme.role_slots[0] = 13; /* red and cyan share one slot */
    custom_theme.revision++;
    g_assert_true (pa_theme_manager_preview (m, &custom_theme, NULL));
    g_assert_true (pa_theme_manager_apply (m, NULL));
    g_autoptr(GError) error = NULL;
    g_assert_false (pa_theme_manager_prepare_portable (m, recipe, length, &draft, &changed, &error));
    g_assert_cmpstr (error->message, ==, "ALIASED_BROWSER_ROLES_CONFLICT");
    g_assert_cmpstr (pa_theme_manager_effective (m)->colors[12], ==, "#AABBCC");
    g_clear_error (&error);
    g_assert_false (pa_theme_manager_prepare_portable (m, "{\"version\":8}", 13, &draft, &changed, NULL));
    pa_theme_manager_free (m);
    cleanup ();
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
    g_test_add_func ("/manager/portable-preview", portable_preview);
    return g_test_run ();
}
