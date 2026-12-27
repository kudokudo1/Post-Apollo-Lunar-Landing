#include "pa-theme-palette.h"
#include <string.h>
static PaThemePalette original;
static gchar *seed;
static void original_test (void) {
    g_assert_cmpstr (original.id, ==, "original-post-apollo");
    g_assert_cmpstr (original.colors[0], ==, "#D16041");
    g_assert_cmpint (original.revision, ==, 0);
}
static void edit_test (void) {
    PaThemePalette draft;
    g_assert_true (pa_theme_palette_edit (&original, 0, "red", "#ff0000", &draft, NULL));
    g_assert_cmpstr (draft.colors[0], ==, "#FF0000");
    g_assert_cmpint (draft.revision, ==, 1);
    g_assert_cmpstr (original.colors[0], ==, "#D16041");
}
static void no_change (void) {
    PaThemePalette draft;
    g_assert_true (pa_theme_palette_edit (&original, 0, "red", "#d16041", &draft, NULL));
    g_assert_cmpint (draft.revision, ==, 0);
}
static void stale (void) {
    PaThemePalette draft;
    g_assert_false (pa_theme_palette_edit (&original, 4, "red", "#FFFFFF", &draft, NULL));
}
static void invalid_color (void) {
    PaThemePalette draft;
    g_assert_false (pa_theme_palette_edit (&original, 0, "red", "invalid", &draft, NULL));
}
static void overflow (void) {
    PaThemePalette current = original, draft;
    current.revision = PA_THEME_MAX_REVISION;
    g_assert_false (pa_theme_palette_edit (&current, current.revision, "red", "#FFFFFF", &draft, NULL));
}
static void duplicate (void) {
    PaThemePalette draft;
    g_autofree gchar *doc = g_strconcat ("{\"version\":1,", seed + 1, NULL);
    g_assert_false (pa_theme_palette_parse (doc, strlen (doc), &draft, NULL));
}
static void invalid_document (void) {
    PaThemePalette draft;
    const gchar *doc = "{\"version\":2}";
    g_assert_false (pa_theme_palette_parse (doc, strlen (doc), &draft, NULL));
}
static void oversized (void) {
    PaThemePalette draft;
    g_assert_false (pa_theme_palette_parse (seed, PA_THEME_MAX_BYTES + 1, &draft, NULL));
}
int main (int argc, char **argv) {
    g_test_init (&argc, &argv, NULL);
    gsize size;
    g_assert_true (g_file_get_contents ("appearance/themes/original-post-apollo.json", &seed, &size, NULL));
    g_assert_true (pa_theme_palette_parse (seed, size, &original, NULL));
    g_test_add_func ("/theme/original", original_test);
    g_test_add_func ("/theme/edit", edit_test);
    g_test_add_func ("/theme/no-change", no_change);
    g_test_add_func ("/theme/stale", stale);
    g_test_add_func ("/theme/invalid-color", invalid_color);
    g_test_add_func ("/theme/overflow", overflow);
    g_test_add_func ("/theme/duplicate", duplicate);
    g_test_add_func ("/theme/invalid-document", invalid_document);
    g_test_add_func ("/theme/oversized", oversized);
    int result = g_test_run ();
    g_free (seed);
    return result;
}
