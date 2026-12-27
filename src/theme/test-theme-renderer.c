#include "pa-theme-renderer.h"
#include "pa-theme-manager.h"
#include <glib/gstdio.h>
#include <string.h>

typedef struct {
    PaThemeManager *manager;
    PaThemeRenderer *renderer;
    GtkWidget *entry, *status;
    GtkDropDown *selector;
} Pilot;

static void settle (void)
{
    for (guint i = 0; i < 25; i++) {
        for (guint j = 0; j < 30 && g_main_context_pending (NULL); j++)
            g_main_context_iteration (NULL, FALSE);
        g_usleep (4000);
    }
}
static void check_color (GtkWidget *widget, const gchar *hex)
{
    GdkRGBA expected, observed;
    g_assert_true (gdk_rgba_parse (&expected, hex));
    settle ();
    gtk_widget_get_color (widget, &observed);
    g_assert_cmpfloat_with_epsilon (observed.red, expected.red, .005);
    g_assert_cmpfloat_with_epsilon (observed.green, expected.green, .005);
    g_assert_cmpfloat_with_epsilon (observed.blue, expected.blue, .005);
    g_assert_cmpfloat_with_epsilon (observed.alpha, expected.alpha, .005);
}
static gboolean close_window (GtkWindow *window, gpointer data)
{
    (void) window;
    g_main_loop_quit (data);
    return TRUE;
}
static void preview (GtkButton *button, gpointer data)
{
    (void)button;
    Pilot *p = data;
    guint index = gtk_drop_down_get_selected (p->selector);
    if (index >= PA_THEME_COLOR_COUNT) return;
    PaThemePalette current = *pa_theme_manager_effective (p->manager), draft;
    if (g_str_equal (current.id, "original-post-apollo")) {
        g_strlcpy (current.id, "pilot-preview", sizeof current.id);
        current.revision = 0;
    }
    g_autoptr(GError) error = NULL;
    if (!pa_theme_palette_edit (&current, current.revision, pa_theme_color_names[index],
          gtk_editable_get_text (GTK_EDITABLE (p->entry)), &draft, &error) ||
        !pa_theme_renderer_apply (p->renderer, &draft, &error) ||
        !pa_theme_manager_preview (p->manager, &draft, &error)) {
        pa_theme_renderer_apply (p->renderer, pa_theme_manager_effective (p->manager), NULL);
        gtk_label_set_text (GTK_LABEL (p->status), error ? error->message : "Preview failed");
        return;
    }
    gtk_label_set_text (GTK_LABEL (p->status), "Preview active (not saved)");
}
static void cancel (GtkButton *button, gpointer data)
{
    (void)button;
    Pilot *p = data;
    pa_theme_manager_cancel (p->manager);
    g_assert_true (pa_theme_renderer_apply (p->renderer, pa_theme_manager_effective (p->manager), NULL));
    gtk_label_set_text (GTK_LABEL (p->status), "Original restored");
}
static void selected (GObject *object, GParamSpec *spec, gpointer data)
{
    (void)object; (void)spec;
    Pilot *p = data;
    guint i = gtk_drop_down_get_selected (p->selector);
    if (i < PA_THEME_COLOR_COUNT)
        gtk_editable_set_text (GTK_EDITABLE (p->entry), pa_theme_manager_effective (p->manager)->colors[i]);
}
int main (int argc, char **argv)
{
    gboolean interactive = argc > 1 && g_str_equal (argv[1], "--preview");
    if (!gtk_init_check ()) { g_printerr ("FAIL: no GTK display available.\n"); return 1; }
    g_autofree gchar *raw = NULL;
    gsize len;
    PaThemePalette original, draft, invalid;
    g_assert_true (g_file_get_contents ("appearance/themes/original-post-apollo.json", &raw, &len, NULL));
    g_assert_true (pa_theme_palette_parse (raw, len, &original, NULL));
    g_autofree gchar *dir = g_dir_make_tmp ("pa-theme-pilot-XXXXXX", NULL);
    g_assert_nonnull (dir);
    Pilot p = {0};
    p.manager = pa_theme_manager_new (dir, &original, NULL);
    g_assert_nonnull (p.manager);
    p.renderer = pa_theme_renderer_new (gdk_display_get_default ());
    g_assert_true (pa_theme_renderer_apply (p.renderer, &original, NULL));
    g_autofree gchar *tokens = pa_theme_renderer_tokens (&original, NULL);
    g_assert_nonnull (tokens);
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++) {
        g_autofree gchar *line = g_strdup_printf ("@define-color pa_%s %s;", pa_theme_color_names[i], original.colors[i]);
        g_assert_nonnull (strstr (tokens, line));
    }
    GtkWidget *window = gtk_window_new ();
    g_object_ref_sink (window);
    gtk_window_set_title (GTK_WINDOW (window), "Post Apollo // Theme renderer pilot");
    gtk_window_set_default_size (GTK_WINDOW (window), 470, 430);
    GtkWidget *box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class (box, "pa-theme-pilot");
    gtk_window_set_child (GTK_WINDOW (window), box);
    gtk_box_append (GTK_BOX (box), gtk_label_new ("THEME PREVIEW // native GTK"));
    GtkWidget *grid = gtk_grid_new ();
    gtk_grid_set_column_spacing (GTK_GRID (grid), 8);
    gtk_grid_set_row_spacing (GTK_GRID (grid), 8);
    gtk_box_append (GTK_BOX (box), grid);
    GtkWidget *swatches[PA_THEME_COLOR_COUNT];
    const gchar *names[PA_THEME_COLOR_COUNT + 1] = {0};
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++) {
        names[i] = pa_theme_color_names[i];
        swatches[i] = gtk_label_new (names[i]);
        gtk_widget_set_hexpand (swatches[i], TRUE);
        g_autofree gchar *cls = g_strdup_printf ("pa-swatch-%s", names[i]);
        gtk_widget_add_css_class (swatches[i], cls);
        gtk_grid_attach (GTK_GRID (grid), swatches[i], i % 3, i / 3, 1, 1);
    }
    p.selector = GTK_DROP_DOWN (gtk_drop_down_new_from_strings (names));
    gtk_box_append (GTK_BOX (box), GTK_WIDGET (p.selector));
    p.entry = gtk_entry_new ();
    gtk_widget_add_css_class (p.entry, "pa-pilot-input");
    gtk_box_append (GTK_BOX (box), p.entry);
    g_signal_connect (p.selector, "notify::selected", G_CALLBACK (selected), &p);
    selected (NULL, NULL, &p);
    GtkWidget *buttons = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append (GTK_BOX (box), buttons);
    GtkWidget *edit = gtk_button_new_with_label ("Preview color"), *undo = gtk_button_new_with_label ("Cancel preview");
    gtk_widget_add_css_class (edit, "pa-pilot-action");
    gtk_widget_add_css_class (undo, "pa-pilot-action");
    gtk_box_append (GTK_BOX (buttons), edit); gtk_box_append (GTK_BOX (buttons), undo);
    p.status = gtk_label_new ("Original Post Apollo · nothing is saved");
    gtk_box_append (GTK_BOX (box), p.status);
    g_signal_connect (edit, "clicked", G_CALLBACK (preview), &p);
    g_signal_connect (undo, "clicked", G_CALLBACK (cancel), &p);
    gtk_window_present (GTK_WINDOW (window));
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++) check_color (swatches[i], original.colors[i]);
    g_print ("PASS: All 12 actual GTK foreground colors match the seed.\n");
    draft = original;
    g_strlcpy (draft.id, "pilot-preview", sizeof draft.id);
    g_assert_true (pa_theme_palette_edit (&draft, 0, "cyan", "#FF8800", &draft, NULL));
    g_assert_true (pa_theme_manager_preview (p.manager, &draft, NULL));
    g_assert_true (pa_theme_renderer_apply (p.renderer, pa_theme_manager_effective (p.manager), NULL));
    check_color (swatches[5], "#FF8800");
    g_print ("PASS: Existing GTK widget changed color without recreation.\n");
    invalid = draft; g_strlcpy (invalid.colors[5], "invalid", sizeof invalid.colors[5]);
    g_assert_false (pa_theme_renderer_apply (p.renderer, &invalid, NULL));
    check_color (swatches[5], "#FF8800");
    g_print ("PASS: Invalid palette leaves previous provider active.\n");
    cancel (NULL, &p);
    check_color (swatches[5], original.colors[5]);
    g_print ("PASS: Cancel restored original GTK color.\n");
    if (interactive) {
        GMainLoop *loop = g_main_loop_new (NULL, FALSE);
        g_signal_connect (window, "close-request", G_CALLBACK (close_window), loop);
        g_main_loop_run (loop);
        g_main_loop_unref (loop);
    }
    gtk_window_destroy (GTK_WINDOW (window));
    g_object_unref (window);
    pa_theme_renderer_free (p.renderer);
    pa_theme_manager_free (p.manager);
    g_rmdir (dir);
    return 0;
}
