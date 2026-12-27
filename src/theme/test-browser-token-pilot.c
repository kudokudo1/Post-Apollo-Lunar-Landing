/* Include implementation to exercise the exact provider used by the browser. */
#include "pa-theme-browser-pilot.c"

static void check (GtkWidget *label, const gchar *hex)
{
    GdkRGBA actual, expected;
    g_assert_true (gdk_rgba_parse (&expected, hex));
    for (guint i = 0; i < 30; i++) {
        for (guint j = 0; j < 30 && g_main_context_pending (NULL); j++)
            g_main_context_iteration (NULL, FALSE);
        g_usleep (5000);
    }
    gtk_widget_get_color (label, &actual);
    g_assert_cmpfloat_with_epsilon (actual.red, expected.red, .005);
    g_assert_cmpfloat_with_epsilon (actual.green, expected.green, .005);
    g_assert_cmpfloat_with_epsilon (actual.blue, expected.blue, .005);
}

int main (void)
{
    if (!gtk_init_check ()) return 1;
    GdkDisplay *display = gdk_display_get_default ();
    GtkCssProvider *base = gtk_css_provider_new ();
    gtk_css_provider_load_from_string (base,
        "@define-color pa_cyan #55CFCA; @define-color pa_magenta #C74EC7;"
        "label.pa-b4b-cyan {color: @pa_cyan;} label.pa-b4b-magenta {color: @pa_magenta;}");
    gtk_style_context_add_provider_for_display (display, GTK_STYLE_PROVIDER (base), GTK_STYLE_PROVIDER_PRIORITY_USER);
    GtkWidget *window = gtk_window_new ();
    GtkWidget *box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *cyan = gtk_label_new ("Cyan"), *magenta = gtk_label_new ("Magenta");
    gtk_widget_add_css_class (cyan, "pa-b4b-cyan");
    gtk_widget_add_css_class (magenta, "pa-b4b-magenta");
    gtk_box_append (GTK_BOX (box), cyan); gtk_box_append (GTK_BOX (box), magenta);
    gtk_window_set_child (GTK_WINDOW (window), box);
    gtk_window_present (GTK_WINDOW (window));
    check (cyan, "#55CFCA"); check (magenta, "#C74EC7");
    PaThemePalette draft;
    g_assert_true (make_draft (&draft, NULL));
    GtkCssProvider *provider = make_provider (&draft, NULL);
    g_assert_nonnull (provider);
    gtk_style_context_add_provider_for_display (display, GTK_STYLE_PROVIDER (provider), GTK_STYLE_PROVIDER_PRIORITY_USER + 1);
    check (cyan, "#FF8800"); check (magenta, "#00F782");
    g_print ("PASS: Existing lower-priority GTK token consumers updated in place.\n");
    gtk_style_context_remove_provider_for_display (display, GTK_STYLE_PROVIDER (provider));
    check (cyan, "#55CFCA"); check (magenta, "#C74EC7");
    g_print ("PASS: Removing the preview provider restored both original colors.\n");
    gtk_window_destroy (GTK_WINDOW (window));
    gtk_style_context_remove_provider_for_display (display, GTK_STYLE_PROVIDER (base));
    g_object_unref (base); g_object_unref (provider);
    return 0;
}
