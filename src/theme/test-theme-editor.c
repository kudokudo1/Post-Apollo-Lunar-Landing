#include "pa-theme-browser-pilot.h"
#include "pa-theme-store.h"
#include "pa-theme-renderer.h"
#include <string.h>

static GtkWidget *find_widget (GtkWidget *root, const gchar *name, gboolean button)
{
    GtkWidget *result;
    if (button) {
        if (GTK_IS_BUTTON (root) && g_strcmp0 (gtk_button_get_label (GTK_BUTTON (root)), name) == 0) return root;
    } else if (g_str_equal (gtk_widget_get_name (root), name)) return root;
    for (GtkWidget *child = gtk_widget_get_first_child (root); child; child = gtk_widget_get_next_sibling (child)) {
        result = find_widget (child, name, button);
        if (result) return result;
    }
    return NULL;
}

static void drain (void)
{
    for (guint i = 0; i < 100; i++) {
        while (g_main_context_iteration (NULL, FALSE));
        g_usleep (1000);
    }
}

static void click (GtkWidget *root, const gchar *name)
{
    GtkWidget *button = find_widget (root, name, TRUE);
    g_assert_nonnull (button);
    for (GtkWidget *child = button, *parent = gtk_widget_get_parent (child); parent;
         child = parent, parent = gtk_widget_get_parent (parent)) {
        if (GTK_IS_STACK (parent)) gtk_stack_set_visible_child (GTK_STACK (parent), child);
    }
    drain ();
    g_assert_true (gtk_widget_get_mapped (button));
    g_assert_true (gtk_widget_get_sensitive (button));
    g_signal_emit_by_name (button, "clicked");
    drain ();
}

static GtkWidget *open_editor (GApplication *app)
{
    GtkWidget *window = gtk_window_new ();
    GtkWidget *page = adw_preferences_page_new ();
    AdwPreferencesGroup *probe_group = ADW_PREFERENCES_GROUP (adw_preferences_group_new ());
    GtkWidget *probe = gtk_label_new ("Role rendering probe");
    GtkWidget *address = gtk_label_new ("Address rendering probe");
    GtkWidget *rail = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 0);
    GtkWidget *bookmark = gtk_button_new_with_label ("Bookmark rendering probe");
    g_application_set_default (app);
    pa_theme_browser_pilot_start (app);
    pa_theme_browser_pilot_add_controls (ADW_PREFERENCES_PAGE (page));
    gtk_widget_set_name (probe, "pa-assignment-probe");
    adw_preferences_group_add (probe_group, probe);
    gtk_widget_set_name (address, "pa-address-probe");
    gtk_widget_add_css_class (address, "pa-url-display");
    gtk_widget_set_can_target (address, FALSE);
    adw_preferences_group_add (probe_group, address);
    gtk_widget_add_css_class (rail, "post-apollo-bookmark-bar");
    gtk_widget_set_name (bookmark, "pa-bookmark-probe");
    gtk_widget_set_can_target (rail, FALSE);
    gtk_widget_set_can_target (bookmark, FALSE);
    gtk_box_append (GTK_BOX (rail), bookmark);
    adw_preferences_group_add (probe_group, rail);
    adw_preferences_page_add (ADW_PREFERENCES_PAGE (page), probe_group);
    gtk_window_set_default_size (GTK_WINDOW (window), 640, 480);
    gtk_window_set_child (GTK_WINDOW (window), page);
    gtk_window_present (GTK_WINDOW (window));
    drain ();
    return window;
}

static void check_color (GtkWidget *window, const gchar *name, const gchar *hex)
{
    GtkWidget *probe = find_widget (window, name, FALSE);
    GdkRGBA actual, expected;
    g_assert_nonnull (probe);
    g_assert_true (gdk_rgba_parse (&expected, hex));
    drain ();
    gtk_widget_get_color (probe, &actual);
    g_assert_cmpfloat_with_epsilon (actual.red, expected.red, .005);
    g_assert_cmpfloat_with_epsilon (actual.green, expected.green, .005);
    g_assert_cmpfloat_with_epsilon (actual.blue, expected.blue, .005);
}

static void check_role_color (GtkWidget *window, const gchar *hex)
{
    check_color (window, "pa-assignment-probe", hex);
}

int main (void)
{
    const gchar *id = "io.github.kudokudo1.ThemeEditorTest";
    g_autoptr(GApplication) app = NULL;
    g_autofree gchar *directory = NULL;
    g_autofree gchar *active = NULL;
    GtkWidget *window, *hex, *identity, *apply, *library, *slots, *name, *role, *component;
    g_autoptr(GtkCssProvider) base_provider = NULL;
    g_autofree gchar *bad = NULL;
    GListModel *model;
    PaThemePalette p;
    adw_init ();
    base_provider = gtk_css_provider_new ();
    gtk_css_provider_load_from_string (base_provider,
        "@define-color pa_cyan #55CFCA;  #pa-assignment-probe, #pa-address-probe, #pa-bookmark-probe { color: @pa_cyan; transition: none; } #pa-address-probe { border: 1px solid @pa_cyan; }");
    gtk_style_context_add_provider_for_display (gdk_display_get_default (), GTK_STYLE_PROVIDER (base_provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    app = g_application_new (id, G_APPLICATION_NON_UNIQUE);
    directory = g_build_filename (g_get_user_data_dir (), id, "themes", NULL);
    active = g_build_filename (directory, ".active.json", NULL);
    window = open_editor (app);
    hex = find_widget (window, "pa-theme-hex", FALSE);
    identity = find_widget (window, "pa-theme-id", FALSE);
    apply = find_widget (window, "Apply", TRUE);
    g_assert_nonnull (hex); g_assert_nonnull (identity); g_assert_nonnull (apply);
    {
        GtkWidget *portable = find_widget (window, "pa-theme-hologram-palette", FALSE);
        g_autofree gchar *recipe = NULL;
        gsize length;
        g_assert_nonnull (portable);
        g_assert_true (g_file_get_contents ("appearance/tests/fixtures/hologram-portable-preview.json", &recipe, &length, NULL));
        g_strchomp (recipe);
        gtk_editable_set_text (GTK_EDITABLE (portable), recipe);
        click (window, "Preview Hologram Palette");
        check_role_color (window, "#123456");
        g_assert_true (gtk_widget_get_sensitive (apply));
        g_assert_false (g_file_test (active, G_FILE_TEST_EXISTS));
        g_assert_false (gtk_widget_get_sensitive (portable));
        click (window, "Cancel");
        check_role_color (window, "#55CFCA");
        g_assert_false (g_file_test (active, G_FILE_TEST_EXISTS));
        g_assert_true (gtk_widget_get_sensitive (portable));
        g_print ("PASS: Actual Hologram portable palette input previews renderer and cancels without persist.\n");
    }
    library = find_widget (window, "pa-theme-library", FALSE);
    g_assert_nonnull (library);
    model = gtk_drop_down_get_model (GTK_DROP_DOWN (library));
    g_assert_cmpuint (g_list_model_get_n_items (model), ==, 2);
    g_assert_cmpstr (gtk_string_list_get_string (GTK_STRING_LIST (model), 1), ==, "Post Apollo Retro");
    gtk_drop_down_set_selected (GTK_DROP_DOWN (library), 1);
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (identity)), ==, "original-post-apollo");
    click (window, "Load");
    click (window, "Cancel");
    slots = find_widget (window, "pa-theme-slot", FALSE);
    g_assert_nonnull (slots);
    g_assert_cmpuint (g_list_model_get_n_items (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), ==, 12);
    g_assert_cmpstr (gtk_string_list_get_string (GTK_STRING_LIST (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), 0), ==, "Slot 01 · #D16041");
    {
        GtkWidget *swatch = find_widget (window, "pa-theme-swatch-06", FALSE);
        GtkWidget *extra = find_widget (window, "pa-theme-swatch-13", FALSE);
        g_assert_true (GTK_IS_BUTTON (swatch));
        g_assert_nonnull (extra);
        g_assert_false (gtk_widget_get_visible (extra));
        g_signal_emit_by_name (swatch, "clicked");
        g_assert_cmpuint (gtk_drop_down_get_selected (GTK_DROP_DOWN (slots)), ==, 5);
        g_assert_true (gtk_widget_has_css_class (swatch, "suggested-action"));
    }
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (hex)), ==, "#55CFCA");
    gtk_drop_down_set_selected (GTK_DROP_DOWN (slots), 0);
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (hex)), ==, "#D16041");
    gtk_editable_set_text (GTK_EDITABLE (hex), "#12");
    g_assert_false (gtk_widget_get_sensitive (apply));
    gtk_editable_set_text (GTK_EDITABLE (hex), "#123456");
    g_assert_true (gtk_widget_get_sensitive (apply));
    {
        GtkWidget *stack = find_widget (window, "pa-theme-studio-stack", FALSE);
        GtkWidget *nav = find_widget (window, "pa-theme-studio-navigation", FALSE);
        const gchar *sections[] = {"palette", "assignments", "materials", "library"};
        g_assert_true (GTK_IS_STACK (stack));
        g_assert_true (GTK_IS_STACK_SWITCHER (nav));
        for (guint i = 0; i < G_N_ELEMENTS (sections); i++) {
            gtk_stack_set_visible_child_name (GTK_STACK (stack), sections[i]);
            drain ();
            g_assert_cmpstr (gtk_stack_get_visible_child_name (GTK_STACK (stack)), ==, sections[i]);
            g_assert_true (gtk_widget_get_mapped (apply));
            g_assert_true (gtk_widget_get_sensitive (apply));
            g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (hex)), ==, "#123456");
            g_assert_false (g_file_test (active, G_FILE_TEST_EXISTS));
        }
        gtk_stack_set_visible_child_name (GTK_STACK (stack), "palette");
        drain ();
        g_print ("PASS: Studio navigation preserves draft and global actions.\n");
    }
    g_assert_cmpstr (gtk_string_list_get_string (GTK_STRING_LIST (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), 0), ==, "Slot 01 · #123456");
    g_assert_nonnull (strstr (gtk_widget_get_tooltip_text (find_widget (window, "pa-theme-swatch-01", FALSE)), "#123456"));
    g_assert_cmpuint (gtk_drop_down_get_selected (GTK_DROP_DOWN (slots)), ==, 0);
    g_assert_false (g_file_test (active, G_FILE_TEST_EXISTS));
    click (window, "Cancel");
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (hex)), ==, "#D16041");
    g_assert_cmpstr (gtk_string_list_get_string (GTK_STRING_LIST (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), 0), ==, "Slot 01 · #D16041");
    g_print ("PASS: Neutral slot labels reflect actual colors; Retro display name preserves original ID.\n");
    g_print ("PASS: Invalid input rejected; preview and cancel do not persist.\n");
    name = find_widget (window, "pa-theme-slot-name", FALSE);
    g_assert_nonnull (name);
    gtk_editable_set_text (GTK_EDITABLE (name), "Ocean");
    click (window, "Set Name");
    g_assert_true (gtk_widget_get_sensitive (apply));
    g_assert_false (g_file_test (active, G_FILE_TEST_EXISTS));
    g_assert_cmpstr (gtk_string_list_get_string (GTK_STRING_LIST (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), 0), ==, "01 · Ocean · #D16041");
    click (window, "Cancel");
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (name)), ==, "");
    gtk_editable_set_text (GTK_EDITABLE (hex), "#123456");
    gtk_editable_set_text (GTK_EDITABLE (name), "Ocean");
    click (window, "Set Name");
    role = find_widget (window, "pa-theme-role", FALSE);
    g_assert_nonnull (role);
    gtk_drop_down_set_selected (GTK_DROP_DOWN (role), 5);
    check_role_color (window, "#55CFCA");
    click (window, "Assign Selected Slot");
    check_role_color (window, "#123456");
    click (window, "Reset Role");
    check_role_color (window, "#55CFCA");
    click (window, "Assign Selected Slot");
    check_role_color (window, "#123456");
    g_assert_false (g_file_test (active, G_FILE_TEST_EXISTS));
    component = find_widget (window, "pa-theme-component", FALSE);
    g_assert_nonnull (component);
    gtk_drop_down_set_selected (GTK_DROP_DOWN (slots), 1);
    gtk_drop_down_set_selected (GTK_DROP_DOWN (component), 0);
    click (window, "Assign Component");
    check_color (window, "pa-address-probe", "#ED981A");
    check_role_color (window, "#123456");
    check_color (window, "pa-bookmark-probe", "#123456");
    click (window, "Reset Component");
    check_color (window, "pa-address-probe", "#123456");
    click (window, "Assign Component");
    gtk_drop_down_set_selected (GTK_DROP_DOWN (component), 2);
    click (window, "Assign Component");
    check_color (window, "pa-bookmark-probe", "#ED981A");
    gtk_widget_add_css_class (find_widget (window, "pa-bookmark-probe", FALSE), "pa-current-bookmark");
    check_color (window, "pa-bookmark-probe", "#123456");
    gtk_widget_remove_css_class (find_widget (window, "pa-bookmark-probe", FALSE), "pa-current-bookmark");
    click (window, "Reset Component");
    /* Every new selector must parse through the actual editor provider. */
    for (guint i = 4; i < PA_THEME_COMPONENT_COUNT; i++) {
        gtk_drop_down_set_selected (GTK_DROP_DOWN (component), i);
        click (window, "Assign Component");
    }
    gtk_widget_add_css_class (find_widget (window, "pa-bookmark-probe", FALSE), "pa-current-bookmark");
    check_color (window, "pa-bookmark-probe", "#ED981A");
    gtk_drop_down_set_selected (GTK_DROP_DOWN (slots), 3);
    gtk_drop_down_set_selected (GTK_DROP_DOWN (component), 8);
    click (window, "Assign Component");
    gtk_widget_set_state_flags (find_widget (window, "pa-bookmark-probe", FALSE), GTK_STATE_FLAG_PRELIGHT, FALSE);
    check_color (window, "pa-bookmark-probe", "#9ECE6A");
    gtk_widget_set_state_flags (find_widget (window, "pa-bookmark-probe", FALSE), GTK_STATE_FLAG_ACTIVE, FALSE);
    check_color (window, "pa-bookmark-probe", "#ED981A");
    gtk_widget_unset_state_flags (find_widget (window, "pa-bookmark-probe", FALSE), GTK_STATE_FLAG_ACTIVE | GTK_STATE_FLAG_PRELIGHT);
    check_color (window, "pa-bookmark-probe", "#ED981A");
    gtk_widget_remove_css_class (find_widget (window, "pa-bookmark-probe", FALSE), "pa-current-bookmark");
    check_color (window, "pa-bookmark-probe", "#123456");
    g_print ("PASS: Bookmark hover, pressed and selected foregrounds are independent.\n");
    gtk_drop_down_set_selected (GTK_DROP_DOWN (slots), 0);
    gtk_editable_set_text (GTK_EDITABLE (identity), "test-theme");
    click (window, "Save As");
    g_assert_true (pa_theme_store_load (directory, "test-theme", &p, NULL));
    g_assert_cmpstr (p.slot_names[0], ==, "Ocean");
    g_assert_cmpuint (pa_theme_palette_role_slot (&p, 5), ==, 0);
    g_assert_cmpstr (p.colors[0], ==, "#123456");
    g_assert_cmpuint (p.component_slots[0], ==, 2);
    g_assert_cmpuint (p.component_slots[8], ==, 4);
    g_assert_cmpuint (p.component_slots[12], ==, 2);
    g_assert_cmpuint (p.component_slots[13], ==, 2);
    g_assert_false (g_file_test (active, G_FILE_TEST_EXISTS));
    click (window, "Cancel");
    check_role_color (window, "#55CFCA");
    bad = g_build_filename (directory, "corrupt.json", NULL);
    g_assert_true (g_file_set_contents (bad, "broken", -1, NULL));
    click (window, "Refresh Library");
    model = gtk_drop_down_get_model (GTK_DROP_DOWN (library));
    g_assert_cmpuint (g_list_model_get_n_items (model), ==, 3);
    g_assert_cmpstr (gtk_string_list_get_string (GTK_STRING_LIST (model), 1), ==, "Post Apollo Retro");
    g_assert_cmpstr (gtk_string_list_get_string (GTK_STRING_LIST (model), 2), ==, "test-theme");
    gtk_editable_set_text (GTK_EDITABLE (identity), "");
    gtk_drop_down_set_selected (GTK_DROP_DOWN (library), 2);
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (identity)), ==, "test-theme");
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (hex)), ==, "#D16041");
    g_assert_false (g_file_test (active, G_FILE_TEST_EXISTS));
    g_print ("PASS: Saved themes discovered; corrupt entry excluded; selection does not apply.\n");
    click (window, "Load");
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (hex)), ==, "#123456");
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (name)), ==, "Ocean");
    check_role_color (window, "#123456");
    check_color (window, "pa-address-probe", "#ED981A");
    click (window, "Apply");
    g_assert_true (pa_theme_store_active_load (directory, &p, NULL));
    g_assert_cmpstr (p.slot_names[0], ==, "Ocean");
    g_assert_cmpuint (pa_theme_palette_role_slot (&p, 5), ==, 0);
    g_assert_cmpstr (p.id, ==, "test-theme");
    g_assert_cmpstr (p.colors[0], ==, "#123456");
    g_assert_cmpuint (p.component_slots[8], ==, 4);
    g_assert_cmpuint (p.component_slots[12], ==, 2);
    g_print ("PASS: Save As, Load and Apply through real GTK controls.\n");
    gtk_editable_set_text (GTK_EDITABLE (hex), "#654321");
    gtk_window_destroy (GTK_WINDOW (window));
    drain ();
    g_application_set_default (NULL);
    g_clear_object (&app);
    app = g_application_new (id, G_APPLICATION_NON_UNIQUE);
    window = open_editor (app);
    hex = find_widget (window, "pa-theme-hex", FALSE);
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (hex)), ==, "#123456");
    name = find_widget (window, "pa-theme-slot-name", FALSE);
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (name)), ==, "Ocean");
    check_role_color (window, "#123456");
    check_color (window, "pa-address-probe", "#ED981A");
    gtk_editable_set_text (GTK_EDITABLE (name), "");
    click (window, "Set Name");
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (name)), ==, "");
    click (window, "Cancel");
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (name)), ==, "Ocean");
    click (window, "Restore Original");
    check_color (window, "pa-address-probe", "#55CFCA");
    check_role_color (window, "#55CFCA");
    g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (name)), ==, "");
    g_print ("PASS: Custom slot name preview, cancel, library, restart and reset verified.\n");
    g_assert_true (pa_theme_store_active_load (directory, &p, NULL));
    g_assert_cmpstr (p.id, ==, "original-post-apollo");
    g_assert_cmpstr (p.colors[0], ==, "#D16041");
    g_print ("PASS: Shared role preview, reset, save, load, restart and restore verified against actual GTK foreground.\n");
    g_print ("PASS: Unapplied edit discarded; restart and restore verified.\n");
    slots = find_widget (window, "pa-theme-slot", FALSE);
    role = find_widget (window, "pa-theme-role", FALSE);
    component = find_widget (window, "pa-theme-component", FALSE);
    identity = find_widget (window, "pa-theme-id", FALSE);
    click (window, "Add Color Slot");
    g_assert_cmpuint (g_list_model_get_n_items (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), ==, 13);
    g_assert_cmpuint (gtk_drop_down_get_selected (GTK_DROP_DOWN (slots)), ==, 12);
    g_assert_true (gtk_widget_get_visible (find_widget (window, "pa-theme-swatch-13", FALSE)));
    g_assert_true (gtk_widget_has_css_class (find_widget (window, "pa-theme-swatch-13", FALSE), "suggested-action"));
    gtk_editable_set_text (GTK_EDITABLE (hex), "#234567");
    gtk_editable_set_text (GTK_EDITABLE (name), "Ocean Extra");
    click (window, "Set Name");
    gtk_drop_down_set_selected (GTK_DROP_DOWN (role), 5);
    click (window, "Assign Selected Slot");
    check_role_color (window, "#234567");
    gtk_drop_down_set_selected (GTK_DROP_DOWN (component), 0);
    click (window, "Assign Component");
    click (window, "Remove Last Custom Slot");
    g_assert_cmpuint (g_list_model_get_n_items (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), ==, 13);
    gtk_editable_set_text (GTK_EDITABLE (identity), "expanded-theme");
    click (window, "Save As");
    g_assert_true (pa_theme_store_load (directory, "expanded-theme", &p, NULL));
    g_assert_cmpuint (p.extra_count, ==, 1);
    g_assert_cmpstr (p.slot_names[12], ==, "Ocean Extra");
    g_assert_cmpuint (p.component_slots[0], ==, 13);
    click (window, "Cancel");
    g_assert_cmpuint (g_list_model_get_n_items (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), ==, 12);
    click (window, "Load");
    check_role_color (window, "#234567");
    click (window, "Apply");
    g_assert_true (pa_theme_store_active_load (directory, &p, NULL));
    g_assert_cmpuint (p.extra_count, ==, 1);
    click (window, "Reset Role");
    click (window, "Reset Component");
    click (window, "Remove Last Custom Slot");
    g_assert_cmpuint (g_list_model_get_n_items (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), ==, 12);
    click (window, "Cancel");
    g_assert_cmpuint (g_list_model_get_n_items (gtk_drop_down_get_model (GTK_DROP_DOWN (slots))), ==, 13);
    click (window, "Restore Original");
    g_print ("PASS: Extended slot editor, assignments, guarded removal, save/load/apply/cancel.\n");
    {
        GtkWidget *geometry = find_widget (window, "pa-theme-geometry", FALSE);
        GtkWidget *spin = find_widget (window, "pa-theme-geometry-value", FALSE);
        GtkWidget *probe = find_widget (window, "pa-address-probe", FALSE);
        GtkBorder border;
        PaThemePalette clean;
        g_autofree gchar *css = NULL;
        g_assert_nonnull (geometry); g_assert_nonnull (spin); g_assert_nonnull (probe);
        gtk_drop_down_set_selected (GTK_DROP_DOWN (geometry), 0);
        gtk_spin_button_set_value (GTK_SPIN_BUTTON (spin), 3);
        click (window, "Set Property");
        gtk_style_context_get_border (gtk_widget_get_style_context (probe), &border);
        g_assert_cmpint (border.left, ==, 3);
        gtk_drop_down_set_selected (GTK_DROP_DOWN (geometry), 1);
        gtk_spin_button_set_value (GTK_SPIN_BUTTON (spin), 12);
        click (window, "Set Property");
        click (window, "Apply");
        g_assert_true (pa_theme_store_active_load (directory, &p, NULL));
        g_assert_cmpuint (p.geometry[0], ==, 4);
        g_assert_cmpuint (p.geometry[1], ==, 13);
        css = pa_theme_renderer_tokens (&p, NULL);
        g_assert_nonnull (strstr (css, "border-radius: 12px"));
        p.geometry[0] = 255;
        g_assert_false (pa_theme_store_validate (&p, &clean, NULL));
        click (window, "Reset Property");
        click (window, "Cancel");
        g_assert_cmpint (gtk_spin_button_get_value_as_int (GTK_SPIN_BUTTON (spin)), ==, 12);
        click (window, "Restore Original");
        gtk_style_context_get_border (gtk_widget_get_style_context (probe), &border);
        g_assert_cmpint (border.left, ==, 1);
        g_print ("PASS: Geometry preview, bounds, persistence, reset and cancel.\n");
        gtk_drop_down_set_selected (GTK_DROP_DOWN (geometry), 4);
        gtk_spin_button_set_value (GTK_SPIN_BUTTON (spin), 50);
        click (window, "Set Property");
        gtk_drop_down_set_selected (GTK_DROP_DOWN (geometry), 5);
        gtk_spin_button_set_value (GTK_SPIN_BUTTON (spin), 12);
        click (window, "Set Property");
        gtk_drop_down_set_selected (GTK_DROP_DOWN (geometry), 6);
        gtk_spin_button_set_value (GTK_SPIN_BUTTON (spin), 30);
        click (window, "Set Property");
        gtk_drop_down_set_selected (GTK_DROP_DOWN (geometry), 7);
        gtk_spin_button_set_value (GTK_SPIN_BUTTON (spin), 0);
        click (window, "Set Property");
        click (window, "Apply");
        g_assert_true (pa_theme_store_active_load (directory, &p, NULL));
        g_assert_cmpuint (p.geometry[4], ==, 51);
        g_assert_cmpuint (p.geometry[5], ==, 13);
        g_assert_cmpuint (p.geometry[6], ==, 31);
        g_assert_cmpuint (p.geometry[7], ==, 1);
        g_clear_pointer (&css, g_free);
        css = pa_theme_renderer_tokens (&p, NULL);
        g_assert_nonnull (css);
        g_assert_nonnull (strstr (css, "0 0 12px rgba(85,207,202,0.500)"));
        g_assert_nonnull (strstr (css, "background-color: rgba(27,6,35,0.300)"));
        g_assert_nonnull (strstr (css, "box-shadow: none"));
        p.geometry[4] = 102;
        g_assert_false (pa_theme_store_validate (&p, &clean, NULL));
        click (window, "Reset Property");
        click (window, "Cancel");
        g_assert_true (pa_theme_store_active_load (directory, &p, NULL));
        g_assert_cmpuint (p.geometry[7], ==, 1);
        click (window, "Restore Original");
        g_clear_pointer (&css, g_free);
        g_assert_true (pa_theme_store_active_load (directory, &p, NULL));
        css = pa_theme_renderer_tokens (&p, NULL);
        g_assert_null (strstr (css, "box-shadow:"));
        g_assert_null (strstr (css, "background-color:"));
        g_print ("PASS: Idle effects preview, zero value, bounds, persistence, reset and restore.\n");
    }
    gtk_window_destroy (GTK_WINDOW (window));
    drain ();
    g_application_set_default (NULL);
    gtk_style_context_remove_provider_for_display (gdk_display_get_default (), GTK_STYLE_PROVIDER (base_provider));
    return 0;
}
