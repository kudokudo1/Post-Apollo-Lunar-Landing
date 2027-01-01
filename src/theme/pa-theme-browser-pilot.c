#include "pa-theme-browser-pilot.h"
#include "pa-theme-renderer.h"
#include "pa-theme-manager.h"
#include "pa-theme-store.h"
#include "pa-theme-seed.h"
#include <glib/gstdio.h>
#include <errno.h>
#include <string.h>

/* PA_THEME_EDITOR_B5A / PA_THEME_LIBRARY_B6A: one manager/provider per application, one mapped editor lease. */
typedef struct {
    grefcount refs;
    GdkDisplay *display;
    GtkCssProvider *provider;
    PaThemeManager *manager;
    PaThemePalette original;
    gchar *directory;
    gpointer owner;
    gboolean previewing;
} ThemeState;

typedef struct {
    ThemeState *state;
    GtkDropDown *choice, *library, *role, *component;
    AdwActionRow *component_row, *geometry_row;
    GtkDropDown *geometry_choice;
    GtkSpinButton *geometry_value;
    GtkWidget *set_geometry, *reset_geometry;
    GtkWidget *assign_component, *reset_component;
    AdwActionRow *role_row;
    GtkWidget *assign_role, *reset_role;
    AdwActionRow *library_row, *slot_row;
    GtkWidget *library_refresh, *swatches;
    GtkWidget *swatch_buttons[PA_THEME_MAX_SLOTS];
    GtkDrawingArea *swatch_samples[PA_THEME_MAX_SLOTS];
    GtkLabel *swatch_labels[PA_THEME_MAX_SLOTS];
    GdkRGBA swatch_colors[PA_THEME_MAX_SLOTS];
    GtkEntry *hex, *identity, *slot_name, *portable;
    GtkWidget *preview_portable;
    GtkWidget *set_name, *add_slot, *remove_slot;
    GtkColorDialogButton *picker;
    GtkLabel *status;
    GtkWidget *apply, *save, *load, *restore, *cancel;
    gboolean updating, valid;
} Editor;

static const gchar state_key[] = "pa-browser-theme-state-v1";
static const gchar eligible_key[] = "pa-browser-theme-eligible";
static void css_error (GtkCssProvider *provider, GtkCssSection *section,
                       const GError *error, gpointer data)
{
    GError **failure = data;

    (void)provider; (void)section;
    if (error->domain == GTK_CSS_PARSER_ERROR && !*failure)
        *failure = g_error_copy (error);
}

/* Shared with the native integration test below. Named colors and scoped component overrides. */
static GtkCssProvider *make_provider (const PaThemePalette *palette, GError **error)
{
    g_autofree gchar *css = pa_theme_renderer_tokens (palette, error);
    GtkCssProvider *provider;
    g_autoptr(GError) failure = NULL;
    gulong handler;

    if (!css) return NULL;
    provider = gtk_css_provider_new ();
    handler = g_signal_connect (provider, "parsing-error", G_CALLBACK (css_error), &failure);
    gtk_css_provider_load_from_string (provider, css);
    g_signal_handler_disconnect (provider, handler);
    if (failure) {
        g_object_unref (provider);
        g_propagate_error (error, g_steal_pointer (&failure));
        return NULL;
    }
    return provider;
}

static void replace_provider (ThemeState *state, GtkCssProvider *provider)
{
    if (provider)
        gtk_style_context_add_provider_for_display (state->display, GTK_STYLE_PROVIDER (provider), GTK_STYLE_PROVIDER_PRIORITY_USER + 1);
    if (state->provider)
        gtk_style_context_remove_provider_for_display (state->display, GTK_STYLE_PROVIDER (state->provider));
    g_clear_object (&state->provider);
    state->provider = provider;
}

static gboolean is_original (ThemeState *state, const PaThemePalette *palette)
{
    return g_str_equal (palette->id, state->original.id) && palette->revision == 0 && palette->extra_count == 0 &&
           memcmp (palette->colors, state->original.colors, sizeof palette->colors) == 0 &&
           memcmp (palette->slot_names, state->original.slot_names, sizeof palette->slot_names) == 0 &&
           memcmp (palette->role_slots, state->original.role_slots, sizeof palette->role_slots) == 0 &&
           memcmp (palette->component_slots, state->original.component_slots, sizeof palette->component_slots) == 0 &&
           memcmp (palette->geometry, state->original.geometry, sizeof palette->geometry) == 0;
}

static gboolean render (ThemeState *state, const PaThemePalette *palette, GError **error)
{
    GtkCssProvider *provider = NULL;
    if (!is_original (state, palette)) {
        provider = make_provider (palette, error);
        if (!provider) return FALSE;
    }
    replace_provider (state, provider);
    return TRUE;
}

static void state_unref (gpointer data)
{
    ThemeState *state = data;
    if (!g_ref_count_dec (&state->refs)) return;
    replace_provider (state, NULL);
    g_clear_object (&state->display);
    pa_theme_manager_free (state->manager);
    g_free (state->directory);
    g_free (state);
}

void pa_theme_browser_pilot_start (GApplication *app)
{
    GdkDisplay *display = gdk_display_get_default ();
    const gchar *id = g_application_get_application_id (app);
    g_autoptr(GError) error = NULL;
    ThemeState *state;
    g_object_set_data (G_OBJECT (app), eligible_key, GINT_TO_POINTER (1));
    if (!display || !id || g_object_get_data (G_OBJECT (app), state_key)) return;
    state = g_new0 (ThemeState, 1);
    g_ref_count_init (&state->refs);
    state->display = g_object_ref (display);
    state->directory = g_build_filename (g_get_user_data_dir (), id, "themes", NULL);
    if (g_mkdir_with_parents (state->directory, 0700) < 0) {
        g_warning ("Theme directory unavailable: %s", g_strerror (errno));
        state_unref (state);
        return;
    }
    if (!pa_theme_palette_parse (pa_theme_seed, strlen (pa_theme_seed), &state->original, &error)) {
        g_warning ("Built-in theme unavailable: %s", error->message);
        state_unref (state);
        return;
    }
    state->manager = pa_theme_manager_new (state->directory, &state->original, &error);
    if (!state->manager || !render (state, pa_theme_manager_committed (state->manager), &error)) {
        g_warning ("Theme initialization failed: %s", error ? error->message : "Unknown error");
        state_unref (state);
        return;
    }
    g_object_set_data_full (G_OBJECT (app), state_key, state, state_unref);
}

static void status (Editor *e, const gchar *message)
{
    gtk_label_set_text (e->status, message);
}

static void buttons (Editor *e)
{
    gboolean owned = e->state->owner == e;
    gboolean healthy = !pa_theme_manager_recovery_reason (e->state->manager);
    gtk_widget_set_sensitive (e->apply, owned && healthy && e->valid && e->state->previewing);
    gtk_widget_set_sensitive (e->save, owned && e->valid);
    gtk_widget_set_sensitive (e->load, owned);
    gtk_widget_set_sensitive (e->restore, owned && healthy);
    gtk_widget_set_sensitive (e->cancel, owned);
    gtk_widget_set_sensitive (GTK_WIDGET (e->portable), owned && healthy && !e->state->previewing);
    gtk_widget_set_sensitive (e->preview_portable, owned && healthy && e->valid && !e->state->previewing);
    gtk_widget_set_sensitive (GTK_WIDGET (e->choice), owned);
    gtk_widget_set_sensitive (e->swatches, owned && e->valid);
    gtk_widget_set_sensitive (GTK_WIDGET (e->hex), owned);
    gtk_widget_set_sensitive (GTK_WIDGET (e->picker), owned);
    gtk_widget_set_sensitive (GTK_WIDGET (e->identity), owned);
    gtk_widget_set_sensitive (GTK_WIDGET (e->slot_name), owned);
    gtk_widget_set_sensitive (e->set_name, owned && e->valid);
    gtk_widget_set_sensitive (e->add_slot, owned && e->valid && pa_theme_palette_slot_count (pa_theme_manager_effective (e->state->manager)) < PA_THEME_MAX_SLOTS);
    gtk_widget_set_sensitive (e->remove_slot, owned && e->valid && pa_theme_manager_effective (e->state->manager)->extra_count > 0);
    gtk_widget_set_sensitive (GTK_WIDGET (e->role), owned);
    gtk_widget_set_sensitive (e->assign_role, owned && e->valid);
    gtk_widget_set_sensitive (e->reset_role, owned && e->valid);
    gtk_widget_set_sensitive (GTK_WIDGET (e->component), owned);
    gtk_widget_set_sensitive (e->assign_component, owned && e->valid);
    gtk_widget_set_sensitive (e->reset_component, owned && e->valid);
    gtk_widget_set_sensitive (GTK_WIDGET (e->geometry_choice), owned);
    gtk_widget_set_sensitive (GTK_WIDGET (e->geometry_value), owned);
    gtk_widget_set_sensitive (e->set_geometry, owned && e->valid);
    gtk_widget_set_sensitive (e->reset_geometry, owned && e->valid);
    gtk_widget_set_sensitive (GTK_WIDGET (e->library), owned);
    gtk_widget_set_sensitive (e->library_refresh, owned);
}

/* Role assignments reference physical slots, never other roles. */
static void refresh_role (Editor *e)
{
    const PaThemePalette *value = pa_theme_manager_effective (e->state->manager);
    guint role = gtk_drop_down_get_selected (e->role);
    guint slot;
    g_autofree gchar *description = NULL;
    if (role >= PA_THEME_COLOR_COUNT) return;
    slot = pa_theme_palette_role_slot (value, role);
    description = g_strdup_printf ("Uses slot %02u · %s%s%s", slot + 1,
        value->slot_names[slot], value->slot_names[slot][0] ? " · " : "", value->colors[slot]);
    adw_action_row_set_subtitle (e->role_row, description);
}

static void role_changed (GObject *object, GParamSpec *pspec, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    (void) object; (void) pspec;
    if (!e->updating) refresh_role (e);
}

static void refresh_component (Editor *e)
{
    const PaThemePalette *value = pa_theme_manager_effective (e->state->manager);
    guint index = gtk_drop_down_get_selected (e->component);
    guint slot;
    g_autofree gchar *description = NULL;
    if (index >= PA_THEME_COMPONENT_COUNT) return;
    slot = value->component_slots[index];
    if (!slot) {
        adw_action_row_set_subtitle (e->component_row, "Inherits existing component styling");
        return;
    }
    description = g_strdup_printf ("Uses slot %02u · %s%s%s", slot,
        value->slot_names[slot - 1], value->slot_names[slot - 1][0] ? " · " : "", value->colors[slot - 1]);
    adw_action_row_set_subtitle (e->component_row, description);
}

static void component_changed (GObject *object, GParamSpec *pspec, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    (void) object; (void) pspec;
    if (!e->updating) refresh_component (e);
}

static void refresh_geometry (Editor *e)
{
    const PaThemePalette *value = pa_theme_manager_effective (e->state->manager);
    guint index = gtk_drop_down_get_selected (e->geometry_choice);
    g_autofree gchar *description = NULL;
    if (index >= PA_THEME_GEOMETRY_COUNT) return;
    gtk_spin_button_set_range (e->geometry_value, 0, pa_theme_geometry_limits[index]);
    gtk_spin_button_set_value (e->geometry_value, value->geometry[index] ? value->geometry[index] - 1 : 0);
    description = value->geometry[index] ? g_strdup_printf ("Override: %u %s", (guint) value->geometry[index] - 1,
        index == 4 || index == 6 || index == 7 || index == 9 ? "%" : "px") : g_strdup ("Inherited • set an explicit value or leave unchanged");
    adw_action_row_set_subtitle (e->geometry_row, description);
}

static void geometry_changed (GObject *object, GParamSpec *pspec, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    (void) object; (void) pspec;
    if (e && !e->updating) refresh_geometry (e);
}

/* Swatches use Cairo instead of a second CSS provider or per-color widget classes. */
static void draw_swatch (GtkDrawingArea *area, cairo_t *cr, int width, int height, gpointer data)
{
    const GdkRGBA *rgba = data;
    (void) area;
    gdk_cairo_set_source_rgba (cr, rgba);
    cairo_rectangle (cr, 1, 1, MAX (0, width - 2), MAX (0, height - 2));
    cairo_fill (cr);
    cairo_set_source_rgba (cr, .5, .5, .5, 1);
    cairo_rectangle (cr, .5, .5, MAX (0, width - 1), MAX (0, height - 1));
    cairo_set_line_width (cr, 1);
    cairo_stroke (cr);
}

static void swatch_clicked (GtkButton *button, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    guint index = GPOINTER_TO_UINT (g_object_get_data (G_OBJECT (button), "pa-slot-index"));
    if (!e || e->updating || e->state->owner != e || !e->valid) return;
    if (index >= pa_theme_palette_slot_count (pa_theme_manager_effective (e->state->manager))) return;
    gtk_drop_down_set_selected (e->choice, index);
}

static void refresh_swatches (Editor *e, const PaThemePalette *value, guint selected)
{
    guint count = pa_theme_palette_slot_count (value);
    for (guint i = 0; i < PA_THEME_MAX_SLOTS; i++) {
        GtkWidget *button = e->swatch_buttons[i];
        gtk_widget_set_visible (button, i < count);
        gtk_widget_set_visible (gtk_widget_get_parent (button), i < count);
        if (i < count) {
            g_autofree gchar *label = g_strdup_printf ("%02u · %s", i + 1,
                value->slot_names[i][0] ? value->slot_names[i] : (i < PA_THEME_COLOR_COUNT ? pa_theme_color_names[i] : "Custom"));
            g_autofree gchar *tooltip = g_strdup_printf ("%s · %s", label, value->colors[i]);
            gdk_rgba_parse (&e->swatch_colors[i], value->colors[i]);
            gtk_label_set_text (e->swatch_labels[i], label);
            gtk_widget_set_tooltip_text (button, tooltip);
            gtk_accessible_update_property (GTK_ACCESSIBLE (button), GTK_ACCESSIBLE_PROPERTY_LABEL, tooltip, -1);
            if (i == selected) gtk_widget_add_css_class (button, "suggested-action");
            else gtk_widget_remove_css_class (button, "suggested-action");
            gtk_accessible_update_state (GTK_ACCESSIBLE (button), GTK_ACCESSIBLE_STATE_PRESSED,
                i == selected ? GTK_ACCESSIBLE_TRISTATE_TRUE : GTK_ACCESSIBLE_TRISTATE_FALSE, -1);
            gtk_widget_queue_draw (GTK_WIDGET (e->swatch_samples[i]));
        }
    }
}

/* Slot indices are stable; labels are presentation only. */
static void refresh_slots (Editor *e)
{
    const PaThemePalette *value = pa_theme_manager_effective (e->state->manager);
    GListModel *current = gtk_drop_down_get_model (e->choice);
    g_autoptr(GtkStringList) model = gtk_string_list_new (NULL);
    guint index = gtk_drop_down_get_selected (e->choice);
    gboolean updating = e->updating;
    gboolean changed = !current || g_list_model_get_n_items (current) != pa_theme_palette_slot_count (value);
    g_autofree gchar *description = NULL;

    if (index >= pa_theme_palette_slot_count (value)) index = 0;
    for (guint i = 0; i < pa_theme_palette_slot_count (value); i++) {
        g_autofree gchar *label = value->slot_names[i][0] ?
            g_strdup_printf ("%02u · %s · %s", i + 1, value->slot_names[i], value->colors[i]) :
            g_strdup_printf ("Slot %02u · %s", i + 1, value->colors[i]);
        gtk_string_list_append (model, label);
        if (!changed && g_strcmp0 (gtk_string_list_get_string (GTK_STRING_LIST (current), i), label) != 0)
            changed = TRUE;
    }
    if (changed) {
        e->updating = TRUE;
        gtk_drop_down_set_model (e->choice, G_LIST_MODEL (model));
        gtk_drop_down_set_selected (e->choice, index);
        e->updating = updating;
    }
    description = index < PA_THEME_COLOR_COUNT ? g_strdup_printf ("Original slot: %s", pa_theme_color_names[index]) : g_strdup ("Custom slot • available for color assignments");
    adw_action_row_set_subtitle (e->slot_row, description);
    refresh_swatches (e, value, index);
    refresh_role (e);
    refresh_component (e);
}

static void refresh (Editor *e)
{
    guint index;
    const PaThemePalette *value = pa_theme_manager_effective (e->state->manager);
    GdkRGBA rgba;
    refresh_slots (e);
    index = gtk_drop_down_get_selected (e->choice);
    if (index >= pa_theme_palette_slot_count (value)) return;
    e->updating = TRUE;
    gtk_editable_set_text (GTK_EDITABLE (e->hex), value->colors[index]);
    gtk_editable_set_text (GTK_EDITABLE (e->slot_name), value->slot_names[index]);
    if (gdk_rgba_parse (&rgba, value->colors[index]))
        gtk_color_dialog_button_set_rgba (e->picker, &rgba);
    e->updating = FALSE;
    e->valid = TRUE;
    refresh_geometry (e);
    buttons (e);
}

static gboolean preview (Editor *e, const PaThemePalette *draft, GError **error)
{
    GtkCssProvider *provider = NULL;
    if (!is_original (e->state, draft)) {
        provider = make_provider (draft, error);
        if (!provider) return FALSE;
    }
    if (!pa_theme_manager_preview (e->state->manager, draft, error)) {
        g_clear_object (&provider);
        return FALSE;
    }
    replace_provider (e->state, provider);
    e->state->previewing = TRUE;
    return TRUE;
}

static void hex_changed (GtkEditable *entry, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    guint index = gtk_drop_down_get_selected (e->choice);
    const gchar *value = gtk_editable_get_text (entry);
    PaThemePalette current, draft;
    g_autoptr(GError) error = NULL;
    GdkRGBA rgba;
    if (e->updating || e->state->owner != e || index >= pa_theme_palette_slot_count (pa_theme_manager_effective (e->state->manager))) return;
    current = *pa_theme_manager_effective (e->state->manager);
    if (g_ascii_strcasecmp (current.colors[index], value) == 0) {
        e->valid = TRUE;
        status (e, e->state->previewing ? "Preview active. Apply to keep it." : "Applied palette unchanged.");
        buttons (e);
        return;
    }
    if (is_original (e->state, &current)) {
        g_strlcpy (current.id, "browser-custom", sizeof current.id);
        current.revision = 0;
    }
    if (!pa_theme_palette_edit_slot (&current, current.revision, index, value, &draft, &error) ||
        !preview (e, &draft, &error)) {
        e->valid = FALSE;
        status (e, error ? error->message : "Enter a valid #RRGGBB color");
        buttons (e);
        return;
    }
    e->updating = TRUE;
    if (gdk_rgba_parse (&rgba, draft.colors[index]))
        gtk_color_dialog_button_set_rgba (e->picker, &rgba);
    e->updating = FALSE;
    e->valid = TRUE;
    refresh_slots (e);
    status (e, "Preview active. Apply to keep it, or Cancel to undo.");
    buttons (e);
}

static void picker_changed (GObject *object, GParamSpec *pspec, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    const GdkRGBA *rgba = gtk_color_dialog_button_get_rgba (GTK_COLOR_DIALOG_BUTTON (object));
    gchar hex[8];
    (void) pspec;
    if (e->updating || e->state->owner != e) return;
    g_snprintf (hex, sizeof hex, "#%02X%02X%02X",
                (guint)(CLAMP (rgba->red, 0, 1) * 255 + .5),
                (guint)(CLAMP (rgba->green, 0, 1) * 255 + .5),
                (guint)(CLAMP (rgba->blue, 0, 1) * 255 + .5));
    gtk_editable_set_text (GTK_EDITABLE (e->hex), hex);
}

static void selection_changed (GObject *object, GParamSpec *pspec, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    (void) object; (void) pspec;
    if (e->state->owner == e && !e->updating) refresh (e);
}

static void cancel_preview (Editor *e)
{
    g_autoptr(GError) error = NULL;
    if (e->state->owner != e) return;
    pa_theme_manager_cancel (e->state->manager);
    e->state->previewing = FALSE;
    if (!render (e->state, pa_theme_manager_committed (e->state->manager), &error)) {
        status (e, error->message);
        return;
    }
    refresh (e);
    status (e, "Preview canceled. Applied palette restored.");
}

/* Discovery is read-only; selection never changes the active theme. */
static void refresh_library (Editor *e)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(GPtrArray) ids = NULL;
    g_autoptr(GtkStringList) model = gtk_string_list_new (NULL);
    g_autofree gchar *summary = NULL;
    guint skipped = 0;
    gboolean updating = e->updating;

    gtk_string_list_append (model, "Select saved theme…");
    gtk_string_list_append (model, "Post Apollo Retro");
    ids = pa_theme_store_list (e->state->directory, &skipped, &error);
    if (ids) {
        for (guint i = 0; i < ids->len; i++)
            gtk_string_list_append (model, g_ptr_array_index (ids, i));
        summary = g_strdup_printf ("%u custom themes · %u invalid entries skipped", ids->len, skipped);
    } else {
        summary = g_strdup_printf ("Library unavailable: %s", error ? error->message : "Unknown error");
    }
    e->updating = TRUE;
    gtk_drop_down_set_model (e->library, G_LIST_MODEL (model));
    gtk_drop_down_set_selected (e->library, 0);
    e->updating = updating;
    adw_action_row_set_subtitle (e->library_row, summary);
}

static void library_selected (GObject *object, GParamSpec *pspec, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    GtkStringObject *item;
    guint selected;

    (void) object; (void) pspec;
    if (e->updating || e->state->owner != e) return;
    selected = gtk_drop_down_get_selected (e->library);
    if (selected == 0 || selected == GTK_INVALID_LIST_POSITION) return;
    item = GTK_STRING_OBJECT (gtk_drop_down_get_selected_item (e->library));
    if (!item) return;
    gtk_editable_set_text (GTK_EDITABLE (e->identity), selected == 1 ? e->state->original.id : gtk_string_object_get_string (item));
    status (e, "Selected saved theme. Press Load to preview it.");
}

static void clicked (GtkButton *button, gpointer data)
{
    Editor *e = g_object_get_data (G_OBJECT (data), "pa-theme-editor");
    GtkWidget *widget = GTK_WIDGET (button);
    ThemeState *s = e->state;
    g_autoptr(GError) error = NULL;
    const gchar *id = gtk_editable_get_text (GTK_EDITABLE (e->identity));
    PaThemePalette value;
    if (s->owner != e) return;
    if (widget == e->preview_portable) {
        gboolean changed;
        const gchar *recipe = gtk_editable_get_text (GTK_EDITABLE (e->portable));
        if (!e->valid || !pa_theme_manager_prepare_portable (s->manager, recipe, strlen (recipe),
                                                            &value, &changed, &error))
            goto failed;
        if (!changed) {
            status (e, "The twelve shared colors already match. Browser theme unchanged.");
            return;
        }
        if (!preview (e, &value, &error)) goto failed;
        gtk_editable_set_text (GTK_EDITABLE (e->portable), "");
        refresh (e);
        status (e, "Hologram palette previewed. Browser slot assignments, names and geometry retained. Cancel restores the applied theme; Apply is separate.");
        return;
    }
    if (widget == e->set_geometry || widget == e->reset_geometry) {
        guint index = gtk_drop_down_get_selected (e->geometry_choice);
        guint encoded = widget == e->reset_geometry ? 0 : (guint) gtk_spin_button_get_value_as_int (e->geometry_value) + 1;
        value = *pa_theme_manager_effective (s->manager);
        if (!e->valid || index >= PA_THEME_GEOMETRY_COUNT || encoded > pa_theme_geometry_limits[index] + 1) return;
        if (value.geometry[index] == encoded) return;
        if (value.revision == PA_THEME_MAX_REVISION) { status (e, "Theme revision exhausted."); return; }
        if (is_original (s, &value)) {
            g_strlcpy (value.id, "browser-custom", sizeof value.id);
            value.revision = 0;
        }
        value.geometry[index] = encoded;
        value.revision++;
        if (!preview (e, &value, &error)) goto failed;
        refresh (e);
        status (e, "Component appearance previewed. Apply or Save As to keep it.");
        return;
    }
    if (widget == e->add_slot || widget == e->remove_slot) {
        guint count, selected;
        value = *pa_theme_manager_effective (s->manager);
        count = pa_theme_palette_slot_count (&value);
        if (!e->valid) return;
        if (value.revision == PA_THEME_MAX_REVISION) {
            status (e, "Theme revision exhausted.");
            return;
        }
        if (widget == e->add_slot) {
            if (count >= PA_THEME_MAX_SLOTS) return;
            if (is_original (s, &value)) {
                g_strlcpy (value.id, "browser-custom", sizeof value.id);
                value.revision = 0;
            }
            g_strlcpy (value.colors[count], "#808080", sizeof value.colors[count]);
            value.extra_count++;
            selected = count;
        } else {
            if (!value.extra_count) return;
            for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++)
                if (value.role_slots[i] == count) {
                    status (e, "Last slot is assigned to a shared role. Reset that role first.");
                    return;
                }
            for (guint i = 0; i < PA_THEME_COMPONENT_COUNT; i++)
                if (value.component_slots[i] == count) {
                    status (e, "Last slot is assigned to a component. Reset that component first.");
                    return;
                }
            memset (value.colors[count - 1], 0, sizeof value.colors[count - 1]);
            memset (value.slot_names[count - 1], 0, sizeof value.slot_names[count - 1]);
            value.extra_count--;
            selected = count - 2;
        }
        value.revision++;
        if (!preview (e, &value, &error)) goto failed;
        refresh (e);
        gtk_drop_down_set_selected (e->choice, selected);
        status (e, widget == e->add_slot ? "Custom slot added in preview. Apply or Save As to keep it." : "Last custom slot removed in preview. Apply or Save As to keep it.");
        return;
    }
    if (widget == e->assign_component || widget == e->reset_component) {
        guint component = gtk_drop_down_get_selected (e->component);
        guint selected = gtk_drop_down_get_selected (e->choice);
        guint slot = widget == e->reset_component ? 0 : selected + 1;
        value = *pa_theme_manager_effective (s->manager);
        if (!e->valid || component >= PA_THEME_COMPONENT_COUNT || selected >= pa_theme_palette_slot_count (&value)) return;
        if (value.component_slots[component] == slot) return;
        if (is_original (s, &value)) {
            g_strlcpy (value.id, "browser-custom", sizeof value.id);
            value.revision = 0;
        }
        if (value.revision == PA_THEME_MAX_REVISION) {
            status (e, "Theme revision exhausted.");
            return;
        }
        value.component_slots[component] = (guint8) slot;
        value.revision++;
        if (!preview (e, &value, &error)) goto failed;
        refresh (e);
        status (e, "Component color updated in preview. Apply or Save As to keep it.");
        return;
    }
    if (widget == e->assign_role || widget == e->reset_role) {
        guint role = gtk_drop_down_get_selected (e->role);
        guint slot = widget == e->reset_role ? role : gtk_drop_down_get_selected (e->choice);
        value = *pa_theme_manager_effective (s->manager);
        if (!e->valid || role >= PA_THEME_COLOR_COUNT || slot >= pa_theme_palette_slot_count (&value)) return;
        if (pa_theme_palette_role_slot (&value, role) == slot) return;
        if (is_original (s, &value)) {
            g_strlcpy (value.id, "browser-custom", sizeof value.id);
            value.revision = 0;
        }
        if (value.revision == PA_THEME_MAX_REVISION) {
            status (e, "Theme revision exhausted.");
            return;
        }
        value.role_slots[role] = slot == role ? 0 : slot + 1;
        value.revision++;
        if (!preview (e, &value, &error)) goto failed;
        refresh (e);
        status (e, "Shared color role updated in preview. Apply or Save As to keep it.");
        return;
    }
    if (widget == e->set_name) {
        guint index = gtk_drop_down_get_selected (e->choice);
        const gchar *name = gtk_editable_get_text (GTK_EDITABLE (e->slot_name));
        value = *pa_theme_manager_effective (s->manager);
        if (!e->valid || index >= pa_theme_palette_slot_count (&value) || !pa_theme_palette_valid_slot_name (name)) {
            status (e, "Invalid color name. Use up to 32 printable characters.");
            return;
        }
        if (g_str_equal (value.slot_names[index], name)) return;
        if (is_original (s, &value)) {
            g_strlcpy (value.id, "browser-custom", sizeof value.id);
            value.revision = 0;
        }
        if (value.revision == PA_THEME_MAX_REVISION) {
            status (e, "Theme revision exhausted.");
            return;
        }
        memset (value.slot_names[index], 0, sizeof value.slot_names[index]);
        g_strlcpy (value.slot_names[index], name, sizeof value.slot_names[index]);
        value.revision++;
        if (!preview (e, &value, &error)) goto failed;
        refresh (e);
        status (e, "Color name updated in preview. Apply or Save As to keep it.");
        return;
    }
    if (widget == e->library_refresh) {
        refresh_library (e);
        return;
    }
    if (widget == e->cancel) {
        cancel_preview (e);
        return;
    }
    if (widget == e->restore) {
        if (!pa_theme_manager_restore (s->manager, &error)) goto failed;
        s->previewing = FALSE;
        replace_provider (s, NULL);
        refresh (e);
        status (e, "Post Apollo Retro restored and applied.");
        return;
    }
    if (widget == e->load) {
        if (g_str_equal (id, s->original.id)) value = s->original;
        else if (!pa_theme_store_load (s->directory, id, &value, &error)) goto failed;
        if (!preview (e, &value, &error)) goto failed;
        refresh (e);
        status (e, "Saved theme previewed. Apply to keep it.");
        return;
    }
    if (!e->valid) return;
    if (widget == e->save) {
        if (!pa_theme_store_duplicate (s->directory, pa_theme_manager_effective (s->manager), id, &value, &error)) goto failed;
        refresh_library (e);
        status (e, "Saved as new library theme. Active palette unchanged.");
        return;
    }
    if (widget == e->apply) {
        if (!pa_theme_manager_apply (s->manager, &error)) goto failed;
        s->previewing = FALSE;
        refresh (e);
        status (e, "Applied. This palette will be restored next launch.");
    }
    return;
failed:
    status (e, error ? error->message : "Theme operation failed");
}

static void editor_map (GtkWidget *group, gpointer data)
{
    Editor *e = data;
    const gchar *reason;
    (void) group;
    if (e->state->owner && e->state->owner != e) {
        buttons (e);
        status (e, "Theme editor open elsewhere. Close it and reopen Appearance.");
        return;
    }
    e->state->owner = e;
    refresh_library (e);
    refresh (e);
    reason = pa_theme_manager_recovery_reason (e->state->manager);
    status (e, reason ? reason : "Edit any color to preview. Apply to keep changes.");
}

static void editor_unmap (GtkWidget *group, gpointer data)
{
    Editor *e = data;
    (void) group;
    if (e->state->owner == e) {
        if (e->state->previewing) {
            pa_theme_manager_cancel (e->state->manager);
            e->state->previewing = FALSE;
            render (e->state, pa_theme_manager_committed (e->state->manager), NULL);
        }
        e->state->owner = NULL;
    }
}

static void editor_free (gpointer data)
{
    Editor *e = data;
    if (e->state->owner == e) {
        if (e->state->previewing) {
            pa_theme_manager_cancel (e->state->manager);
            e->state->previewing = FALSE;
            render (e->state, pa_theme_manager_committed (e->state->manager), NULL);
        }
        e->state->owner = NULL;
    }
    state_unref (e->state);
    g_free (e);
}

static GtkWidget *action_button (GtkWidget *box, const gchar *label, AdwPreferencesGroup *group)
{
    GtkWidget *button = gtk_button_new_with_label (label);
    gtk_widget_set_hexpand (button, TRUE);
    gtk_box_append (GTK_BOX (box), button);
    g_signal_connect_object (button, "clicked", G_CALLBACK (clicked), group, 0);
    return button;
}

/* A standalone list box gives each action row its normal GTK layout. */
static void studio_add (GtkWidget *section, GtkWidget *child)
{
    if (GTK_IS_LIST_BOX_ROW (child)) {
        GtkWidget *list = gtk_list_box_new ();
        gtk_list_box_set_selection_mode (GTK_LIST_BOX (list), GTK_SELECTION_NONE);
        gtk_widget_add_css_class (list, "boxed-list");
        gtk_list_box_append (GTK_LIST_BOX (list), child);
        gtk_box_append (GTK_BOX (section), list);
    } else {
        gtk_box_append (GTK_BOX (section), child);
    }
}

void pa_theme_browser_pilot_add_controls (AdwPreferencesPage *page)
{
    GApplication *app = g_application_get_default ();
    ThemeState *state;
    Editor *e;
    AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP (adw_preferences_group_new ());
    AdwActionRow *row;
    GtkWidget *box;
    GtkColorDialog *dialog;
    GtkWidget *stack, *switcher, *palette, *assignments, *materials, *library;
    static const gchar * const role_labels[] = {
        "Red · destructive / warning", "Orange · emphasis", "Yellow · selection / intermediate",
        "Green · creation", "Omnitrix · high-intensity green", "Cyan · navigation / rails",
        "Blue · secondary actions", "Magenta · selection / bookmarks", "Purple · surfaces / accents",
        "White · text / punctuation", "Black · surface", "Dark · deep surface", NULL
    };
    static const gchar * const geometry_labels[] = {"Address border width", "Address corner radius", "Bookmark border width", "Bookmark corner radius",
        "Address idle glow strength (%)", "Address idle glow radius (px)", "Address idle fill opacity (%)",
        "Bookmark idle glow strength (%)", "Bookmark idle glow radius (px)", "Bookmark idle fill opacity (%)", NULL};
    static const gchar * const component_labels[] = {
        "Address text · idle", "Address border · idle",
        "Bookmark text · idle", "Bookmark border · idle",
        "Address text · hover", "Address border · hover",
        "Address text · pressed", "Address border · pressed",
        "Bookmark text · hover", "Bookmark border · hover",
        "Bookmark text · pressed", "Bookmark border · pressed",
        "Bookmark text · selected", "Bookmark border · selected", NULL
    };
    adw_preferences_group_set_title (group, "Post Apollo Theme Studio");
    adw_preferences_group_set_description (group, "Select a shared color slot, then choose a section. Apply and Cancel affect the entire draft.");
    if (app && g_object_get_data (G_OBJECT (app), eligible_key))
        pa_theme_browser_pilot_start (app);
    state = app ? g_object_get_data (G_OBJECT (app), state_key) : NULL;
    if (!state) {
        adw_preferences_group_add (group, gtk_label_new ("Theme initialization unavailable."));
        adw_preferences_page_add (page, group);
        return;
    }
    e = g_new0 (Editor, 1);
    e->state = state;
    g_ref_count_inc (&state->refs);
    g_object_set_data_full (G_OBJECT (group), "pa-theme-editor", e, editor_free);
    row = ADW_ACTION_ROW (adw_action_row_new ());
    e->slot_row = row;
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (row), "Palette slot");
    e->choice = GTK_DROP_DOWN (gtk_drop_down_new (NULL, NULL));
    gtk_widget_set_name (GTK_WIDGET (e->choice), "pa-theme-slot");
    gtk_widget_set_valign (GTK_WIDGET (e->choice), GTK_ALIGN_CENTER);
    adw_action_row_add_suffix (row, GTK_WIDGET (e->choice));
    adw_preferences_group_add (group, GTK_WIDGET (row));
    stack = gtk_stack_new ();
    gtk_widget_set_name (stack, "pa-theme-studio-stack");
    gtk_stack_set_hhomogeneous (GTK_STACK (stack), FALSE);
    gtk_stack_set_vhomogeneous (GTK_STACK (stack), FALSE);
    gtk_stack_set_transition_type (GTK_STACK (stack), GTK_STACK_TRANSITION_TYPE_NONE);
    palette = gtk_box_new (GTK_ORIENTATION_VERTICAL, 8);
    assignments = gtk_box_new (GTK_ORIENTATION_VERTICAL, 8);
    materials = gtk_box_new (GTK_ORIENTATION_VERTICAL, 8);
    library = gtk_box_new (GTK_ORIENTATION_VERTICAL, 8);
    gtk_stack_add_titled (GTK_STACK (stack), palette, "palette", "Palette");
    gtk_stack_add_titled (GTK_STACK (stack), assignments, "assignments", "Assignments");
    gtk_stack_add_titled (GTK_STACK (stack), materials, "materials", "Materials");
    gtk_stack_add_titled (GTK_STACK (stack), library, "library", "Library");
    switcher = gtk_stack_switcher_new ();
    gtk_widget_set_name (switcher, "pa-theme-studio-navigation");
    gtk_widget_set_halign (switcher, GTK_ALIGN_CENTER);
    gtk_stack_switcher_set_stack (GTK_STACK_SWITCHER (switcher), GTK_STACK (stack));
    adw_preferences_group_add (group, switcher);
    adw_preferences_group_add (group, stack);
    e->swatches = gtk_flow_box_new ();
    gtk_widget_set_name (e->swatches, "pa-theme-swatches");
    gtk_flow_box_set_selection_mode (GTK_FLOW_BOX (e->swatches), GTK_SELECTION_NONE);
    gtk_flow_box_set_min_children_per_line (GTK_FLOW_BOX (e->swatches), 2);
    gtk_flow_box_set_max_children_per_line (GTK_FLOW_BOX (e->swatches), 6);
    gtk_flow_box_set_homogeneous (GTK_FLOW_BOX (e->swatches), TRUE);
    gtk_flow_box_set_row_spacing (GTK_FLOW_BOX (e->swatches), 4);
    gtk_flow_box_set_column_spacing (GTK_FLOW_BOX (e->swatches), 4);
    for (guint i = 0; i < PA_THEME_MAX_SLOTS; i++) {
        GtkWidget *button = gtk_button_new ();
        GtkWidget *tile = gtk_box_new (GTK_ORIENTATION_VERTICAL, 3);
        GtkWidget *sample = gtk_drawing_area_new ();
        GtkWidget *label = gtk_label_new (NULL);
        g_autofree gchar *widget_name = g_strdup_printf ("pa-theme-swatch-%02u", i + 1);
        gtk_widget_set_name (button, widget_name);
        gtk_drawing_area_set_content_width (GTK_DRAWING_AREA (sample), 44);
        gtk_drawing_area_set_content_height (GTK_DRAWING_AREA (sample), 26);
        gtk_label_set_ellipsize (GTK_LABEL (label), PANGO_ELLIPSIZE_END);
        gtk_label_set_max_width_chars (GTK_LABEL (label), 12);
        gtk_box_append (GTK_BOX (tile), sample);
        gtk_box_append (GTK_BOX (tile), label);
        gtk_button_set_child (GTK_BUTTON (button), tile);
        e->swatch_buttons[i] = button;
        e->swatch_samples[i] = GTK_DRAWING_AREA (sample);
        e->swatch_labels[i] = GTK_LABEL (label);
        gtk_drawing_area_set_draw_func (GTK_DRAWING_AREA (sample), draw_swatch, &e->swatch_colors[i], NULL);
        g_object_set_data (G_OBJECT (button), "pa-slot-index", GUINT_TO_POINTER (i));
        g_signal_connect_object (button, "clicked", G_CALLBACK (swatch_clicked), group, 0);
        gtk_flow_box_append (GTK_FLOW_BOX (e->swatches), button);
    }
    studio_add (palette, e->swatches);
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->add_slot = action_button (box, "Add Color Slot", group);
    e->remove_slot = action_button (box, "Remove Last Custom Slot", group);
    studio_add (palette, box);
    row = ADW_ACTION_ROW (adw_action_row_new ());
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (row), "Color name");
    adw_action_row_set_subtitle (row, "Optional • blank resets the slot label");
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->slot_name = GTK_ENTRY (gtk_entry_new ());
    gtk_widget_set_name (GTK_WIDGET (e->slot_name), "pa-theme-slot-name");
    gtk_entry_set_max_length (e->slot_name, 32);
    gtk_entry_set_placeholder_text (e->slot_name, "e.g. Ocean");
    gtk_editable_set_width_chars (GTK_EDITABLE (e->slot_name), 12);
    gtk_box_append (GTK_BOX (box), GTK_WIDGET (e->slot_name));
    e->set_name = action_button (box, "Set Name", group);
    gtk_widget_set_valign (box, GTK_ALIGN_CENTER);
    adw_action_row_add_suffix (row, box);
    studio_add (palette, GTK_WIDGET (row));
    row = ADW_ACTION_ROW (adw_action_row_new ());
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (row), "RGB");
    e->hex = GTK_ENTRY (gtk_entry_new ());
    gtk_widget_set_name (GTK_WIDGET (e->hex), "pa-theme-hex");
    gtk_editable_set_width_chars (GTK_EDITABLE (e->hex), 8);
    gtk_widget_set_valign (GTK_WIDGET (e->hex), GTK_ALIGN_CENTER);
    dialog = gtk_color_dialog_new ();
    gtk_color_dialog_set_with_alpha (dialog, FALSE);
    e->picker = GTK_COLOR_DIALOG_BUTTON (gtk_color_dialog_button_new (dialog));
    gtk_widget_set_valign (GTK_WIDGET (e->picker), GTK_ALIGN_CENTER);
    adw_action_row_add_suffix (row, GTK_WIDGET (e->hex));
    adw_action_row_add_suffix (row, GTK_WIDGET (e->picker));
    studio_add (palette, GTK_WIDGET (row));
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->role_row = ADW_ACTION_ROW (adw_action_row_new ());
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (e->role_row), "Shared color role");
    e->role = GTK_DROP_DOWN (gtk_drop_down_new_from_strings (role_labels));
    gtk_widget_set_name (GTK_WIDGET (e->role), "pa-theme-role");
    gtk_widget_set_valign (GTK_WIDGET (e->role), GTK_ALIGN_CENTER);
    adw_action_row_add_suffix (e->role_row, GTK_WIDGET (e->role));
    studio_add (assignments, GTK_WIDGET (e->role_row));
    e->assign_role = action_button (box, "Assign Selected Slot", group);
    e->reset_role = action_button (box, "Reset Role", group);
    studio_add (assignments, box);
    e->component_row = ADW_ACTION_ROW (adw_action_row_new ());
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (e->component_row), "Component color");
    e->component = GTK_DROP_DOWN (gtk_drop_down_new_from_strings (component_labels));
    gtk_widget_set_name (GTK_WIDGET (e->component), "pa-theme-component");
    gtk_widget_set_valign (GTK_WIDGET (e->component), GTK_ALIGN_CENTER);
    adw_action_row_add_suffix (e->component_row, GTK_WIDGET (e->component));
    studio_add (assignments, GTK_WIDGET (e->component_row));
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->assign_component = action_button (box, "Assign Component", group);
    e->reset_component = action_button (box, "Reset Component", group);
    studio_add (assignments, box);
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->geometry_row = ADW_ACTION_ROW (adw_action_row_new ());
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (e->geometry_row), "Component appearance");
    e->geometry_choice = GTK_DROP_DOWN (gtk_drop_down_new_from_strings (geometry_labels));
    gtk_widget_set_name (GTK_WIDGET (e->geometry_choice), "pa-theme-geometry");
    gtk_widget_set_valign (GTK_WIDGET (e->geometry_choice), GTK_ALIGN_CENTER);
    adw_action_row_add_suffix (e->geometry_row, GTK_WIDGET (e->geometry_choice));
    studio_add (materials, GTK_WIDGET (e->geometry_row));
    e->geometry_value = GTK_SPIN_BUTTON (gtk_spin_button_new_with_range (0, 4, 1));
    gtk_widget_set_name (GTK_WIDGET (e->geometry_value), "pa-theme-geometry-value");
    gtk_box_append (GTK_BOX (box), GTK_WIDGET (e->geometry_value));
    e->set_geometry = action_button (box, "Set Property", group);
    e->reset_geometry = action_button (box, "Reset Property", group);
    studio_add (materials, box);
    e->library_row = ADW_ACTION_ROW (adw_action_row_new ());
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (e->library_row), "Theme Library");
    e->library = GTK_DROP_DOWN (gtk_drop_down_new (NULL, NULL));
    gtk_widget_set_name (GTK_WIDGET (e->library), "pa-theme-library");
    gtk_widget_set_valign (GTK_WIDGET (e->library), GTK_ALIGN_CENTER);
    gtk_widget_set_hexpand (GTK_WIDGET (e->library), TRUE);
    adw_action_row_add_suffix (e->library_row, GTK_WIDGET (e->library));
    studio_add (library, GTK_WIDGET (e->library_row));
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->library_refresh = action_button (box, "Refresh Library", group);
    studio_add (library, box);
    e->identity = GTK_ENTRY (gtk_entry_new ());
    gtk_widget_set_name (GTK_WIDGET (e->identity), "pa-theme-id");
    gtk_entry_set_placeholder_text (e->identity, "theme-id (e.g. inferno)");
    studio_add (library, GTK_WIDGET (e->identity));
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->save = action_button (box, "Save As", group);
    e->load = action_button (box, "Load", group);
    studio_add (library, box);
    e->portable = GTK_ENTRY (gtk_entry_new ());
    gtk_widget_set_name (GTK_WIDGET (e->portable), "pa-theme-hologram-palette");
    gtk_entry_set_placeholder_text (e->portable, "Paste Hologram v1 palette JSON (12 shared colors)");
    gtk_entry_set_max_length (e->portable, PA_THEME_MAX_BYTES);
    studio_add (library, GTK_WIDGET (e->portable));
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->preview_portable = action_button (box, "Preview Hologram Palette", group);
    studio_add (library, box);
    box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    e->apply = action_button (box, "Apply", group);
    e->cancel = action_button (box, "Cancel", group);
    e->restore = action_button (box, "Restore Original", group);
    gtk_widget_set_tooltip_text (e->restore, "Restore Post Apollo Retro");
    adw_preferences_group_add (group, box);
    e->status = GTK_LABEL (gtk_label_new (""));
    gtk_widget_set_name (GTK_WIDGET (e->status), "pa-theme-status");
    gtk_label_set_wrap (e->status, TRUE);
    gtk_label_set_xalign (e->status, 0);
    adw_preferences_group_add (group, GTK_WIDGET (e->status));
    g_signal_connect_object (e->geometry_choice, "notify::selected", G_CALLBACK (geometry_changed), group, 0);
    g_signal_connect_object (e->component, "notify::selected", G_CALLBACK (component_changed), group, 0);
    g_signal_connect_object (e->role, "notify::selected", G_CALLBACK (role_changed), group, 0);
    g_signal_connect_object (e->library, "notify::selected", G_CALLBACK (library_selected), group, 0);
    g_signal_connect_object (e->hex, "changed", G_CALLBACK (hex_changed), group, 0);
    g_signal_connect_object (e->picker, "notify::rgba", G_CALLBACK (picker_changed), group, 0);
    g_signal_connect_object (e->choice, "notify::selected", G_CALLBACK (selection_changed), group, 0);
    g_signal_connect (group, "map", G_CALLBACK (editor_map), e);
    g_signal_connect (group, "unmap", G_CALLBACK (editor_unmap), e);
    refresh (e);
    adw_preferences_page_add (page, group);
}
