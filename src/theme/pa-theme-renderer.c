#include "pa-theme-renderer.h"
#include "pa-theme-store.h"

struct _PaThemeRenderer {
    GdkDisplay *display;
    GtkCssProvider *provider;
};

gchar *pa_theme_renderer_tokens (const PaThemePalette *value, GError **error)
{
    PaThemePalette p;
    GString *css;

    if (!pa_theme_store_validate (value, &p, error)) return NULL;
    css = g_string_new ("/* Generated palette; do not edit. */\n");
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++)
        g_string_append_printf (css, "@define-color pa_%s %s;\n",
                                pa_theme_color_names[i], p.colors[pa_theme_palette_role_slot (&p, i)]);
    /* Explicit scoped overrides only; never replace shared tokens. */
    if (p.component_slots[0]) {
        const gchar *c = p.colors[p.component_slots[0] - 1];
        g_string_append_printf (css, ".pa-url-display:not(:hover):not(:active):not(:disabled), .pa-url-display:not(:hover):not(:active):not(:disabled) .pa-idle-url, .pa-url-display:not(:hover):not(:active):not(:disabled) label { color: %s; }\n", c);
    }
    if (p.component_slots[1])
        g_string_append_printf (css, ".pa-url-display:not(:hover):not(:active):not(:disabled) { border-color: %s; }\n", p.colors[p.component_slots[1] - 1]);
    if (p.component_slots[2]) {
        const gchar *c = p.colors[p.component_slots[2] - 1];
        g_string_append_printf (css, ".post-apollo-bookmark-bar button:not(.pa-current-bookmark):not(:hover):not(:active):not(:checked):not(:disabled), .post-apollo-bookmark-bar button:not(.pa-current-bookmark):not(:hover):not(:active):not(:checked):not(:disabled) label { color: %s; }\n", c);
    }
    if (p.component_slots[3])
        g_string_append_printf (css, ".post-apollo-bookmark-bar button:not(.pa-current-bookmark):not(:hover):not(:active):not(:checked):not(:disabled) { border-color: %s; }\n", p.colors[p.component_slots[3] - 1]);
    /* State overrides are disjoint: pressed, hover, selected, then idle. */
    if (p.component_slots[4])
        g_string_append_printf (css, ".pa-url-display:hover:not(:active):not(:disabled), .pa-url-display:hover:not(:active):not(:disabled) .pa-idle-url, .pa-url-display:hover:not(:active):not(:disabled) label { color: %s; }\n", p.colors[p.component_slots[4] - 1]);
    if (p.component_slots[5])
        g_string_append_printf (css, ".pa-url-display:hover:not(:active):not(:disabled) { border-color: %s; }\n", p.colors[p.component_slots[5] - 1]);
    if (p.component_slots[6])
        g_string_append_printf (css, ".pa-url-display:active:not(:disabled), .pa-url-display:active:not(:disabled) .pa-idle-url, .pa-url-display:active:not(:disabled) label { color: %s; }\n", p.colors[p.component_slots[6] - 1]);
    if (p.component_slots[7])
        g_string_append_printf (css, ".pa-url-display:active:not(:disabled) { border-color: %s; }\n", p.colors[p.component_slots[7] - 1]);
    if (p.component_slots[8])
        g_string_append_printf (css, ".post-apollo-bookmark-bar button:hover:not(:active):not(:disabled), .post-apollo-bookmark-bar button:hover:not(:active):not(:disabled) label { color: %s; }\n", p.colors[p.component_slots[8] - 1]);
    if (p.component_slots[9])
        g_string_append_printf (css, ".post-apollo-bookmark-bar button:hover:not(:active):not(:disabled) { border-color: %s; }\n", p.colors[p.component_slots[9] - 1]);
    if (p.component_slots[10])
        g_string_append_printf (css, ".post-apollo-bookmark-bar button:active:not(:disabled), .post-apollo-bookmark-bar button:active:not(:disabled) label { color: %s; }\n", p.colors[p.component_slots[10] - 1]);
    if (p.component_slots[11])
        g_string_append_printf (css, ".post-apollo-bookmark-bar button:active:not(:disabled) { border-color: %s; }\n", p.colors[p.component_slots[11] - 1]);
    if (p.component_slots[12])
        g_string_append_printf (css, ".post-apollo-bookmark-bar button.pa-current-bookmark:not(:hover):not(:active):not(:disabled), .post-apollo-bookmark-bar button.pa-current-bookmark:not(:hover):not(:active):not(:disabled) label { color: %s; }\n", p.colors[p.component_slots[12] - 1]);
    if (p.component_slots[13])
        g_string_append_printf (css, ".post-apollo-bookmark-bar button.pa-current-bookmark:not(:hover):not(:active):not(:disabled) { border-color: %s; }\n", p.colors[p.component_slots[13] - 1]);
    for (guint i = 0; i < PA_THEME_GEOMETRY_V7_COUNT; i++) {
        if (p.geometry[i])
            g_string_append_printf (css, "%s { %s: %upx; }\n",
                i < 2 ? ".pa-url-display" : ".post-apollo-bookmark-bar button",
                i % 2 ? "border-radius" : "border-width", (guint) p.geometry[i] - 1);
    }
    /* Scoped idle effects only. If neither field is set, preserve the existing glow recipe. */
    for (guint group = 0; group < 2; group++) {
        guint index = 4 + group * 3;
        const gchar *selector = group == 0 ?
            ".pa-url-display:not(:hover):not(:active):not(:disabled)" :
            ".post-apollo-bookmark-bar button:not(.pa-current-bookmark):not(:hover):not(:active):not(:checked):not(:disabled)";
        if (p.geometry[index] || p.geometry[index + 1]) {
            guint strength = p.geometry[index] ? p.geometry[index] - 1 : 65;
            guint radius = p.geometry[index + 1] ? p.geometry[index + 1] - 1 : 7;
            guint border_slot = p.component_slots[group == 0 ? 1 : 3];
            const gchar *hex = p.colors[border_slot ? border_slot - 1 : pa_theme_palette_role_slot (&p, group == 0 ? 5 : 7)];
            guint rgb = (guint) g_ascii_strtoull (hex + 1, NULL, 16);
            gchar inner[G_ASCII_DTOSTR_BUF_SIZE], outer[G_ASCII_DTOSTR_BUF_SIZE];
            if (!strength || !radius) {
                g_string_append_printf (css, "%s { box-shadow: none; }\n", selector);
            } else {
                g_ascii_formatd (inner, sizeof inner, "%.3f", strength * 0.006);
                g_ascii_formatd (outer, sizeof outer, "%.3f", strength * 0.01);
                g_string_append_printf (css,
                    "%s { box-shadow: inset 0 0 %upx rgba(%u,%u,%u,%s), 0 0 %upx rgba(%u,%u,%u,%s); }\n",
                    selector, MIN (radius, 2), rgb >> 16, (rgb >> 8) & 255, rgb & 255, inner,
                    radius, rgb >> 16, (rgb >> 8) & 255, rgb & 255, outer);
            }
        }
        if (p.geometry[index + 2]) {
            const gchar *hex = p.colors[pa_theme_palette_role_slot (&p, 10)];
            guint rgb = (guint) g_ascii_strtoull (hex + 1, NULL, 16);
            gchar opacity[G_ASCII_DTOSTR_BUF_SIZE];
            g_ascii_formatd (opacity, sizeof opacity, "%.3f", (p.geometry[index + 2] - 1) * 0.01);
            g_string_append_printf (css,
                "%s { background-image: none; background-color: rgba(%u,%u,%u,%s); }\n",
                selector, rgb >> 16, (rgb >> 8) & 255, rgb & 255, opacity);
        }
    }
    return g_string_free (css, FALSE);
}

static const gchar *color (const PaThemePalette *p, const gchar *name)
{
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++)
        if (g_str_equal (name, pa_theme_color_names[i])) return p->colors[pa_theme_palette_role_slot (p, i)];
    g_assert_not_reached ();
}

/* Pilot only: scoped component recipes, not another production override pile. */
static gchar *pilot_css (const PaThemePalette *p)
{
    GString *css = g_string_new (NULL);
    g_string_append_printf (css,
        ".pa-theme-pilot { background-color: %s; color: %s; padding: 16px; }\n"
        ".pa-theme-pilot .pa-pilot-action { background-image: none; background-color: %s; color: %s; border: 1px solid %s; border-radius: 0; padding: 8px; transition: none; }\n"
        ".pa-theme-pilot .pa-pilot-action:hover { background-color: %s; color: %s; border-color: %s; }\n"
        ".pa-theme-pilot .pa-pilot-action:active { background-color: %s; color: %s; border-color: %s; }\n"
        ".pa-theme-pilot .pa-pilot-input { background-color: %s; color: %s; border: 1px solid %s; border-radius: 0; }\n",
        color(p,"black"), color(p,"white"),
        color(p,"black"), color(p,"cyan"), color(p,"cyan"),
        color(p,"yellow"), color(p,"orange"), color(p,"orange"),
        color(p,"magenta"), color(p,"black"), color(p,"magenta"),
        color(p,"dark"), color(p,"orange"), color(p,"cyan"));
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++)
        g_string_append_printf (css,
            ".pa-theme-pilot .pa-swatch-%s { color: %s; border: 1px solid %s; padding: 5px; transition: none; }\n",
            pa_theme_color_names[i], p->colors[i], p->colors[i]);
    return g_string_free (css, FALSE);
}

static void parsing_error (GtkCssProvider *provider, GtkCssSection *section,
                           const GError *error, gpointer data)
{
    GError **failure = data;
    (void)provider; (void)section;
    if (!*failure) *failure = g_error_copy (error);
}

PaThemeRenderer *pa_theme_renderer_new (GdkDisplay *display)
{
    PaThemeRenderer *r;

    g_return_val_if_fail (GDK_IS_DISPLAY (display), NULL);
    r = g_new0 (PaThemeRenderer, 1);
    r->display = g_object_ref (display);
    return r;
}

void pa_theme_renderer_free (PaThemeRenderer *r)
{
    if (!r) return;
    if (r->provider) {
        gtk_style_context_remove_provider_for_display (r->display, GTK_STYLE_PROVIDER (r->provider));
        g_object_unref (r->provider);
    }
    g_object_unref (r->display);
    g_free (r);
}

gboolean pa_theme_renderer_apply (PaThemeRenderer *r, const PaThemePalette *value, GError **error)
{
    PaThemePalette p;
    g_autofree gchar *css = NULL;
    g_autoptr(GError) failure = NULL;
    GtkCssProvider *candidate;
    gulong handler;

    g_return_val_if_fail (r, FALSE);
    if (!pa_theme_store_validate (value, &p, error)) return FALSE;
    css = pilot_css (&p);
    candidate = gtk_css_provider_new ();
    handler = g_signal_connect (candidate, "parsing-error", G_CALLBACK (parsing_error), &failure);
    gtk_css_provider_load_from_string (candidate, css);
    g_signal_handler_disconnect (candidate, handler);
    if (failure) {
        g_object_unref (candidate);
        g_propagate_error (error, g_steal_pointer (&failure));
        return FALSE;
    }
    gtk_style_context_add_provider_for_display (r->display, GTK_STYLE_PROVIDER (candidate), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    if (r->provider) {
        gtk_style_context_remove_provider_for_display (r->display, GTK_STYLE_PROVIDER (r->provider));
        g_object_unref (r->provider);
    }
    r->provider = candidate;
    return TRUE;
}
