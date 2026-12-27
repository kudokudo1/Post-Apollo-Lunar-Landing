#pragma once
#include <glib.h>
#define PA_THEME_COLOR_COUNT 12
#define PA_THEME_MAX_SLOTS 32
#define PA_THEME_COMPONENT_COUNT 14
#define PA_THEME_GEOMETRY_V7_COUNT 4
#define PA_THEME_GEOMETRY_COUNT 10
/* Encoded zero inherits; 1..limit+1 is an explicit value in pixels or percent. */
extern const guint pa_theme_geometry_limits[PA_THEME_GEOMETRY_COUNT];
#define PA_THEME_COMPONENT_V4_COUNT 4
#define PA_THEME_MAX_BYTES 65536
#define PA_THEME_MAX_REVISION G_GINT64_CONSTANT(9007199254740991)
typedef struct {
    gchar id[65];
    gint64 revision;
    gchar colors[PA_THEME_MAX_SLOTS][8];
    gchar slot_names[PA_THEME_MAX_SLOTS][129];
    guint8 extra_count;
    /* Zero means the original slot; nonzero is a one-based slot override. */
    guint8 role_slots[PA_THEME_COLOR_COUNT];
    /* Zero inherits existing styling; 1..32 selects a present physical slot. */
    guint8 component_slots[PA_THEME_COMPONENT_COUNT];
    guint8 geometry[PA_THEME_GEOMETRY_COUNT];
} PaThemePalette;
extern const gchar * const pa_theme_color_names[PA_THEME_COLOR_COUNT];
gboolean pa_theme_palette_parse (const gchar *data, gsize length,
    PaThemePalette *result, GError **error);
gboolean pa_theme_palette_edit (const PaThemePalette *current,
    gint64 expected_revision, const gchar *name, const gchar *color,
    PaThemePalette *result, GError **error);

/* Browser-local v1..v8 record; portable Hologram parser remains v1 only. */
gboolean pa_theme_palette_parse_local (const gchar *data, gsize length,
    PaThemePalette *result, GError **error);
gboolean pa_theme_palette_valid_slot_name (const gchar *name);

/* Returns a zero-based effective slot index for a shared color role. */
guint pa_theme_palette_role_slot (const PaThemePalette *palette, guint role);

/* Physical slots are contiguous; the twelve portable roles remain fixed. */
guint pa_theme_palette_slot_count (const PaThemePalette *palette);
gboolean pa_theme_palette_edit_slot (const PaThemePalette *current, gint64 expected_revision, guint slot, const gchar *color, PaThemePalette *result, GError **error);
