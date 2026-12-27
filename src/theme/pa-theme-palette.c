#include "pa-theme-palette.h"
#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include <string.h>

const gchar * const pa_theme_color_names[] = {
    "red", "orange", "yellow", "green", "omnitrix", "cyan",
    "blue", "magenta", "purple", "white", "black", "dark"
};

const guint pa_theme_geometry_limits[] = {4, 16, 4, 16, 100, 16, 100, 100, 16, 100};

static gboolean fail (GError **error, const gchar *reason)
{
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, reason);
    return FALSE;
}

static gboolean valid_color (const gchar *value)
{
    if (!value || strlen (value) != 7 || value[0] != '#') return FALSE;
    for (guint i = 1; i < 7; i++)
        if (!g_ascii_isxdigit (value[i])) return FALSE;
    return TRUE;
}

static gboolean valid_id (const gchar *id)
{
    return id && g_ascii_islower (id[0]) && strlen (id) <= 64 &&
        strspn (id, "abcdefghijklmnopqrstuvwxyz0123456789-") == strlen (id);
}

static gboolean exact_keys (JsonObject *object, const gchar * const *keys, guint count)
{
    if (json_object_get_size (object) != count) return FALSE;
    for (guint i = 0; i < count; i++)
        if (!json_object_has_member (object, keys[i])) return FALSE;
    return TRUE;
}

static gboolean node_has_type (JsonNode *node, GType type)
{
    return node && JSON_NODE_HOLDS_VALUE (node) && json_node_get_value_type (node) == type;
}

typedef struct { GHashTable *objects; gboolean duplicate; } ParseAudit;
static void object_member (JsonParser *parser, JsonObject *object, gchar *name, gpointer data)
{
    ParseAudit *audit = data;
    GHashTable *members = g_hash_table_lookup (audit->objects, object);

    (void) parser;
    if (!members) {
        members = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
        g_hash_table_insert (audit->objects, json_object_ref (object), members);
    }
    if (g_hash_table_contains (members, name)) audit->duplicate = TRUE;
    else g_hash_table_add (members, g_strdup (name));
}

gboolean pa_theme_palette_valid_slot_name (const gchar *name)
{
    const gchar *p;
    if (!name || strlen (name) > 128 || !g_utf8_validate (name, -1, NULL) ||
        g_utf8_strlen (name, -1) > 32) return FALSE;
    for (p = name; *p; p = g_utf8_next_char (p)) {
        gunichar c = g_utf8_get_char (p);
        if (g_unichar_iscntrl (c) || g_unichar_type (c) == G_UNICODE_FORMAT ||
            c == 0x2028 || c == 0x2029) return FALSE;
    }
    return TRUE;
}

static gboolean parse_record (const gchar *data, gsize length, gboolean local,
                              PaThemePalette *result, GError **error)
{
    static const gchar * const keys[] = {"version", "id", "revision", "palette"};
    static const gchar * const local_keys[] = {"version", "id", "revision", "palette", "slot_names"};
    static const gchar * const role_keys[] = {"version", "id", "revision", "palette", "slot_names", "role_slots"};
    static const gchar * const component_keys[] = {"version", "id", "revision", "palette", "slot_names", "role_slots", "component_slots"};
    static const gchar * const extra_keys[] = {"version", "id", "revision", "palette", "slot_names", "role_slots", "component_slots", "extra_colors"};
    static const gchar * const geometry_keys[] = {"version", "id", "revision", "palette", "slot_names", "role_slots", "component_slots", "extra_colors", "geometry"};
    PaThemePalette draft = {0};
    gint64 version;
    g_autoptr(GHashTable) objects = NULL;
    ParseAudit audit = {NULL, FALSE};
    g_autoptr(JsonParser) parser = NULL;
    gulong handler;
    gboolean parsed;
    JsonNode *root, *node;
    JsonObject *document, *palette;

    g_return_val_if_fail (result, FALSE);
    if (!data || !length || length > PA_THEME_MAX_BYTES) return fail (error, "INVALID_SIZE");
    if (memchr (data, 0, length) || !g_utf8_validate (data, length, NULL) ||
        g_strstr_len (data, length, "\\u0000")) return fail (error, "INVALID_ENCODING");
    objects = g_hash_table_new_full (g_direct_hash, g_direct_equal,
        (GDestroyNotify) json_object_unref, (GDestroyNotify) g_hash_table_unref);
    audit.objects = objects;
    parser = json_parser_new ();
    json_parser_set_strict (parser, TRUE);
    handler = g_signal_connect (parser, "object-member", G_CALLBACK (object_member), &audit);
    parsed = json_parser_load_from_data (parser, data, length, error);
    g_signal_handler_disconnect (parser, handler);
    if (!parsed) return FALSE;
    if (audit.duplicate) return fail (error, "DUPLICATE_KEY");
    root = json_parser_get_root (parser);
    if (!root || !JSON_NODE_HOLDS_OBJECT (root)) return fail (error, "INVALID_DOCUMENT");
    document = json_node_get_object (root);
    node = json_object_get_member (document, "version");
    if (!node_has_type (node, G_TYPE_INT64)) return fail (error, "UNSUPPORTED_VERSION");
    version = json_node_get_int (node);
    if (version == 1) {
        if (!exact_keys (document, keys, G_N_ELEMENTS (keys))) return fail (error, "INVALID_DOCUMENT");
    } else if (local && (version == 2 || version == 3 || version == 4 || version == 5 || version == 6 || version == 7 || version == 8)) {
        JsonArray *names;
        if (version == 2 ? !exact_keys (document, local_keys, G_N_ELEMENTS (local_keys)) :
                           version == 3 ? !exact_keys (document, role_keys, G_N_ELEMENTS (role_keys)) :
                           version >= 7 ? !exact_keys (document, geometry_keys, G_N_ELEMENTS (geometry_keys)) :
                           version == 6 ? !exact_keys (document, extra_keys, G_N_ELEMENTS (extra_keys)) :
                           !exact_keys (document, component_keys, G_N_ELEMENTS (component_keys)))
            return fail (error, "INVALID_DOCUMENT");
        if (version >= 6) {
            JsonArray *extras;
            guint count;
            node = json_object_get_member (document, "extra_colors");
            if (!node || !JSON_NODE_HOLDS_ARRAY (node)) return fail (error, "INVALID_EXTRA_COLORS");
            extras = json_node_get_array (node);
            count = json_array_get_length (extras);
            if ((!count && version == 6) || count > PA_THEME_MAX_SLOTS - PA_THEME_COLOR_COUNT) return fail (error, "INVALID_EXTRA_COUNT");
            draft.extra_count = count;
            for (guint i = 0; i < count; i++) {
                node = json_array_get_element (extras, i);
                if (!node_has_type (node, G_TYPE_STRING) || !valid_color (json_node_get_string (node)))
                    return fail (error, "INVALID_EXTRA_COLOR");
                for (guint j = 0; j < 7; j++)
                    draft.colors[PA_THEME_COLOR_COUNT + i][j] = g_ascii_toupper (json_node_get_string (node)[j]);
            }
        }
        node = json_object_get_member (document, "slot_names");
        if (!node || !JSON_NODE_HOLDS_ARRAY (node)) return fail (error, "INVALID_SLOT_NAMES");
        names = json_node_get_array (node);
        if (json_array_get_length (names) != pa_theme_palette_slot_count (&draft)) return fail (error, "INVALID_SLOT_NAMES");
        for (guint i = 0; i < pa_theme_palette_slot_count (&draft); i++) {
            node = json_array_get_element (names, i);
            if (!node_has_type (node, G_TYPE_STRING) || !pa_theme_palette_valid_slot_name (json_node_get_string (node)))
                return fail (error, "INVALID_SLOT_NAME");
            g_strlcpy (draft.slot_names[i], json_node_get_string (node), sizeof draft.slot_names[i]);
        }
        if (version >= 3) {
            JsonArray *roles;
            node = json_object_get_member (document, "role_slots");
            if (!node || !JSON_NODE_HOLDS_ARRAY (node)) return fail (error, "INVALID_ROLE_SLOTS");
            roles = json_node_get_array (node);
            if (json_array_get_length (roles) != PA_THEME_COLOR_COUNT) return fail (error, "INVALID_ROLE_SLOTS");
            for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++) {
                gint64 slot;
                node = json_array_get_element (roles, i);
                if (!node_has_type (node, G_TYPE_INT64)) return fail (error, "INVALID_ROLE_SLOT");
                slot = json_node_get_int (node);
                if (slot < 1 || slot > pa_theme_palette_slot_count (&draft)) return fail (error, "INVALID_ROLE_SLOT");
                draft.role_slots[i] = slot == i + 1 ? 0 : (guint8) slot;
            }
        }
        if (version >= 4) {
            JsonArray *components;
            guint count = version == 4 ? PA_THEME_COMPONENT_V4_COUNT : PA_THEME_COMPONENT_COUNT;
            node = json_object_get_member (document, "component_slots");
            if (!node || !JSON_NODE_HOLDS_ARRAY (node)) return fail (error, "INVALID_COMPONENT_SLOTS");
            components = json_node_get_array (node);
            if (json_array_get_length (components) != count) return fail (error, "INVALID_COMPONENT_SLOTS");
            for (guint i = 0; i < count; i++) {
                gint64 slot;
                node = json_array_get_element (components, i);
                if (!node_has_type (node, G_TYPE_INT64)) return fail (error, "INVALID_COMPONENT_SLOT");
                slot = json_node_get_int (node);
                if (slot < 0 || slot > pa_theme_palette_slot_count (&draft)) return fail (error, "INVALID_COMPONENT_SLOT");
                draft.component_slots[i] = (guint8) slot;
            }
        }
        if (version >= 7) {
            JsonArray *geometry;
            guint count = version == 7 ? PA_THEME_GEOMETRY_V7_COUNT : PA_THEME_GEOMETRY_COUNT;
            node = json_object_get_member (document, "geometry");
            if (!node || !JSON_NODE_HOLDS_ARRAY (node)) return fail (error, "INVALID_GEOMETRY");
            geometry = json_node_get_array (node);
            if (json_array_get_length (geometry) != count) return fail (error, "INVALID_GEOMETRY");
            for (guint i = 0; i < count; i++) {
                gint64 encoded;
                node = json_array_get_element (geometry, i);
                if (!node_has_type (node, G_TYPE_INT64)) return fail (error, "INVALID_GEOMETRY");
                encoded = json_node_get_int (node);
                if (encoded < 0 || encoded > pa_theme_geometry_limits[i] + 1) return fail (error, "INVALID_GEOMETRY");
                draft.geometry[i] = (guint8) encoded;
            }
        }
    } else return fail (error, "UNSUPPORTED_VERSION");
    node = json_object_get_member (document, "id");
    if (!node_has_type (node, G_TYPE_STRING) || !valid_id (json_node_get_string (node)))
        return fail (error, "INVALID_ID");
    g_strlcpy (draft.id, json_node_get_string (node), sizeof draft.id);
    node = json_object_get_member (document, "revision");
    if (!node_has_type (node, G_TYPE_INT64)) return fail (error, "INVALID_REVISION");
    draft.revision = json_node_get_int (node);
    if (draft.revision < 0 || draft.revision > PA_THEME_MAX_REVISION) return fail (error, "INVALID_REVISION");
    node = json_object_get_member (document, "palette");
    if (!node || !JSON_NODE_HOLDS_OBJECT (node)) return fail (error, "INVALID_PALETTE");
    palette = json_node_get_object (node);
    if (!exact_keys (palette, pa_theme_color_names, PA_THEME_COLOR_COUNT)) return fail (error, "INVALID_PALETTE_KEYS");
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++) {
        node = json_object_get_member (palette, pa_theme_color_names[i]);
        if (!node_has_type (node, G_TYPE_STRING) || !valid_color (json_node_get_string (node)))
            return fail (error, "INVALID_COLOR");
        for (guint j = 0; j < 7; j++) draft.colors[i][j] = g_ascii_toupper (json_node_get_string (node)[j]);
    }
    *result = draft;
    return TRUE;
}

gboolean pa_theme_palette_parse (const gchar *data, gsize length, PaThemePalette *result, GError **error)
{
    return parse_record (data, length, FALSE, result, error);
}

gboolean pa_theme_palette_parse_local (const gchar *data, gsize length, PaThemePalette *result, GError **error)
{
    return parse_record (data, length, TRUE, result, error);
}

guint pa_theme_palette_slot_count (const PaThemePalette *palette)
{
    return PA_THEME_COLOR_COUNT + MIN (palette->extra_count, PA_THEME_MAX_SLOTS - PA_THEME_COLOR_COUNT);
}

gboolean pa_theme_palette_edit_slot (const PaThemePalette *current, gint64 expected_revision,
    guint slot, const gchar *color, PaThemePalette *result, GError **error)
{
    PaThemePalette draft;
    gchar normalized[8] = {0};
    g_return_val_if_fail (current && result, FALSE);
    if (!memchr (current->id, 0, sizeof current->id) || !valid_id (current->id) ||
        current->revision < 0 || current->revision > PA_THEME_MAX_REVISION ||
        current->extra_count > PA_THEME_MAX_SLOTS - PA_THEME_COLOR_COUNT)
        return fail (error, "INVALID_BASELINE");
    for (guint i = 0; i < pa_theme_palette_slot_count (current); i++)
        if (!memchr (current->colors[i], 0, sizeof current->colors[i]) || !valid_color (current->colors[i]))
            return fail (error, "INVALID_BASELINE");
    if (current->revision != expected_revision) return fail (error, "STALE_REVISION");
    if (slot >= pa_theme_palette_slot_count (current) || !valid_color (color)) return fail (error, "INVALID_EDIT");
    draft = *current;
    for (guint j = 0; j < 7; j++) normalized[j] = g_ascii_toupper (color[j]);
    if (g_ascii_strcasecmp (draft.colors[slot], normalized)) {
        if (draft.revision == PA_THEME_MAX_REVISION) return fail (error, "REVISION_EXHAUSTED");
        memcpy (draft.colors[slot], normalized, 8);
        draft.revision++;
    }
    *result = draft;
    return TRUE;
}

gboolean pa_theme_palette_edit (const PaThemePalette *current, gint64 expected_revision,
    const gchar *name, const gchar *color, PaThemePalette *result, GError **error)
{
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++)
        if (g_strcmp0 (name, pa_theme_color_names[i]) == 0)
            return pa_theme_palette_edit_slot (current, expected_revision, i, color, result, error);
    return fail (error, "INVALID_EDIT");
}

guint pa_theme_palette_role_slot (const PaThemePalette *palette, guint role)
{
    g_return_val_if_fail (palette && role < PA_THEME_COLOR_COUNT, 0);
    return palette->role_slots[role] > 0 && palette->role_slots[role] <= pa_theme_palette_slot_count (palette) ?
        palette->role_slots[role] - 1 : role;
}
