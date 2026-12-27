#include "pa-theme-store.h"
#include <gio/gio.h>
#include <glib/gstdio.h>
#include <json-glib/json-glib.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static gboolean
reject (GError **error, GIOErrorEnum code, const gchar *message)
{
    g_set_error_literal (error, G_IO_ERROR, code, message);
    return FALSE;
}

static gboolean
io_fail (GError **error, const gchar *message)
{
    int saved = errno;
    g_set_error (error, G_IO_ERROR, g_io_error_from_errno (saved),
                 "%s: %s", message, g_strerror (saved));
    return FALSE;
}

static gboolean
custom_id (const gchar *id)
{
    return id && strlen (id) <= 64 && g_ascii_islower (id[0]) &&
           strspn (id, "abcdefghijklmnopqrstuvwxyz0123456789-") == strlen (id) &&
           strcmp (id, "original-post-apollo") != 0;
}

static gchar *
path_for (const gchar *directory, const gchar *id)
{
    g_autofree gchar *name = g_strconcat (id, ".json", NULL);
    return g_build_filename (directory, name, NULL);
}

/* Serialize only bounded, terminated fields, then run the authoritative
 * native parser over the result before any disk write. */
static gchar *
encode (const PaThemePalette *palette, PaThemePalette *normalized,
        GError **error)
{
    g_autoptr(JsonBuilder) builder = NULL;
    g_autoptr(JsonNode) node = NULL;
    g_autoptr(JsonGenerator) generator = NULL;
    gsize size;
    g_autofree gchar *raw = NULL;
    PaThemePalette parsed;
    gboolean named = FALSE, assigned = FALSE, overridden = FALSE, state_overridden = FALSE, geometry = FALSE, materials = FALSE;

    if (!palette || !memchr (palette->id, 0, sizeof palette->id) ||
        !g_utf8_validate (palette->id, -1, NULL)) {
        reject (error, G_IO_ERROR_INVALID_DATA, "INVALID_ID");
        return NULL;
    }
    if (palette->extra_count > PA_THEME_MAX_SLOTS - PA_THEME_COLOR_COUNT) {
        reject (error, G_IO_ERROR_INVALID_DATA, "INVALID_EXTRA_COUNT");
        return NULL;
    }
    for (guint i = 0; i < pa_theme_palette_slot_count (palette); i++)
        if (!memchr (palette->colors[i], 0, sizeof palette->colors[i]) ||
            !g_utf8_validate (palette->colors[i], -1, NULL)) {
            reject (error, G_IO_ERROR_INVALID_DATA, "INVALID_COLOR");
            return NULL;
        }
    for (guint i = 0; i < pa_theme_palette_slot_count (palette); i++) {
        if (!memchr (palette->slot_names[i], 0, sizeof palette->slot_names[i]) ||
            !pa_theme_palette_valid_slot_name (palette->slot_names[i])) {
            reject (error, G_IO_ERROR_INVALID_DATA, "INVALID_SLOT_NAME");
            return NULL;
        }
        if (palette->slot_names[i][0]) named = TRUE;
    }
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++) {
        if (palette->role_slots[i] > pa_theme_palette_slot_count (palette)) {
            reject (error, G_IO_ERROR_INVALID_DATA, "INVALID_ROLE_SLOT");
            return NULL;
        }
        if (palette->role_slots[i] && palette->role_slots[i] != i + 1) assigned = TRUE;
    }
    for (guint i = 0; i < PA_THEME_COMPONENT_COUNT; i++) {
        if (palette->component_slots[i] > pa_theme_palette_slot_count (palette)) {
            reject (error, G_IO_ERROR_INVALID_DATA, "INVALID_COMPONENT_SLOT");
            return NULL;
        }
        if (palette->component_slots[i]) {
            overridden = TRUE;
            if (i >= PA_THEME_COMPONENT_V4_COUNT) state_overridden = TRUE;
        }
    }
    for (guint i = 0; i < PA_THEME_GEOMETRY_COUNT; i++) {
        if (palette->geometry[i] > pa_theme_geometry_limits[i] + 1) {
            reject (error, G_IO_ERROR_INVALID_DATA, "INVALID_GEOMETRY");
            return NULL;
        }
        if (palette->geometry[i]) {
            geometry = TRUE;
            if (i >= PA_THEME_GEOMETRY_V7_COUNT) materials = TRUE;
        }
    }
    builder = json_builder_new ();
    json_builder_begin_object (builder);
    json_builder_set_member_name (builder, "version");
    json_builder_add_int_value (builder, materials ? 8 : geometry ? 7 : palette->extra_count ? 6 : state_overridden ? 5 : overridden ? 4 : assigned ? 3 : named ? 2 : 1);
    json_builder_set_member_name (builder, "id");
    json_builder_add_string_value (builder, palette->id);
    json_builder_set_member_name (builder, "revision");
    json_builder_add_int_value (builder, palette->revision);
    json_builder_set_member_name (builder, "palette");
    json_builder_begin_object (builder);
    for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++) {
        json_builder_set_member_name (builder, pa_theme_color_names[i]);
        json_builder_add_string_value (builder, palette->colors[i]);
    }
    json_builder_end_object (builder);
    if (named || assigned || overridden || palette->extra_count || geometry) {
        json_builder_set_member_name (builder, "slot_names");
        json_builder_begin_array (builder);
        for (guint i = 0; i < pa_theme_palette_slot_count (palette); i++)
            json_builder_add_string_value (builder, palette->slot_names[i]);
        json_builder_end_array (builder);
    }
    if (assigned || overridden || palette->extra_count || geometry) {
        json_builder_set_member_name (builder, "role_slots");
        json_builder_begin_array (builder);
        for (guint i = 0; i < PA_THEME_COLOR_COUNT; i++)
            json_builder_add_int_value (builder, pa_theme_palette_role_slot (palette, i) + 1);
        json_builder_end_array (builder);
    }
    if (overridden || palette->extra_count || geometry) {
        json_builder_set_member_name (builder, "component_slots");
        json_builder_begin_array (builder);
        for (guint i = 0; i < ((state_overridden || palette->extra_count || geometry) ? PA_THEME_COMPONENT_COUNT : PA_THEME_COMPONENT_V4_COUNT); i++)
            json_builder_add_int_value (builder, palette->component_slots[i]);
        json_builder_end_array (builder);
    }
    if (palette->extra_count || geometry) {
        json_builder_set_member_name (builder, "extra_colors");
        json_builder_begin_array (builder);
        for (guint i = PA_THEME_COLOR_COUNT; i < pa_theme_palette_slot_count (palette); i++)
            json_builder_add_string_value (builder, palette->colors[i]);
        json_builder_end_array (builder);
    }
    if (geometry) {
        json_builder_set_member_name (builder, "geometry");
        json_builder_begin_array (builder);
        for (guint i = 0; i < (materials ? PA_THEME_GEOMETRY_COUNT : PA_THEME_GEOMETRY_V7_COUNT); i++)
            json_builder_add_int_value (builder, palette->geometry[i]);
        json_builder_end_array (builder);
    }
    json_builder_end_object (builder);
    node = json_builder_get_root (builder);
    generator = json_generator_new ();
    json_generator_set_root (generator, node);
    json_generator_set_pretty (generator, TRUE);
    raw = json_generator_to_data (generator, &size);
    if (!pa_theme_palette_parse_local (raw, size, &parsed, error))
        return NULL;
    /* Generate again from normalized RGB values if normalization changed case. */
    if (memcmp (palette->colors, parsed.colors,
                sizeof palette->colors) != 0)
        return encode (&parsed, normalized, error);
    *normalized = parsed;
    return g_steal_pointer (&raw);
}

static gboolean
private_directory (const gchar *directory, GError **error)
{
    struct stat st;
    if (!directory || !g_path_is_absolute (directory))
        return reject (error, G_IO_ERROR_INVALID_ARGUMENT, "ABSOLUTE_DIRECTORY_REQUIRED");
    if (g_lstat (directory, &st) < 0)
        return io_fail (error, "Theme directory");
    if (!S_ISDIR (st.st_mode) || st.st_uid != geteuid () || (st.st_mode & 077))
        return reject (error, G_IO_ERROR_PERMISSION_DENIED, "PRIVATE_DIRECTORY_REQUIRED");
    return TRUE;
}

static gboolean
read_palette (const gchar *path, const gchar *id, PaThemePalette *result,
              GError **error)
{
    struct stat st;
    g_autofree gchar *raw = NULL;
    gsize used = 0;
    PaThemePalette draft;
    int fd = g_open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0);

    if (fd < 0)
        return io_fail (error, "Read theme");
    if (fstat (fd, &st) < 0) {
        gboolean failed = io_fail (error, "Inspect theme");
        close (fd);
        return failed;
    }
    if (!S_ISREG (st.st_mode) || st.st_size > PA_THEME_MAX_BYTES) {
        close (fd);
        return reject (error, G_IO_ERROR_INVALID_DATA, "INVALID_THEME_FILE");
    }
    raw = g_malloc (PA_THEME_MAX_BYTES + 1);
    while (used < PA_THEME_MAX_BYTES + 1) {
        ssize_t count = read (fd, raw + used, PA_THEME_MAX_BYTES + 1 - used);
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0) {
            gboolean failed = io_fail (error, "Read theme bytes");
            close (fd);
            return failed;
        }
        if (count == 0)
            break;
        used += count;
    }
    close (fd);
    if (!pa_theme_palette_parse_local (raw, used, &draft, error))
        return FALSE;
    if (id && strcmp (draft.id, id) != 0)
        return reject (error, G_IO_ERROR_INVALID_DATA, "IDENTITY_MISMATCH");
    *result = draft;
    return TRUE;
}

gboolean
pa_theme_store_load (const gchar *directory, const gchar *id,
                     PaThemePalette *result, GError **error)
{
    g_autofree gchar *path = NULL;

    g_return_val_if_fail (result, FALSE);
    if (!custom_id (id))
        return reject (error, G_IO_ERROR_INVALID_ARGUMENT, "INVALID_CUSTOM_ID");
    if (!private_directory (directory, error))
        return FALSE;
    path = path_for (directory, id);
    return read_palette (path, id, result, error);
}

gboolean
pa_theme_store_save (const gchar *directory, const PaThemePalette *expected,
                     const PaThemePalette *draft, GError **error)
{
    PaThemePalette clean, baseline, actual;
    g_autofree gchar *path = NULL;
    g_autofree gchar *lock_path = NULL;
    int fd;
    struct stat st;
    gboolean ok = FALSE;
    g_autofree gchar *data = encode (draft, &clean, error);
    if (!data)
        return FALSE;
    if (!custom_id (clean.id))
        return reject (error, G_IO_ERROR_PERMISSION_DENIED, "PROTECTED_OR_INVALID_ID");
    if (expected) {
        g_autofree gchar *checked = encode (expected, &baseline, error);
        if (!checked)
            return FALSE;
        if (strcmp (baseline.id, clean.id) || clean.revision <= baseline.revision)
            return reject (error, G_IO_ERROR_INVALID_ARGUMENT, "INVALID_REVISION_TRANSITION");
    } else if (clean.revision != 0) {
        return reject (error, G_IO_ERROR_INVALID_ARGUMENT, "NEW_THEME_REVISION_NOT_ZERO");
    }
    if (!private_directory (directory, error))
        return FALSE;
    path = path_for (directory, clean.id);
    lock_path = g_build_filename (directory, ".writer.lock", NULL);
    fd = g_open (lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0)
        return io_fail (error, "Open writer lock");
    if (fstat (fd, &st) < 0) {
        io_fail (error, "Inspect writer lock");
        goto done;
    }
    if (!S_ISREG (st.st_mode) || st.st_uid != geteuid ()) {
        reject (error, G_IO_ERROR_PERMISSION_DENIED, "INVALID_WRITER_LOCK");
        goto done;
    }
    if (flock (fd, LOCK_EX | LOCK_NB) < 0) {
        io_fail (error, "Acquire writer lock");
        goto done;
    }
    if (expected) {
        if (!read_palette (path, clean.id, &actual, error))
            goto done;
        if (actual.revision != baseline.revision || actual.extra_count != baseline.extra_count ||
            memcmp (actual.colors, baseline.colors, sizeof actual.colors) ||
            memcmp (actual.slot_names, baseline.slot_names, sizeof actual.slot_names) ||
            memcmp (actual.role_slots, baseline.role_slots, sizeof actual.role_slots) ||
            memcmp (actual.component_slots, baseline.component_slots, sizeof actual.component_slots) ||
            memcmp (actual.geometry, baseline.geometry, sizeof actual.geometry)) {
            reject (error, G_IO_ERROR_BUSY, "STALE_BASELINE");
            goto done;
        }
    } else {
        if (g_lstat (path, &st) == 0) {
            reject (error, G_IO_ERROR_EXISTS, "THEME_ALREADY_EXISTS");
            goto done;
        }
        if (errno != ENOENT) {
            io_fail (error, "Inspect new theme path");
            goto done;
        }
    }
    ok = g_file_set_contents_full (path, data, -1,
          G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE,
          0600, error);
done:
    close (fd); /* release lock even on failure */
    return ok;
}

gboolean
pa_theme_store_duplicate (const gchar *directory, const PaThemePalette *source,
                          const gchar *new_id, PaThemePalette *result,
                          GError **error)
{
    PaThemePalette draft;
    g_autofree gchar *checked = NULL;

    g_return_val_if_fail (result, FALSE);
    if (!custom_id (new_id))
        return reject (error, G_IO_ERROR_INVALID_ARGUMENT, "INVALID_CUSTOM_ID");
    checked = encode (source, &draft, error);
    if (!checked)
        return FALSE;
    memset (draft.id, 0, sizeof draft.id);
    g_strlcpy (draft.id, new_id, sizeof draft.id);
    draft.revision = 0;
    if (!pa_theme_store_save (directory, NULL, &draft, error))
        return FALSE;
    *result = draft;
    return TRUE;
}

/* B3b active snapshot API */
gboolean
pa_theme_store_validate (const PaThemePalette *value, PaThemePalette *normalized,
                         GError **error)
{
    g_autofree gchar *raw = NULL;

    g_return_val_if_fail (normalized != NULL, FALSE);
    raw = encode (value, normalized, error);
    return raw != NULL;
}

static gboolean
same_palette (const PaThemePalette *a, const PaThemePalette *b)
{
    return strcmp (a->id, b->id) == 0 && a->revision == b->revision && a->extra_count == b->extra_count &&
           memcmp (a->colors, b->colors, sizeof a->colors) == 0 &&
           memcmp (a->slot_names, b->slot_names, sizeof a->slot_names) == 0 &&
           memcmp (a->role_slots, b->role_slots, sizeof a->role_slots) == 0 &&
           memcmp (a->component_slots, b->component_slots, sizeof a->component_slots) == 0 &&
           memcmp (a->geometry, b->geometry, sizeof a->geometry) == 0;
}

gboolean
pa_theme_store_active_load (const gchar *directory, PaThemePalette *result,
                            GError **error)
{
    g_autofree gchar *path = NULL;

    g_return_val_if_fail (result != NULL, FALSE);
    if (!private_directory (directory, error))
        return FALSE;
    path = g_build_filename (directory, ".active.json", NULL);
    return read_palette (path, NULL, result, error);
}

/* Same cooperative writer lock as the library. The active record is a full
 * snapshot, not an alias to a mutable saved library theme. Snapshot comparison
 * cannot detect an intervening change that returned to the identical value.
 * One profile manager is the intended writer; cross-process sync is later. */
gboolean
pa_theme_store_active_save (const gchar *directory, const PaThemePalette *expected,
                            const PaThemePalette *value, GError **error)
{
    PaThemePalette clean, baseline, actual;
    g_autofree gchar *path = NULL;
    g_autofree gchar *lock_path = NULL;
    int fd;
    struct stat st;
    gboolean ok = FALSE;
    g_autofree gchar *raw = encode (value, &clean, error);
    if (!raw || !private_directory (directory, error))
        return FALSE;
    if (expected && !pa_theme_store_validate (expected, &baseline, error))
        return FALSE;
    path = g_build_filename (directory, ".active.json", NULL);
    lock_path = g_build_filename (directory, ".writer.lock", NULL);
    fd = g_open (lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0)
        return io_fail (error, "Open writer lock");
    if (fstat (fd, &st) < 0) {
        io_fail (error, "Inspect writer lock");
        goto done;
    }
    if (!S_ISREG (st.st_mode) || st.st_uid != geteuid ()) {
        reject (error, G_IO_ERROR_PERMISSION_DENIED, "INVALID_WRITER_LOCK");
        goto done;
    }
    if (flock (fd, LOCK_EX | LOCK_NB) < 0) {
        io_fail (error, "Acquire writer lock");
        goto done;
    }
    if (expected) {
        if (!read_palette (path, NULL, &actual, error))
            goto done;
        if (!same_palette (&baseline, &actual)) {
            reject (error, G_IO_ERROR_BUSY, "STALE_ACTIVE_SNAPSHOT");
            goto done;
        }
    } else {
        if (g_lstat (path, &st) == 0) {
            reject (error, G_IO_ERROR_EXISTS, "ACTIVE_SNAPSHOT_EXISTS");
            goto done;
        }
        if (errno != ENOENT) {
            io_fail (error, "Inspect active snapshot");
            goto done;
        }
    }
    ok = g_file_set_contents_full (path, raw, -1,
          G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE,
          0600, error);
done:
    close (fd);
    return ok;
}

/* B6a: bounded, read-only discovery. All records pass the existing loader. */
static gint
compare_theme_ids (gconstpointer a, gconstpointer b)
{
    return g_strcmp0 (*(const gchar * const *)a, *(const gchar * const *)b);
}

GPtrArray *
pa_theme_store_list (const gchar *directory, guint *skipped, GError **error)
{
    g_autoptr(GDir) dir = NULL;
    g_autoptr(GPtrArray) ids = NULL;
    const gchar *name;
    guint entries = 0, invalid = 0;

    if (skipped) *skipped = 0;
    if (!private_directory (directory, error)) return NULL;
    dir = g_dir_open (directory, 0, error);
    if (!dir) return NULL;
    ids = g_ptr_array_new_with_free_func (g_free);
    while ((name = g_dir_read_name (dir))) {
        g_autofree gchar *id = NULL;
        PaThemePalette palette;
        if (++entries > 1024) {
            reject (error, G_IO_ERROR_FAILED, "THEME_LIBRARY_SCAN_LIMIT");
            return NULL;
        }
        if (name[0] == '.' || !g_str_has_suffix (name, ".json")) continue;
        id = g_strndup (name, strlen (name) - 5);
        if (!pa_theme_store_load (directory, id, &palette, NULL)) {
            invalid++;
            continue;
        }
        g_ptr_array_add (ids, g_steal_pointer (&id));
    }
    g_ptr_array_sort (ids, compare_theme_ids);
    if (skipped) *skipped = invalid;
    return g_steal_pointer (&ids);
}
