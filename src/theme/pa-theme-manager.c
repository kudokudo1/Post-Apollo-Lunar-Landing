#include "pa-theme-manager.h"
#include "pa-theme-store.h"
#include <gio/gio.h>
#include <string.h>

struct _PaThemeManager {
    gchar *directory;
    gchar *recovery_reason;
    PaThemePalette original, committed, draft;
    gboolean has_snapshot, previewing;
};

static gboolean reject (GError **error, const gchar *reason)
{
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, reason);
    return FALSE;
}

static gboolean same (const PaThemePalette *a, const PaThemePalette *b)
{
    return strcmp (a->id, b->id) == 0 && a->revision == b->revision && a->extra_count == b->extra_count &&
           memcmp (a->colors, b->colors, sizeof a->colors) == 0 &&
           memcmp (a->slot_names, b->slot_names, sizeof a->slot_names) == 0 &&
           memcmp (a->role_slots, b->role_slots, sizeof a->role_slots) == 0 &&
           memcmp (a->component_slots, b->component_slots, sizeof a->component_slots) == 0 &&
           memcmp (a->geometry, b->geometry, sizeof a->geometry) == 0;
}

static gboolean allowed (PaThemeManager *m, const PaThemePalette *value)
{
    return strcmp (value->id, m->original.id) != 0 || same (value, &m->original);
}

PaThemeManager *pa_theme_manager_new (const gchar *directory,
                                      const PaThemePalette *original,
                                      GError **error)
{
    PaThemePalette clean, active;
    PaThemeManager *m;
    g_autoptr(GError) local = NULL;
    if (!directory || !g_path_is_absolute (directory)) {
        reject (error, "ABSOLUTE_DIRECTORY_REQUIRED");
        return NULL;
    }
    if (!pa_theme_store_validate (original, &clean, error))
        return NULL;
    if (strcmp (clean.id, "original-post-apollo") || clean.revision != 0) {
        reject (error, "INVALID_BUILTIN");
        return NULL;
    }
    m = g_new0 (PaThemeManager, 1);
    m->directory = g_strdup (directory);
    m->original = m->committed = clean;
    if (pa_theme_store_active_load (directory, &active, &local)) {
        if (allowed (m, &active)) {
            m->committed = active;
            m->has_snapshot = TRUE;
        } else {
            m->recovery_reason = g_strdup ("BUILTIN_SNAPSHOT_MISMATCH");
        }
    } else if (!g_error_matches (local, G_IO_ERROR, G_IO_ERROR_NOT_FOUND) ||
               !g_file_test (directory, G_FILE_TEST_IS_DIR)) {
        m->recovery_reason = g_strdup (local ? local->message : "ACTIVE_READ_FAILED");
    }
    return m;
}

void pa_theme_manager_free (PaThemeManager *m)
{
    if (!m) return;
    g_free (m->directory);
    g_free (m->recovery_reason);
    g_free (m);
}

const PaThemePalette *pa_theme_manager_effective (PaThemeManager *m)
{
    return m->previewing ? &m->draft : &m->committed;
}
const PaThemePalette *pa_theme_manager_committed (PaThemeManager *m)
{
    return &m->committed;
}
const gchar *pa_theme_manager_recovery_reason (PaThemeManager *m)
{
    return m->recovery_reason;
}

gboolean pa_theme_manager_preview (PaThemeManager *m, const PaThemePalette *draft,
                                   GError **error)
{
    PaThemePalette clean;
    if (!pa_theme_store_validate (draft, &clean, error)) return FALSE;
    if (!allowed (m, &clean)) return reject (error, "PROTECTED_BUILTIN");
    m->draft = clean;
    m->previewing = TRUE;
    return TRUE;
}
gboolean pa_theme_manager_prepare_portable (PaThemeManager *m,
                                             const gchar *data, gsize length,
                                             PaThemePalette *result, gboolean *changed,
                                             GError **error)
{
    PaThemePalette imported, draft, clean;
    gboolean assigned[PA_THEME_MAX_SLOTS] = {FALSE};
    gboolean modified = FALSE;
    g_return_val_if_fail (m && result && changed, FALSE);
    if (m->recovery_reason) return reject (error, "RECOVERY_REQUIRED_NO_PREVIEW");
    if (m->previewing) return reject (error, "FINISH_LOCAL_PREVIEW_FIRST");
    /* The existing portable parser is intentionally v1 only. No CSS,
     * browser-local v8, arbitrary properties, profile paths or scripts. */
    if (!pa_theme_palette_parse (data, length, &imported, error)) return FALSE;
    draft = m->committed;
    for (guint role = 0; role < PA_THEME_COLOR_COUNT; role++) {
        guint slot = pa_theme_palette_role_slot (&draft, role);
        if (slot >= pa_theme_palette_slot_count (&draft))
            return reject (error, "INVALID_BROWSER_ROLE_SLOT");
        if (assigned[slot] && strcmp (draft.colors[slot], imported.colors[role]))
            return reject (error, "ALIASED_BROWSER_ROLES_CONFLICT");
        assigned[slot] = TRUE;
        if (strcmp (draft.colors[slot], imported.colors[role])) {
            g_strlcpy (draft.colors[slot], imported.colors[role], sizeof draft.colors[slot]);
            modified = TRUE;
        }
    }
    if (modified) {
        if (same (&m->committed, &m->original)) {
            g_strlcpy (draft.id, "browser-custom", sizeof draft.id);
            draft.revision = 0;
        }
        if (draft.revision == PA_THEME_MAX_REVISION)
            return reject (error, "REVISION_EXHAUSTED");
        draft.revision++;
    }
    if (!pa_theme_store_validate (&draft, &clean, error)) return FALSE;
    if (!allowed (m, &clean)) return reject (error, "PROTECTED_BUILTIN");
    *result = clean;
    *changed = modified;
    return TRUE;
}

void pa_theme_manager_cancel (PaThemeManager *m)
{
    m->previewing = FALSE;
}

static gboolean commit (PaThemeManager *m, const PaThemePalette *value, GError **error)
{
    if (m->recovery_reason)
        return reject (error, "RECOVERY_REQUIRED_NO_WRITE");
    if (!pa_theme_store_active_save (m->directory,
              m->has_snapshot ? &m->committed : NULL, value, error))
        return FALSE;
    m->committed = *value;
    m->has_snapshot = TRUE;
    m->previewing = FALSE;
    return TRUE;
}

gboolean pa_theme_manager_apply (PaThemeManager *m, GError **error)
{
    if (!m->previewing) return reject (error, "NO_PREVIEW");
    return commit (m, &m->draft, error);
}
gboolean pa_theme_manager_restore (PaThemeManager *m, GError **error)
{
    return commit (m, &m->original, error);
}
