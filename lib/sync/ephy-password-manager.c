/* -*- Mode: C; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/*
 *  Copyright © 2017 Gabriel Ivascu <gabrielivascu@gnome.org>
 *
 *  This file is part of Epiphany.
 *
 *  Epiphany is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  Epiphany is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with Epiphany.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "config.h"

#include "ephy-password-manager.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>

#include <glib/gi18n.h>

#include "ephy-debug.h"
#include "ephy-settings.h"
#include "ephy-sync-utils.h"
#include "ephy-synchronizable-manager.h"
#include "pa-bitwarden-current-snapshot.h"

void
ephy_password_request_data_free (EphyPasswordRequestData *request_data)
{
  g_assert (request_data);

  g_free (request_data->origin);
  g_free (request_data->target_origin);
  g_free (request_data->username);
  g_free (request_data->password);
  g_free (request_data->usernameField);
  g_free (request_data->passwordField);

  g_free (request_data);
}

const SecretSchema *
ephy_password_manager_get_password_schema (void)
{
  static const SecretSchema schema = {
    CREDENTIAL_NAMESPACE ".FormPassword", SECRET_SCHEMA_NONE,
    {
      { ID_KEY, SECRET_SCHEMA_ATTRIBUTE_STRING },
      { ORIGIN_KEY, SECRET_SCHEMA_ATTRIBUTE_STRING },
      { TARGET_ORIGIN_KEY, SECRET_SCHEMA_ATTRIBUTE_STRING },
      { USERNAME_FIELD_KEY, SECRET_SCHEMA_ATTRIBUTE_STRING },
      { PASSWORD_FIELD_KEY, SECRET_SCHEMA_ATTRIBUTE_STRING },
      { USERNAME_KEY, SECRET_SCHEMA_ATTRIBUTE_STRING },
      { SERVER_TIME_MODIFIED_KEY, SECRET_SCHEMA_ATTRIBUTE_STRING},
      { "NULL", 0 },
    }
  };
  return &schema;
}

struct _EphyPasswordManager {
  GObject parent_instance;

  GHashTable *cache;
};

enum {
  SYNCHRONIZABLE_DELETED,
  SYNCHRONIZABLE_MODIFIED,
  LAST_SIGNAL
};

static guint signals[LAST_SIGNAL];

/* PA P5c.11a: a process owner plus a nonblocking Linux file reservation.
 * Only cooperating manual creation and migration operations are covered.
 * Keep the descriptor open from fresh preflight until native completion.
 * Never unlink the lock file: that could create two independent lock inodes.
 * The mutex protects only owner/descriptor bookkeeping, never async work. */
static GMutex pa_create_mutex;
static GTask *pa_create_owner;
static int pa_create_fd = -1;

static int
pa_open_creation_lock (gboolean recovery, GError **error)
{
  g_autoptr (GKeyFile) info = g_key_file_new ();
  g_autofree char *name = NULL;
  g_autofree char *expected = NULL;
  struct stat dir_st, file_st, named_st;
  const char *lock_name = ".pa-credential-creation-v1.lock";
  int dirfd = -1, fd = -1, saved_errno;

  if (!g_key_file_load_from_file (info, "/.flatpak-info", G_KEY_FILE_NONE, NULL))
    goto denied;
  name = g_key_file_get_string (info, "Application", "name", NULL);
  if (!name || !g_application_id_is_valid (name))
    goto denied;
  expected = g_build_filename (g_get_home_dir (), ".var", "app", name, "data", NULL);
  if (g_strcmp0 (g_get_user_data_dir (), expected) ||
      g_strcmp0 (g_getenv ("XDG_DATA_HOME"), expected))
    goto denied;
  dirfd = open (expected, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dirfd < 0 || fstat (dirfd, &dir_st) != 0 ||
      !S_ISDIR (dir_st.st_mode) || dir_st.st_uid != geteuid () ||
      (dir_st.st_mode & 0022))
    goto denied;
  fd = openat (dirfd, lock_name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
  if (fd < 0 || fstat (fd, &file_st) != 0 || !S_ISREG (file_st.st_mode) ||
      file_st.st_uid != geteuid () || (file_st.st_mode & 0777) != 0600 ||
      file_st.st_nlink != 1 || file_st.st_size != 0)
    goto denied;
  if (flock (fd, LOCK_EX | LOCK_NB) != 0) {
    saved_errno = errno;
    close (fd);
    close (dirfd);
    g_set_error_literal (error, G_IO_ERROR,
                         (saved_errno == EWOULDBLOCK || saved_errno == EAGAIN) ?
                         G_IO_ERROR_PENDING : G_IO_ERROR_FAILED,
                         (saved_errno == EWOULDBLOCK || saved_errno == EAGAIN) ?
                         "Another credential creation is pending" :
                         "Credential creation lock unavailable");
    return -1;
  }
  if (fstatat (dirfd, lock_name, &named_st, AT_SYMLINK_NOFOLLOW) != 0 ||
      file_st.st_dev != named_st.st_dev || file_st.st_ino != named_st.st_ino ||
      named_st.st_nlink != 1)
    goto denied;
  /* An unfinished re-key journal blocks every cooperating local writer.
   * Inspect the entry without following links and while holding the same
   * interprocess lock. Even an invalid entry requires explicit recovery.
   * No automatic deletion or recovery is performed by ordinary writers. */
  if (fstatat (dirfd, ".pa-credential-rekey-v1.journal", &named_st,
               AT_SYMLINK_NOFOLLOW) == 0) {
    if (!recovery) {
      close (fd);
      close (dirfd);
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PENDING,
                           "Credential recovery required before writing");
      return -1;
    }
  } else if (errno != ENOENT)
    goto denied;
  close (dirfd);
  return fd;

denied:
  if (fd >= 0)
    close (fd);
  if (dirfd >= 0)
    close (dirfd);
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                       "Credential creation requires a safe app-private lock file");
  return -1;
}

static gboolean
pa_reserve_creation_internal (GTask *owner, gboolean recovery, GError **error)
{
  gboolean ok;
  g_return_val_if_fail (G_IS_TASK (owner), FALSE);
  g_mutex_lock (&pa_create_mutex);
  if (pa_create_owner) {
    g_mutex_unlock (&pa_create_mutex);
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PENDING,
                         "Another credential creation is pending");
    return FALSE;
  }
  pa_create_fd = pa_open_creation_lock (recovery, error);
  ok = pa_create_fd >= 0;
  if (ok)
    pa_create_owner = owner;
  g_mutex_unlock (&pa_create_mutex);
  return ok;
}

gboolean
pa_password_manager_reserve_creation (GTask *owner, GError **error)
{
  return pa_reserve_creation_internal (owner, FALSE, error);
}

static gboolean
pa_transfer_creation (GTask *from, GTask *to)
{
  gboolean ok;
  g_mutex_lock (&pa_create_mutex);
  ok = pa_create_owner == from && pa_create_fd >= 0;
  if (ok)
    pa_create_owner = to;
  g_mutex_unlock (&pa_create_mutex);
  return ok;
}

void
pa_password_manager_release_creation (GTask *owner)
{
  g_mutex_lock (&pa_create_mutex);
  if (pa_create_owner == owner && pa_create_fd >= 0) {
    close (pa_create_fd);
    pa_create_fd = -1;
    pa_create_owner = NULL;
  } else {
    g_critical ("Credential creation reservation owner mismatch");
  }
  g_mutex_unlock (&pa_create_mutex);
}


static void ephy_password_manager_forget_record (EphyPasswordManager *self,
                                                 EphyPasswordRecord  *record,
                                                 EphyPasswordRecord  *replacement,
                                                 GTask               *task);

static void ephy_synchronizable_manager_iface_init (EphySynchronizableManagerInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE (EphyPasswordManager, ephy_password_manager, G_TYPE_OBJECT,
                               G_IMPLEMENT_INTERFACE (EPHY_TYPE_SYNCHRONIZABLE_MANAGER,
                                                      ephy_synchronizable_manager_iface_init))

typedef struct {
  EphyPasswordManagerQueryCallback callback;
  gpointer user_data;
  GList *records;
  guint n_matches;
  EphyPasswordRecord *query_record;
  gboolean retried_without_fields;
} QueryAsyncData;

typedef struct {
  EphyPasswordManager *manager;
  EphyPasswordRecord *record;
  GTask *task;
} ManageRecordAsyncData;

typedef struct {
  EphyPasswordManager *manager;
  gboolean is_initial;
  GList *remotes_deleted;
  GList *remotes_updated;
  EphySynchronizableManagerMergeCallback callback;
  gpointer user_data;
} MergePasswordsAsyncData;

static QueryAsyncData *
query_async_data_new (EphyPasswordManagerQueryCallback callback,
                      gpointer                         user_data)
{
  QueryAsyncData *data;

  data = g_new0 (QueryAsyncData, 1);
  data->callback = callback;
  data->user_data = user_data;

  return data;
}

static void
query_async_data_free (QueryAsyncData *data)
{
  g_assert (data);

  g_list_free_full (data->records, g_object_unref);
  g_clear_object (&data->query_record);
  g_free (data);
}

static MergePasswordsAsyncData *
merge_passwords_async_data_new (EphyPasswordManager                    *manager,
                                gboolean                                is_initial,
                                GList                                  *remotes_deleted,
                                GList                                  *remotes_updated,
                                EphySynchronizableManagerMergeCallback  callback,
                                gpointer                                user_data)
{
  MergePasswordsAsyncData *data;

  data = g_new0 (MergePasswordsAsyncData, 1);
  data->manager = g_object_ref (manager);
  data->is_initial = is_initial;
  data->remotes_deleted = remotes_deleted;
  data->remotes_updated = remotes_updated;
  data->callback = callback;
  data->user_data = user_data;

  return data;
}

static void
merge_passwords_async_data_free (MergePasswordsAsyncData *data)
{
  g_assert (data);

  g_object_unref (data->manager);
  g_list_free_full (data->remotes_deleted, g_object_unref);
  g_list_free_full (data->remotes_updated, g_object_unref);
  g_free (data);
}

static ManageRecordAsyncData *
manage_record_async_data_new (EphyPasswordManager *manager,
                              EphyPasswordRecord  *record,
                              GTask               *task)
{
  ManageRecordAsyncData *data;

  data = g_new0 (ManageRecordAsyncData, 1);

  if (manager)
    data->manager = g_object_ref (manager);

  if (record)
    data->record = g_object_ref (record);

  if (task)
    data->task = g_object_ref (task);

  return data;
}

static void
manage_record_async_data_free (ManageRecordAsyncData *data)
{
  g_assert (data);

  g_clear_object (&data->manager);
  g_clear_object (&data->record);
  g_clear_object (&data->task);

  g_free (data);
}

static GHashTable *
get_attributes_table (const char *id,
                      const char *origin,
                      const char *target_origin,
                      const char *username,
                      const char *username_field,
                      const char *password_field,
                      gint64      server_time_modified)
{
  GHashTable *attributes = secret_attributes_build (EPHY_FORM_PASSWORD_SCHEMA, NULL);

  if (id)
    g_hash_table_insert (attributes,
                         g_strdup (ID_KEY),
                         g_strdup (id));
  if (origin)
    g_hash_table_insert (attributes,
                         g_strdup (ORIGIN_KEY),
                         g_strdup (origin));
  if (target_origin)
    g_hash_table_insert (attributes,
                         g_strdup (TARGET_ORIGIN_KEY),
                         g_strdup (target_origin));
  if (username)
    g_hash_table_insert (attributes,
                         g_strdup (USERNAME_KEY),
                         g_strdup (username));
  if (username_field)
    g_hash_table_insert (attributes,
                         g_strdup (USERNAME_FIELD_KEY),
                         g_strdup (username_field));
  if (password_field)
    g_hash_table_insert (attributes,
                         g_strdup (PASSWORD_FIELD_KEY),
                         g_strdup (password_field));
  if (server_time_modified >= 0)
    g_hash_table_insert (attributes,
                         g_strdup (SERVER_TIME_MODIFIED_KEY),
                         g_strdup_printf ("%" PRId64, server_time_modified));

  return attributes;
}

static void
ephy_password_manager_cache_clear (EphyPasswordManager *self)
{
  GHashTableIter iter;
  gpointer key, value;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_assert (self->cache);

  g_hash_table_iter_init (&iter, self->cache);
  while (g_hash_table_iter_next (&iter, &key, &value))
    g_list_free_full (value, g_free);
  g_hash_table_remove_all (self->cache);
}

static void
ephy_password_manager_cache_remove (EphyPasswordManager *self,
                                    const char          *origin,
                                    const char          *username)
{
  GList *usernames;
  GList *new_usernames = NULL;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_assert (self->cache);

  if (!origin || !username)
    return;

  usernames = g_hash_table_lookup (self->cache, origin);
  if (usernames) {
    for (GList *l = usernames; l && l->data; l = l->next) {
      if (g_strcmp0 (username, l->data) != 0)
        new_usernames = g_list_prepend (new_usernames, g_strdup (l->data));
    }
    g_hash_table_replace (self->cache, g_strdup (origin), new_usernames);
    g_list_free_full (usernames, g_free);
  }
}

static void
ephy_password_manager_cache_add (EphyPasswordManager *self,
                                 const char          *origin,
                                 const char          *username)
{
  GList *usernames;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_assert (self->cache);

  if (!origin || !username)
    return;

  usernames = g_hash_table_lookup (self->cache, origin);
  for (GList *l = usernames; l && l->data; l = l->next) {
    if (g_strcmp0 (username, l->data) == 0)
      return;
  }
  usernames = g_list_prepend (usernames, g_strdup (username));
  g_hash_table_replace (self->cache, g_strdup (origin), usernames);
}

static void
populate_cache_cb (GList    **records,
                   gpointer   user_data)
{
  EphyPasswordManager *self = EPHY_PASSWORD_MANAGER (user_data);

  for (GList *l = *records; l && l->data; l = l->next) {
    EphyPasswordRecord *record = EPHY_PASSWORD_RECORD (l->data);
    const char *origin = ephy_password_record_get_origin (record);
    const char *username = ephy_password_record_get_username (record);

    ephy_password_manager_cache_add (self, origin, username);
  }
}

static void
ephy_password_manager_dispose (GObject *object)
{
  EphyPasswordManager *self = EPHY_PASSWORD_MANAGER (object);

  if (self->cache) {
    ephy_password_manager_cache_clear (self);
    g_clear_pointer (&self->cache, g_hash_table_unref);
  }

  G_OBJECT_CLASS (ephy_password_manager_parent_class)->dispose (object);
}

static void
ephy_password_manager_class_init (EphyPasswordManagerClass *klass)
{
  GObjectClass *object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = ephy_password_manager_dispose;

  signals[SYNCHRONIZABLE_DELETED] = g_signal_lookup ("synchronizable-deleted",
                                                     EPHY_TYPE_SYNCHRONIZABLE_MANAGER);

  signals[SYNCHRONIZABLE_MODIFIED] = g_signal_lookup ("synchronizable-modified",
                                                      EPHY_TYPE_SYNCHRONIZABLE_MANAGER);
}

static void
ephy_password_manager_init (EphyPasswordManager *self)
{
  LOG ("Loading usernames into internal cache...");
  self->cache = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  ephy_password_manager_query (self, NULL, NULL, NULL, NULL, NULL, NULL, FALSE,
                               populate_cache_cb, self);
}

EphyPasswordManager *
ephy_password_manager_new (void)
{
  return EPHY_PASSWORD_MANAGER (g_object_new (EPHY_TYPE_PASSWORD_MANAGER, NULL));
}

GList *
ephy_password_manager_get_usernames_for_origin (EphyPasswordManager *self,
                                                const char          *origin)
{
  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_assert (origin);

  return g_hash_table_lookup (self->cache, origin);
}

static void
secret_password_store_cb (GObject               *source_object,
                          GAsyncResult          *result,
                          ManageRecordAsyncData *data)
{
  GError *error = NULL;
  const char *origin;
  const char *username;

  origin = ephy_password_record_get_origin (data->record);
  username = ephy_password_record_get_username (data->record);

  if (!secret_password_store_finish (result, &error) && !error)
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "Secret storage did not confirm the save");
  if (data->task && error) {
    pa_password_manager_release_creation (data->task);
    g_task_return_error (data->task, error);
    manage_record_async_data_free (data);
    return;
  }
  if (error) {
    if (!g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED)) {
      g_warning ("Failed to store password record for (%s, %s, %s, %s, %s) (is the secret service or secrets portal broken?): %s",
                 origin,
                 ephy_password_record_get_target_origin (data->record),
                 username,
                 ephy_password_record_get_username_field (data->record),
                 ephy_password_record_get_password_field (data->record),
                 error->message);
    }
    g_error_free (error);
  } else {
    ephy_password_manager_cache_add (data->manager, origin, username);
    if (data->task) {
      /* Remote inserts must not echo back into the outgoing sync queue. */
      if (!g_async_result_is_tagged (G_ASYNC_RESULT (data->task), pa_password_manager_sync_add_async))
        g_signal_emit (data->manager, signals[SYNCHRONIZABLE_MODIFIED], 0, data->record, FALSE);
      pa_password_manager_release_creation (data->task);
      g_task_return_boolean (data->task, TRUE);
    }
  }

  manage_record_async_data_free (data);
}

static void
ephy_password_manager_store_record_with_task (EphyPasswordManager *self,
                                              EphyPasswordRecord  *record,
                                              GTask               *task)
{
  GHashTable *attributes;
  const char *id;
  const char *origin;
  const char *target_origin;
  const char *username;
  const char *password;
  const char *username_field;
  const char *password_field;
  char *label;
  gint64 modified;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_assert (EPHY_IS_PASSWORD_RECORD (record));

  id = ephy_password_record_get_id (record);
  origin = ephy_password_record_get_origin (record);
  target_origin = ephy_password_record_get_target_origin (record);
  username = ephy_password_record_get_username (record);
  password = ephy_password_record_get_password (record);
  username_field = ephy_password_record_get_username_field (record);
  password_field = ephy_password_record_get_password_field (record);
  modified = ephy_synchronizable_get_server_time_modified (EPHY_SYNCHRONIZABLE (record));

  LOG ("Storing password record (%s, %s, %s, %s, %s, %s)",
       id, origin, target_origin, username, username_field, password_field);

  if (username) {
    /* Translators: The first %s is the username and the second one is the
     * security origin where this is happening. Example: gnome@gmail.com and
     * https://mail.google.com. */
    label = g_strdup_printf (_("Password for %s in a form in %s"), username, origin);
  } else {
    /* Translators: The %s is the security origin where this is happening.
     * Example: https://mail.google.com. */
    label = g_strdup_printf (_("Password in a form in %s"), origin);
  }

  attributes = get_attributes_table (ephy_password_record_get_id (record),
                                     origin, target_origin, username,
                                     username_field, password_field,
                                     modified);

  secret_password_storev (EPHY_FORM_PASSWORD_SCHEMA,
                          attributes, NULL, label, password, NULL,
                          (GAsyncReadyCallback)secret_password_store_cb,
                          manage_record_async_data_new (self, record, task));

  g_free (label);
  g_hash_table_unref (attributes);
}

static void
ephy_password_manager_store_record (EphyPasswordManager *self,
                                    EphyPasswordRecord  *record)
{
  ephy_password_manager_store_record_with_task (self, record, NULL);
}

/* PA P3e: acknowledged manual creation, never update an existing record. */
static char *
pa_manual_origin (const char *input)
{
  g_autoptr (GUri) uri = NULL;
  g_autofree char *host = NULL;
  const char *p;
  const char *path;
  const char *label;
  const char *last;
  int port;

  if (!input || !*input || strlen (input) > 2048)
    return NULL;
  for (p = input; *p; p++) {
    if ((guchar)*p < 33 || (guchar)*p > 126 || *p == '%' || *p == '\\')
      return NULL;
  }
  uri = g_uri_parse (input, G_URI_FLAGS_NONE, NULL);
  if (!uri || g_strcmp0 (g_uri_get_scheme (uri), "https") != 0 ||
      g_uri_get_userinfo (uri) || g_uri_get_query (uri) || g_uri_get_fragment (uri) ||
      !g_uri_get_host (uri))
    return NULL;
  path = g_uri_get_path (uri);
  if (path && *path && strcmp (path, "/") != 0)
    return NULL;
  host = g_ascii_strdown (g_uri_get_host (uri), -1);
  /* First release: unambiguous ASCII DNS origins only. No IPs, IDNs or
   * single-label names until their browser-origin normalization is tested. */
  if (strlen (host) > 253 || !strchr (host, '.'))
    return NULL;
  label = host;
  last = host;
  for (p = host; ; p++) {
    if (*p == '.' || !*p) {
      if (p == label || p - label > 63 || *label == '-' || p[-1] == '-')
        return NULL;
      last = label;
      label = p + 1;
      if (!*p)
        break;
    } else if (!g_ascii_isalnum (*p) && *p != '-') {
      return NULL;
    }
  }
  /* Avoid alternative numeric IPv4 spellings and IDN/punycode ambiguity. */
  for (p = host; p && *p; p = strchr (p, '.') ? strchr (p, '.') + 1 : NULL)
    if (g_str_has_prefix (p, "xn--"))
      return NULL;
  for (p = last; *p; p++)
    if (!g_ascii_isalpha (*p))
      return NULL;
  port = g_uri_get_port (uri);
  if (port == 0 || port > 65535)
    return NULL;
  if (port == -1 || port == 443)
    return g_strdup_printf ("https://%s", host);
  return g_strdup_printf ("https://%s:%d", host, port);
}

static void
pa_manual_duplicate_checked (GObject *source_object,
                             GAsyncResult *result,
                             gpointer user_data)
{
  g_autoptr (GTask) task = G_TASK (user_data);
  EphyPasswordManager *self = g_task_get_source_object (task);
  EphyPasswordRecord *record = g_task_get_task_data (task);
  GError *error = NULL;
  GList *matches = secret_password_search_finish (result, &error);
  gboolean duplicate = matches != NULL;

  g_list_free_full (matches, g_object_unref);
  if (error) {
    pa_password_manager_release_creation (task);
    g_task_return_error (task, error);
    return;
  }
  if (duplicate) {
    pa_password_manager_release_creation (task);
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_EXISTS,
                             "A credential already exists for this origin and username");
    return;
  }
  ephy_password_manager_store_record_with_task (self, record, task);
}

static void
pa_password_manager_create_internal (EphyPasswordManager *self,
                                     const char *website,
                                     const char *username,
                                     const char *password,
                                     GTask *reservation,
                                     GAsyncReadyCallback callback,
                                     gpointer user_data)
{
  g_autoptr (GTask) task = g_task_new (self, NULL, callback, user_data);
  g_autoptr (GError) reservation_error = NULL;
  g_autofree char *origin = pa_manual_origin (website);
  g_autofree char *uuid = NULL;
  g_autofree char *id = NULL;
  EphyPasswordRecord *record;
  GHashTable *attributes;
  gint64 timestamp;

  if (!origin || !username || !*username || strlen (username) > 1024 ||
      !g_utf8_validate (username, -1, NULL) || !password || !*password ||
      strlen (password) > 16384 || !g_utf8_validate (password, -1, NULL)) {
    if (reservation)
      pa_password_manager_release_creation (reservation);
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                             "Invalid manual login fields");
    return;
  }
  if (reservation) {
    /* Transfer ownership without opening a gap after the migration check. */
    if (!pa_transfer_creation (reservation, task)) {
      g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_FAILED,
                               "Credential creation reservation unavailable");
      return;
    }
  } else if (!pa_password_manager_reserve_creation (task, &reservation_error)) {
    g_task_return_error (task, g_steal_pointer (&reservation_error));
    return;
  }
  /* A UUID makes this a new record, not a replace operation. The preflight
   * refuses existing origin/username records regardless of form field names. */
  uuid = g_uuid_string_random ();
  id = g_strdup_printf ("{%s}", uuid);
  timestamp = g_get_real_time () / 1000;
  record = ephy_password_record_new (id, origin, origin, username, password,
                                     NULL, NULL, timestamp, timestamp);
  g_task_set_task_data (task, record, g_object_unref);
  attributes = get_attributes_table (NULL, origin, NULL, username, NULL, NULL, -1);
  secret_password_searchv (EPHY_FORM_PASSWORD_SCHEMA, attributes,
                           SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK, NULL,
                           pa_manual_duplicate_checked, g_object_ref (task));
  g_hash_table_unref (attributes);
}

void
pa_password_manager_create (EphyPasswordManager *self,
                            const char *website,
                            const char *username,
                            const char *password,
                            GAsyncReadyCallback callback,
                            gpointer user_data)
{
  pa_password_manager_create_internal (self, website, username, password, NULL, callback, user_data);
}

void
pa_password_manager_create_reserved (EphyPasswordManager *self,
                                     const char *website,
                                     const char *username,
                                     const char *password,
                                     GTask *reservation,
                                     GAsyncReadyCallback callback,
                                     gpointer user_data)
{
  g_return_if_fail (G_IS_TASK (reservation));
  pa_password_manager_create_internal (self, website, username, password, reservation, callback, user_data);
}

gboolean
pa_password_manager_create_finish (EphyPasswordManager *self,
                                   GAsyncResult *result,
                                   GError **error)
{
  g_return_val_if_fail (g_task_is_valid (result, self), FALSE);
  return g_task_propagate_boolean (G_TASK (result), error);
}

static GList *
deduplicate_records (EphyPasswordManager *manager,
                     GList               *records)
{
  GList *newest = records;
  guint64 newest_modified = ephy_password_record_get_time_password_changed (newest->data);

  for (GList *l = records->next; l; l = l->next) {
    guint64 modified = ephy_password_record_get_time_password_changed (l->data);
    if (modified > newest_modified) {
      newest = l;
      newest_modified = modified;
    }
  }

  records = g_list_remove_link (records, newest);

  for (GList *l = records; l; l = l->next)
    ephy_password_manager_forget_record (manager, l->data, NULL, NULL);
  g_list_free_full (records, g_object_unref);

  return newest;
}

/* Password-only edits retain the complete existing storage key. Never clear
 * the original record to replace its secret. Username changes need a separate
 * re-key operation and are deliberately refused by this candidate. */
static void
pa_update_metadata_cb (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  EphyPasswordManager *self = g_task_get_source_object (task);
  EphyPasswordRecord *request = g_task_get_task_data (task);
  g_autoptr (GError) error = NULL;
  g_autoptr (GHashTable) attributes = NULL;
  g_autoptr (GHashTable) expected = NULL;
  g_autoptr (EphyPasswordRecord) record = NULL;
  GList *matches = secret_password_search_finish (result, &error);
  SecretRetrievable *item;
  const char *id, *timestamp;
  char *end = NULL;
  gint64 modified;
  GHashTableIter iter;
  gpointer key, value;
  gboolean valid = FALSE;

  if (error || g_list_length (matches) != 1)
    goto out;
  item = SECRET_RETRIEVABLE (matches->data);
  attributes = secret_retrievable_get_attributes (item);
  if (!attributes)
    goto out;
  id = g_hash_table_lookup (attributes, ID_KEY);
  timestamp = g_hash_table_lookup (attributes, SERVER_TIME_MODIFIED_KEY);
  if (!id || !*id || !timestamp || !*timestamp ||
      (ephy_password_record_get_id (request) &&
       g_strcmp0 (id, ephy_password_record_get_id (request))) ||
      g_strcmp0 (g_hash_table_lookup (attributes, ORIGIN_KEY), ephy_password_record_get_origin (request)) ||
      g_strcmp0 (g_hash_table_lookup (attributes, TARGET_ORIGIN_KEY), ephy_password_record_get_target_origin (request)) ||
      g_strcmp0 (g_hash_table_lookup (attributes, USERNAME_KEY), ephy_password_record_get_username (request)) ||
      g_strcmp0 (g_hash_table_lookup (attributes, USERNAME_FIELD_KEY), ephy_password_record_get_username_field (request)) ||
      g_strcmp0 (g_hash_table_lookup (attributes, PASSWORD_FIELD_KEY), ephy_password_record_get_password_field (request)))
    goto out;
  errno = 0;
  modified = g_ascii_strtoll (timestamp, &end, 10);
  if (errno || end == timestamp || *end || modified < 0)
    goto out;
  expected = get_attributes_table (id, ephy_password_record_get_origin (request),
                                   ephy_password_record_get_target_origin (request),
                                   ephy_password_record_get_username (request),
                                   ephy_password_record_get_username_field (request),
                                   ephy_password_record_get_password_field (request), modified);
  /* Refuse attributes which cannot round-trip through the native store key.
   * libsecret can expose its own schema attribute separately. */
  g_hash_table_iter_init (&iter, attributes);
  while (g_hash_table_iter_next (&iter, &key, &value)) {
    if (g_str_equal (key, "xdg:schema")) {
      if (g_strcmp0 (value, EPHY_FORM_PASSWORD_SCHEMA->name))
        goto out;
    } else if (g_strcmp0 (value, g_hash_table_lookup (expected, key)))
      goto out;
  }
  g_hash_table_iter_init (&iter, expected);
  while (g_hash_table_iter_next (&iter, &key, &value)) {
    if (!g_str_equal (key, "xdg:schema") &&
        g_strcmp0 (value, g_hash_table_lookup (attributes, key)))
      goto out;
  }
  record = ephy_password_record_new (id, ephy_password_record_get_origin (request),
                                     ephy_password_record_get_target_origin (request),
                                     ephy_password_record_get_username (request),
                                     ephy_password_record_get_password (request),
                                     ephy_password_record_get_username_field (request),
                                     ephy_password_record_get_password_field (request),
                                     secret_retrievable_get_created (item) * 1000,
                                     g_get_real_time () / 1000);
  ephy_synchronizable_set_server_time_modified (EPHY_SYNCHRONIZABLE (record), modified);
  valid = TRUE;

out:
  g_list_free_full (matches, g_object_unref);
  if (valid) {
    ephy_password_manager_store_record_with_task (self, record, task);
    return;
  }
  pa_password_manager_release_creation (task);
  if (error)
    g_task_return_error (task, g_steal_pointer (&error));
  else
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                             "Credential update target missing, ambiguous or not exactly matched");
}

void
pa_password_manager_update (EphyPasswordManager *self,
                            const char *id,
                            const char *origin,
                            const char *target_origin,
                            const char *username,
                            const char *new_username,
                            const char *password,
                            const char *username_field,
                            const char *password_field,
                            GAsyncReadyCallback callback,
                            gpointer user_data)
{
  g_autoptr (GTask) task = g_task_new (self, NULL, callback, user_data);
  g_autoptr (GError) error = NULL;
  g_autoptr (GHashTable) attributes = NULL;
  EphyPasswordRecord *request;

  g_task_set_source_tag (task, pa_password_manager_update);
  if (!origin || !*origin || !target_origin || !*target_origin || !password || (id && !*id)) {
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid credential update fields");
    return;
  }
  if (g_strcmp0 (username, new_username)) {
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                             "Changing a stored username is not supported by this candidate");
    return;
  }
  if (!pa_password_manager_reserve_creation (task, &error)) {
    g_task_return_error (task, g_steal_pointer (&error));
    return;
  }
  request = ephy_password_record_new (id, origin, target_origin, username, password,
                                      username_field, password_field, 0, 0);
  g_task_set_task_data (task, request, g_object_unref);
  /* Search all records with the ID, or broad login identity. Do not silently
   * retry with fewer attributes or delete competing matches. */
  attributes = id ? get_attributes_table (id, NULL, NULL, NULL, NULL, NULL, -1) :
                    get_attributes_table (NULL, origin, target_origin, username, NULL, NULL, -1);
  secret_password_searchv (EPHY_FORM_PASSWORD_SCHEMA, attributes, SECRET_SEARCH_ALL,
                           NULL, pa_update_metadata_cb, g_steal_pointer (&task));
}

gboolean
pa_password_manager_update_finish (EphyPasswordManager *self, GAsyncResult *result, GError **error)
{
  g_return_val_if_fail (g_task_is_valid (result, self), FALSE);
  g_return_val_if_fail (g_async_result_is_tagged (result, pa_password_manager_update), FALSE);
  return g_task_propagate_boolean (G_TASK (result), error);
}

static void
pa_browser_update_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GError) error = NULL;
  if (!pa_password_manager_update_finish (EPHY_PASSWORD_MANAGER (source), result, &error))
    g_warning ("Browser password update not confirmed (error code %d)", error ? error->code : -1);
}

/* P5c.14d: local acknowledged remote insertion, not yet wired to the
 * legacy void-returning sync interface. Restrict to verified portal policy.
 * Keep one reservation through both fresh checks and storage acknowledgement. */
static gboolean
pa_sync_add_text_valid (const char *text, gsize max, gboolean required)
{
  return text ? (!required || *text) && strlen (text) <= max &&
                g_utf8_validate (text, -1, NULL) : !required;
}

static void
pa_sync_add_check_worker (GTask *worker, gpointer source, gpointer data, GCancellable *cancel)
{
  EphyPasswordRecord *record = data;
  g_autoptr (PaBwSnapshot) snapshot = NULL;
  g_autoptr (GHashTable) attributes = NULL;
  g_autoptr (GError) error = NULL;
  GList *matches;
  gboolean duplicate;

  (void)source;
  snapshot = pa_bw_snapshot_current (EPHY_FORM_PASSWORD_SCHEMA->name, cancel, &error);
  if (!snapshot) {
    if (error)
      g_task_return_error (worker, g_steal_pointer (&error));
    else
      g_task_return_new_error (worker, G_IO_ERROR, G_IO_ERROR_FAILED, "Credential snapshot unavailable");
    return;
  }
  for (gsize i = 0; i < snapshot->count; i++) {
    if (!g_strcmp0 (snapshot->logins[i].origin, ephy_password_record_get_origin (record)) &&
        !g_strcmp0 (snapshot->logins[i].username, ephy_password_record_get_username (record))) {
      g_task_return_new_error (worker, G_IO_ERROR, G_IO_ERROR_EXISTS, "Remote login conflicts with local storage");
      return;
    }
  }
  attributes = get_attributes_table (ephy_password_record_get_id (record), NULL, NULL, NULL, NULL, NULL, -1);
  matches = secret_password_searchv_sync (EPHY_FORM_PASSWORD_SCHEMA, attributes,
                                          SECRET_SEARCH_ALL, cancel, &error);
  duplicate = matches != NULL;
  g_list_free_full (matches, g_object_unref);
  if (error)
    g_task_return_error (worker, g_steal_pointer (&error));
  else if (duplicate)
    g_task_return_new_error (worker, G_IO_ERROR, G_IO_ERROR_EXISTS, "Remote credential ID already exists");
  else
    g_task_return_boolean (worker, TRUE);
}

static void
pa_sync_add_checked (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GTask) task = G_TASK (user_data);
  g_autoptr (GError) error = NULL;

  if (!g_task_propagate_boolean (G_TASK (result), &error)) {
    pa_password_manager_release_creation (task);
    g_task_return_error (task, g_steal_pointer (&error));
    return;
  }
  ephy_password_manager_store_record_with_task (EPHY_PASSWORD_MANAGER (source),
                                                 g_task_get_task_data (task), task);
}

void
pa_password_manager_sync_add_async (EphyPasswordManager *self, EphyPasswordRecord *record,
                                    GAsyncReadyCallback callback, gpointer user_data)
{
  g_autoptr (GTask) task = g_task_new (self, NULL, callback, user_data);
  g_autoptr (GTask) worker = NULL;
  g_autoptr (GError) error = NULL;
  g_autofree char *origin = NULL;
  g_autofree char *target = NULL;
  const char *id;

  g_task_set_source_tag (task, pa_password_manager_sync_add_async);
  if (!EPHY_IS_PASSWORD_RECORD (record))
    goto invalid;
  id = ephy_password_record_get_id (record);
  origin = pa_manual_origin (ephy_password_record_get_origin (record));
  target = pa_manual_origin (ephy_password_record_get_target_origin (record));
  /* Conservative first slice: exact canonical HTTPS origins and bounded
   * native text. No normalization/re-key or overwrite of existing records. */
  if (!pa_sync_add_text_valid (id, 128, TRUE) ||
      !origin || !target ||
      g_strcmp0 (origin, ephy_password_record_get_origin (record)) ||
      g_strcmp0 (target, ephy_password_record_get_target_origin (record)) ||
      !pa_sync_add_text_valid (ephy_password_record_get_username (record), 1024, TRUE) ||
      !pa_sync_add_text_valid (ephy_password_record_get_password (record), 16384, TRUE) ||
      !pa_sync_add_text_valid (ephy_password_record_get_username_field (record), 1024, FALSE) ||
      !pa_sync_add_text_valid (ephy_password_record_get_password_field (record), 1024, FALSE) ||
      ephy_synchronizable_get_server_time_modified (EPHY_SYNCHRONIZABLE (record)) < 0)
    goto invalid;
  for (const char *p = id; *p; p++) {
    if (!g_ascii_isalnum (*p) && *p != '-' && *p != '_' && *p != '{' && *p != '}')
      goto invalid;
  }
  if (!pa_password_manager_reserve_creation (task, &error)) {
    g_task_return_error (task, g_steal_pointer (&error));
    return;
  }
  /* The caller may change its record after submission. Own an immutable copy. */
  g_task_set_task_data (task, ephy_password_record_copy (record), g_object_unref);
  worker = g_task_new (self, NULL, pa_sync_add_checked, g_object_ref (task));
  g_task_set_task_data (worker, g_object_ref (g_task_get_task_data (task)), g_object_unref);
  g_task_run_in_thread (worker, pa_sync_add_check_worker);
  return;

invalid:
  g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "Remote credential cannot be inserted safely");
}

gboolean
pa_password_manager_sync_add_finish (EphyPasswordManager *self, GAsyncResult *result, GError **error)
{
  g_return_val_if_fail (g_task_is_valid (result, self), FALSE);
  g_return_val_if_fail (g_async_result_is_tagged (result, pa_password_manager_sync_add_async), FALSE);
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* New browser saves share the reservation with manual creation, migration
 * and removal. Password-only updates use the separate acknowledged path.
 * Search before assigning a new ID, and never overwrite an existing login. */
void
pa_password_manager_save_new (EphyPasswordManager *self,
                              const char *origin,
                              const char *target_origin,
                              const char *username,
                              const char *password,
                              const char *username_field,
                              const char *password_field,
                              GAsyncReadyCallback callback,
                              gpointer user_data)
{
  g_autoptr (GTask) task = g_task_new (self, NULL, callback, user_data);
  g_autoptr (GError) error = NULL;
  g_autofree char *uuid = NULL;
  g_autofree char *id = NULL;
  g_autoptr (GHashTable) attributes = NULL;
  EphyPasswordRecord *record;
  gint64 timestamp;

  g_task_set_source_tag (task, pa_password_manager_save_new);
  if (!origin || !*origin || !target_origin || !*target_origin || !password) {
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                             "Invalid browser login fields");
    return;
  }
  if (!pa_password_manager_reserve_creation (task, &error)) {
    g_task_return_error (task, g_steal_pointer (&error));
    return;
  }
  uuid = g_uuid_string_random ();
  id = g_strdup_printf ("{%s}", uuid);
  timestamp = g_get_real_time () / 1000;
  record = ephy_password_record_new (id, origin, target_origin, username, password,
                                     username_field, password_field, timestamp, timestamp);
  g_task_set_task_data (task, record, g_object_unref);
  /* Refuse matching origin/username even if the form attributes differ.
   * A missing username is conservatively treated as origin-only matching. */
  attributes = get_attributes_table (NULL, origin, NULL, username, NULL, NULL, -1);
  secret_password_searchv (EPHY_FORM_PASSWORD_SCHEMA, attributes, SECRET_SEARCH_ALL,
                           NULL, pa_manual_duplicate_checked, g_object_ref (task));
}

gboolean
pa_password_manager_save_new_finish (EphyPasswordManager *self,
                                     GAsyncResult *result,
                                     GError **error)
{
  g_return_val_if_fail (g_task_is_valid (result, self), FALSE);
  g_return_val_if_fail (g_async_result_is_tagged (result, pa_password_manager_save_new), FALSE);
  return g_task_propagate_boolean (G_TASK (result), error);
}

static void
pa_browser_save_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GError) error = NULL;
  if (!pa_password_manager_save_new_finish (EPHY_PASSWORD_MANAGER (source), result, &error))
    g_warning ("New browser credential save not confirmed (error code %d)", error ? error->code : -1);
}

void
ephy_password_manager_save (EphyPasswordManager *self,
                            const char          *origin,
                            const char          *target_origin,
                            const char          *username,
                            const char          *new_username,
                            const char          *password,
                            const char          *username_field,
                            const char          *password_field,
                            gboolean             is_new)
{
  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_assert (origin);
  g_assert (target_origin);
  g_assert (password);

  if (!is_new) {
    pa_password_manager_update (self, NULL, origin, target_origin, username, new_username,
                                password, username_field, password_field, pa_browser_update_done, NULL);
    return;
  }

  pa_password_manager_save_new (self, origin, target_origin, username, password,
                                username_field, password_field, pa_browser_save_done, NULL);
}

static void
retrieve_secret_cb (GObject        *source_object,
                    GAsyncResult   *result,
                    QueryAsyncData *data)
{
  SecretRetrievable *retrievable = SECRET_RETRIEVABLE (source_object);
  GHashTable *attributes = NULL;
  const char *id;
  const char *origin;
  const char *target_origin;
  const char *username;
  const char *username_field;
  const char *password_field;
  const char *timestamp;
  gint64 created;
  gint64 modified;
  const char *password;
  gint64 server_time_modified;
  EphyPasswordRecord *record;
  SecretValue *value = NULL;
  GError *error = NULL;

  value = secret_retrievable_retrieve_secret_finish (retrievable, result, &error);
  if (!value) {
    if (!g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
      g_warning ("Failed to retrieve password (is the secret service or secrets portal broken?): %s", error->message);
    g_error_free (error);
    goto out;
  }

  attributes = secret_retrievable_get_attributes (retrievable);
  id = g_hash_table_lookup (attributes, ID_KEY);
  origin = g_hash_table_lookup (attributes, ORIGIN_KEY);
  target_origin = g_hash_table_lookup (attributes, TARGET_ORIGIN_KEY);
  username = g_hash_table_lookup (attributes, USERNAME_KEY);
  username_field = g_hash_table_lookup (attributes, USERNAME_FIELD_KEY);
  password_field = g_hash_table_lookup (attributes, PASSWORD_FIELD_KEY);
  timestamp = g_hash_table_lookup (attributes, SERVER_TIME_MODIFIED_KEY);
  created = secret_retrievable_get_created (retrievable);
  modified = secret_retrievable_get_modified (retrievable);

  LOG ("Found password record (%s, %s, %s, %s, %s, %s)",
       id, origin, target_origin, username, username_field, password_field);

  if (!id || !origin || !target_origin || !timestamp) {
    LOG ("Password record is corrupted, skipping it...");
    goto out;
  }

  password = secret_value_get_text (value);

  record = ephy_password_record_new (id, origin, target_origin,
                                     username, password,
                                     username_field, password_field,
                                     created * 1000,
                                     modified * 1000);
  server_time_modified = g_ascii_strtod (timestamp, NULL);
  ephy_synchronizable_set_server_time_modified (EPHY_SYNCHRONIZABLE (record),
                                                server_time_modified);
  data->records = g_list_prepend (data->records, record);

out:
  if (value)
    secret_value_unref (value);
  if (attributes)
    g_hash_table_unref (attributes);
  g_object_unref (retrievable);

  if (--data->n_matches == 0) {
    if (data->callback)
      data->callback (&data->records, data->user_data);
    query_async_data_free (data);
  }
}

static void
secret_password_search_cb (GObject        *source_object,
                           GAsyncResult   *result,
                           QueryAsyncData *data)
{
  GList *matches;
  GError *error = NULL;

  matches = secret_password_search_finish (result, &error);
  if (!matches) {
    if (error) {
      if (!g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
        g_warning ("Failed to search secret storage (is the secret service or secrets portal broken?): %s", error->message);
      g_error_free (error);
    } else if (data->query_record && !data->retried_without_fields) {
      EphyPasswordRecord *record = data->query_record;
      GHashTable *attributes = get_attributes_table (ephy_password_record_get_id (record),
                                                     ephy_password_record_get_origin (record),
                                                     ephy_password_record_get_target_origin (record),
                                                     ephy_password_record_get_username (record),
                                                     NULL, NULL, -1);

      data->retried_without_fields = TRUE;
      secret_password_searchv (EPHY_FORM_PASSWORD_SCHEMA,
                               attributes,
                               SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK | SECRET_SEARCH_LOAD_SECRETS,
                               NULL,
                               (GAsyncReadyCallback)secret_password_search_cb,
                               data);
      g_hash_table_unref (attributes);
      return;
    }
    if (data->callback) {
      GList *null_list = NULL;
      data->callback (&null_list, data->user_data);
    }
    query_async_data_free (data);
    return;
  }

  data->records = NULL;
  data->n_matches = g_list_length (matches);

  for (GList *l = matches; l; l = l->next) {
    SecretRetrievable *retrievable = SECRET_RETRIEVABLE (l->data);
    secret_retrievable_retrieve_secret (g_object_ref (retrievable),
                                        NULL,
                                        (GAsyncReadyCallback)retrieve_secret_cb,
                                        data);
  }

  g_list_free_full (matches, g_object_unref);
}

void
ephy_password_manager_query (EphyPasswordManager              *self,
                             const char                       *id,
                             const char                       *origin,
                             const char                       *target_origin,
                             const char                       *username,
                             const char                       *username_field,
                             const char                       *password_field,
                             gboolean                          allow_retry_without_fields,
                             EphyPasswordManagerQueryCallback  callback,
                             gpointer                          user_data)
{
  QueryAsyncData *data;
  GHashTable *attributes;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));

  LOG ("Querying password records for (%s, %s, %s, %s, %s)",
       id, origin, username, username_field, password_field);

  attributes = get_attributes_table (id, origin, target_origin, username,
                                     username_field, password_field, -1);
  data = query_async_data_new (callback, user_data);

  if (allow_retry_without_fields && (username_field || password_field))
    data->query_record = ephy_password_record_new (id, origin, target_origin,
                                                   username, NULL,
                                                   username_field, password_field,
                                                   0, 0);

  secret_password_searchv (EPHY_FORM_PASSWORD_SCHEMA,
                           attributes,
                           SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK | SECRET_SEARCH_LOAD_SECRETS,
                           NULL,
                           (GAsyncReadyCallback)secret_password_search_cb,
                           data);

  g_hash_table_unref (attributes);
}

gboolean
ephy_password_manager_find (EphyPasswordManager *self,
                            const char          *origin,
                            const char          *target_origin,
                            const char          *username,
                            const char          *username_field,
                            const char          *password_field)
{
  GHashTable *attributes;
  g_autoptr (GList) list = NULL;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));

  LOG ("Querying password records for (%s, %s, %s, %s)",
       origin, username, username_field, password_field);

  attributes = get_attributes_table (NULL, origin, target_origin, username,
                                     username_field, password_field, -1);

  list = secret_password_searchv_sync (EPHY_FORM_PASSWORD_SCHEMA,
                                       attributes,
                                       SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK | SECRET_SEARCH_LOAD_SECRETS,
                                       NULL,
                                       NULL);

  g_hash_table_unref (attributes);

  return !!list;
}

static void
secret_password_clear_cb (GObject      *source_object,
                          GAsyncResult *result,
                          gpointer      user_data)
{
  g_autoptr (GError) error = NULL;
  ManageRecordAsyncData *data = user_data;

  secret_password_clear_finish (result, &error);
  if (error) {
    if (data && data->task)
      g_task_return_error (data->task, error);
    else if (!g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
      g_warning ("Failed to clear secrets (is the secret service or secrets portal broken?): %s", error->message);
    g_clear_pointer (&data, manage_record_async_data_free);
    return;
  }

  if (data) {
    if (data->record)
      ephy_password_manager_store_record (data->manager, data->record);
    if (data->task)
      g_task_return_boolean (data->task, TRUE);
  }

  g_clear_pointer (&data, manage_record_async_data_free);
}

static void
ephy_password_manager_forget_record (EphyPasswordManager *self,
                                     EphyPasswordRecord  *record,
                                     EphyPasswordRecord  *replacement,
                                     GTask               *task)
{
  GHashTable *attributes;
  ManageRecordAsyncData *clear_cb_data = NULL;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_assert (EPHY_IS_PASSWORD_RECORD (record));

  attributes = get_attributes_table (ephy_password_record_get_id (record),
                                     ephy_password_record_get_origin (record),
                                     ephy_password_record_get_target_origin (record),
                                     ephy_password_record_get_username (record),
                                     ephy_password_record_get_username_field (record),
                                     ephy_password_record_get_password_field (record),
                                     -1);

  clear_cb_data = manage_record_async_data_new (self, replacement, task);

  LOG ("Forgetting password record (%s, %s, %s, %s, %s, %s)",
       ephy_password_record_get_id (record),
       ephy_password_record_get_origin (record),
       ephy_password_record_get_target_origin (record),
       ephy_password_record_get_username (record),
       ephy_password_record_get_username_field (record),
       ephy_password_record_get_password_field (record));

  secret_password_clearv (EPHY_FORM_PASSWORD_SCHEMA, attributes, NULL,
                          (GAsyncReadyCallback)secret_password_clear_cb,
                          clear_cb_data);

  ephy_password_manager_cache_remove (self,
                                      ephy_password_record_get_origin (record),
                                      ephy_password_record_get_username (record));
  g_hash_table_unref (attributes);
}

/* PA P5c.12b: individual removal shares the creation reservation.
 * Never use the legacy deduplication path here: ambiguous IDs are refused.
 * Hold the reservation through the backend acknowledgement, not merely dispatch. */
static void
pa_forget_clear_cb (GObject *source_object,
                    GAsyncResult *result,
                    gpointer user_data)
{
  ManageRecordAsyncData *data = user_data;
  g_autoptr (GError) error = NULL;
  gboolean cleared = secret_password_clear_finish (result, &error);

  if (cleared && !error) {
    ephy_password_manager_cache_remove (data->manager,
                                        ephy_password_record_get_origin (data->record),
                                        ephy_password_record_get_username (data->record));
    if (!g_async_result_is_tagged (G_ASYNC_RESULT (data->task), pa_password_manager_sync_remove_async))
      g_signal_emit (data->manager, signals[SYNCHRONIZABLE_DELETED], 0, data->record);
  }
  pa_password_manager_release_creation (data->task);
  if (error)
    g_task_return_error (data->task, g_steal_pointer (&error));
  else if (!cleared)
    g_task_return_new_error (data->task, G_IO_ERROR, G_IO_ERROR_FAILED,
                             "Secret storage did not confirm the removal");
  else
    g_task_return_boolean (data->task, TRUE);
  manage_record_async_data_free (data);
}

static void
forget_cb (GList **records,
           gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  EphyPasswordManager *self = g_task_get_source_object (task);
  EphyPasswordRecord *record;
  g_autoptr (GHashTable) attributes = NULL;

  if (g_cancellable_is_cancelled (g_task_get_cancellable (task))) {
    pa_password_manager_release_creation (task);
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Removal cancelled before storage");
    return;
  }
  if (g_list_length (*records) != 1 ||
      g_strcmp0 (ephy_password_record_get_id ((*records)->data), g_task_get_task_data (task))) {
    pa_password_manager_release_creation (task);
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                             "Credential lookup was missing, incomplete or ambiguous");
    return;
  }
  record = (*records)->data;
  attributes = get_attributes_table (g_task_get_task_data (task),
                                     ephy_password_record_get_origin (record),
                                     ephy_password_record_get_target_origin (record),
                                     ephy_password_record_get_username (record),
                                     ephy_password_record_get_username_field (record),
                                     ephy_password_record_get_password_field (record), -1);
  /* Once dispatched, wait for the real acknowledgement even if the UI closes. */
  secret_password_clearv (EPHY_FORM_PASSWORD_SCHEMA, attributes, NULL,
                          pa_forget_clear_cb, manage_record_async_data_new (self, record, task));
}

static void
pa_forget_metadata_cb (GObject *source_object,
                       GAsyncResult *result,
                       gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  EphyPasswordManager *self = g_task_get_source_object (task);
  g_autoptr (GError) error = NULL;
  GList *matches = secret_password_search_finish (result, &error);
  guint n = g_list_length (matches);
  g_list_free_full (matches, g_object_unref);

  if (error || n != 1 || g_cancellable_is_cancelled (g_task_get_cancellable (task))) {
    pa_password_manager_release_creation (task);
    if (error)
      g_task_return_error (task, g_steal_pointer (&error));
    else if (g_cancellable_is_cancelled (g_task_get_cancellable (task)))
      g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Removal cancelled before storage");
    else
      g_task_return_new_error (task, G_IO_ERROR, n ? G_IO_ERROR_INVALID_DATA : G_IO_ERROR_NOT_FOUND,
                               "Credential ID missing or ambiguous");
    return;
  }
  ephy_password_manager_query (self, g_task_get_task_data (task),
                               NULL, NULL, NULL, NULL, NULL, FALSE,
                               forget_cb, g_object_ref (task));
}

gboolean
ephy_password_manager_forget_finish (EphyPasswordManager  *self,
                                     GAsyncResult         *result,
                                     GError              **error)
{
  g_return_val_if_fail (g_task_is_valid (result, self), FALSE);

  return g_task_propagate_boolean (G_TASK (result), error);
}

void
ephy_password_manager_forget (EphyPasswordManager *self,
                              const char          *id,
                              GCancellable        *cancellable,
                              GAsyncReadyCallback  callback,
                              gpointer             user_data)
{
  g_autoptr (GTask) task = g_task_new (self, cancellable, callback, user_data);
  g_autoptr (GError) error = NULL;
  g_autoptr (GHashTable) attributes = NULL;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_task_set_source_tag (task, ephy_password_manager_forget);
  g_task_set_check_cancellable (task, FALSE);
  if (!id || !*id) {
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Credential ID required");
    return;
  }
  if (g_cancellable_is_cancelled (cancellable)) {
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Removal cancelled before storage");
    return;
  }
  if (!pa_password_manager_reserve_creation (task, &error)) {
    g_task_return_error (task, g_steal_pointer (&error));
    return;
  }
  g_task_set_task_data (task, g_strdup (id), g_free);
  attributes = get_attributes_table (id, NULL, NULL, NULL, NULL, NULL, -1);
  secret_password_searchv (EPHY_FORM_PASSWORD_SCHEMA, attributes, SECRET_SEARCH_ALL,
                           cancellable, pa_forget_metadata_cb, g_steal_pointer (&task));
}

/* A remote deletion must be based on a reviewed local record, not just a
 * remote tombstone ID. Reject stale metadata or changed local secret under
 * the same reservation; never emit an outgoing deletion for a remote one. */
static GHashTable *
pa_sync_remove_attributes (EphyPasswordRecord *record)
{
  return get_attributes_table (ephy_password_record_get_id (record),
                               ephy_password_record_get_origin (record),
                               ephy_password_record_get_target_origin (record),
                               ephy_password_record_get_username (record),
                               ephy_password_record_get_username_field (record),
                               ephy_password_record_get_password_field (record),
                               ephy_synchronizable_get_server_time_modified (EPHY_SYNCHRONIZABLE (record)));
}

static void
pa_sync_remove_fail (GTask *task, GError *error)
{
  pa_password_manager_release_creation (task);
  g_task_return_error (task, error);
}

static void
pa_sync_remove_worker (GTask *worker, gpointer source, gpointer data, GCancellable *cancel)
{
  EphyPasswordRecord *record = data;
  g_autoptr (PaBwSnapshot) snapshot = NULL;
  g_autoptr (GHashTable) query = NULL;
  g_autoptr (GHashTable) expected = NULL;
  g_autoptr (GHashTable) actual = NULL;
  g_autoptr (GError) error = NULL;
  GHashTableIter iter;
  gpointer key, value;
  GList *matches;
  guint identities = 0;
  gboolean exact = FALSE;
  guint n;

  (void)source;
  snapshot = pa_bw_snapshot_current (EPHY_FORM_PASSWORD_SCHEMA->name, cancel, &error);
  if (!snapshot) {
    if (error)
      g_task_return_error (worker, g_steal_pointer (&error));
    else
      g_task_return_new_error (worker, G_IO_ERROR, G_IO_ERROR_FAILED, "Credential snapshot unavailable");
    return;
  }
  for (gsize i = 0; i < snapshot->count; i++) {
    if (!g_strcmp0 (snapshot->logins[i].origin, ephy_password_record_get_origin (record)) &&
        !g_strcmp0 (snapshot->logins[i].username, ephy_password_record_get_username (record)))
      identities++;
  }
  query = get_attributes_table (ephy_password_record_get_id (record), NULL, NULL, NULL, NULL, NULL, -1);
  matches = secret_password_searchv_sync (EPHY_FORM_PASSWORD_SCHEMA, query, SECRET_SEARCH_ALL, cancel, &error);
  n = g_list_length (matches);
  if (!error && n == 1 && identities == 1) {
    actual = secret_retrievable_get_attributes (SECRET_RETRIEVABLE (matches->data));
    expected = pa_sync_remove_attributes (record);
    if (actual) {
      exact = TRUE;
      g_hash_table_iter_init (&iter, actual);
      while (g_hash_table_iter_next (&iter, &key, &value)) {
        if (g_str_equal (key, "xdg:schema")) {
          if (g_strcmp0 (value, EPHY_FORM_PASSWORD_SCHEMA->name))
            exact = FALSE;
        } else if (g_strcmp0 (value, g_hash_table_lookup (expected, key)))
          exact = FALSE;
      }
      g_hash_table_iter_init (&iter, expected);
      while (g_hash_table_iter_next (&iter, &key, &value)) {
        if (!g_str_equal (key, "xdg:schema") && g_strcmp0 (value, g_hash_table_lookup (actual, key)))
          exact = FALSE;
      }
    }
  }
  g_list_free_full (matches, g_object_unref);
  if (error)
    g_task_return_error (worker, g_steal_pointer (&error));
  else if (!n)
    g_task_return_new_error (worker, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "Remote removal target missing");
  else if (!exact)
    g_task_return_new_error (worker, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Remote removal target changed or ambiguous");
  else
    g_task_return_boolean (worker, TRUE);
}

static void
pa_sync_remove_query_cb (GList **records, gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  EphyPasswordManager *self = g_task_get_source_object (task);
  EphyPasswordRecord *expected = g_task_get_task_data (task);
  EphyPasswordRecord *actual;
  g_autoptr (GHashTable) attributes = NULL;

  if (g_list_length (*records) != 1)
    goto changed;
  actual = (*records)->data;
  if (g_strcmp0 (ephy_password_record_get_id (actual), ephy_password_record_get_id (expected)) ||
      g_strcmp0 (ephy_password_record_get_origin (actual), ephy_password_record_get_origin (expected)) ||
      g_strcmp0 (ephy_password_record_get_target_origin (actual), ephy_password_record_get_target_origin (expected)) ||
      g_strcmp0 (ephy_password_record_get_username (actual), ephy_password_record_get_username (expected)) ||
      g_strcmp0 (ephy_password_record_get_username_field (actual), ephy_password_record_get_username_field (expected)) ||
      g_strcmp0 (ephy_password_record_get_password_field (actual), ephy_password_record_get_password_field (expected)) ||
      g_strcmp0 (ephy_password_record_get_password (actual), ephy_password_record_get_password (expected)) ||
      ephy_synchronizable_get_server_time_modified (EPHY_SYNCHRONIZABLE (actual)) !=
      ephy_synchronizable_get_server_time_modified (EPHY_SYNCHRONIZABLE (expected)))
    goto changed;
  attributes = pa_sync_remove_attributes (expected);
  secret_password_clearv (EPHY_FORM_PASSWORD_SCHEMA, attributes, NULL,
                          pa_forget_clear_cb, manage_record_async_data_new (self, actual, task));
  return;

changed:
  pa_sync_remove_fail (task, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                                                "Remote removal target no longer matches reviewed credential"));
}

static void
pa_sync_remove_checked (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  g_autoptr (GError) error = NULL;
  EphyPasswordRecord *record = g_task_get_task_data (task);

  if (!g_task_propagate_boolean (G_TASK (result), &error)) {
    pa_sync_remove_fail (task, g_steal_pointer (&error));
    return;
  }
  ephy_password_manager_query (EPHY_PASSWORD_MANAGER (source), ephy_password_record_get_id (record),
                               NULL, NULL, NULL, NULL, NULL, FALSE,
                               pa_sync_remove_query_cb, g_object_ref (task));
}

void
pa_password_manager_sync_remove_async (EphyPasswordManager *self, EphyPasswordRecord *reviewed,
                                       GAsyncReadyCallback callback, gpointer user_data)
{
  g_autoptr (GTask) task = g_task_new (self, NULL, callback, user_data);
  g_autoptr (GTask) worker = NULL;
  g_autoptr (GError) error = NULL;
  g_autofree char *origin = NULL;
  g_autofree char *target = NULL;
  const char *id;

  g_task_set_source_tag (task, pa_password_manager_sync_remove_async);
  if (!EPHY_IS_PASSWORD_RECORD (reviewed))
    goto invalid;
  id = ephy_password_record_get_id (reviewed);
  origin = pa_manual_origin (ephy_password_record_get_origin (reviewed));
  target = pa_manual_origin (ephy_password_record_get_target_origin (reviewed));
  if (!pa_sync_add_text_valid (id, 128, TRUE) || !origin || !target ||
      g_strcmp0 (origin, ephy_password_record_get_origin (reviewed)) ||
      g_strcmp0 (target, ephy_password_record_get_target_origin (reviewed)) ||
      !pa_sync_add_text_valid (ephy_password_record_get_username (reviewed), 1024, TRUE) ||
      !pa_sync_add_text_valid (ephy_password_record_get_password (reviewed), 16384, TRUE) ||
      !pa_sync_add_text_valid (ephy_password_record_get_username_field (reviewed), 1024, FALSE) ||
      !pa_sync_add_text_valid (ephy_password_record_get_password_field (reviewed), 1024, FALSE) ||
      ephy_synchronizable_get_server_time_modified (EPHY_SYNCHRONIZABLE (reviewed)) < 0)
    goto invalid;
  for (const char *p = id; *p; p++) {
    if (!g_ascii_isalnum (*p) && *p != '-' && *p != '_' && *p != '{' && *p != '}')
      goto invalid;
  }
  if (!pa_password_manager_reserve_creation (task, &error)) {
    g_task_return_error (task, g_steal_pointer (&error));
    return;
  }
  g_task_set_task_data (task, ephy_password_record_copy (reviewed), g_object_unref);
  worker = g_task_new (self, NULL, pa_sync_remove_checked, g_object_ref (task));
  g_task_set_task_data (worker, g_object_ref (g_task_get_task_data (task)), g_object_unref);
  g_task_run_in_thread (worker, pa_sync_remove_worker);
  return;

invalid:
  g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "Remote removal requires a valid reviewed local credential");
}

gboolean
pa_password_manager_sync_remove_finish (EphyPasswordManager *self, GAsyncResult *result, GError **error)
{
  g_return_val_if_fail (g_task_is_valid (result, self), FALSE);
  g_return_val_if_fail (g_async_result_is_tagged (result, pa_password_manager_sync_remove_async), FALSE);
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* Restricted shared key transition. The journal contains metadata only, never
 * a password. PREPARED preserves the old key; COMMIT preserves the new key.
 * Every storage operation runs under the existing interprocess reservation. */
#define PA_REKEY_JOURNAL ".pa-credential-rekey-v1.journal"
static const char *const pa_rekey_keys[] = {
  ID_KEY, ORIGIN_KEY, TARGET_ORIGIN_KEY, USERNAME_KEY,
  USERNAME_FIELD_KEY, PASSWORD_FIELD_KEY, SERVER_TIME_MODIFIED_KEY
};
typedef struct {
  GHashTable *old_key;
  GHashTable *new_key;
  EphyPasswordRecord *reviewed;
  EphyPasswordRecord *replacement;
  gboolean recovery;
  gboolean commit;
  gboolean have_journal;
} PaRekey;

static void
pa_rekey_free (PaRekey *data)
{
  g_clear_pointer (&data->old_key, g_hash_table_unref);
  g_clear_pointer (&data->new_key, g_hash_table_unref);
  g_clear_object (&data->reviewed);
  g_clear_object (&data->replacement);
  g_free (data);
}

static gboolean
pa_rekey_invalid (GError **error)
{
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "Credential transition state incomplete or ambiguous");
  return FALSE;
}

static gboolean
pa_rekey_equal (GHashTable *a, GHashTable *b)
{
  const char *schema;
  if (!a || !b)
    return FALSE;
  schema = g_hash_table_lookup (a, "xdg:schema");
  if ((schema && g_strcmp0 (schema, EPHY_FORM_PASSWORD_SCHEMA->name)) ||
      g_hash_table_size (a) != g_hash_table_size (b) + (schema != NULL))
    return FALSE;
  for (guint i = 0; i < G_N_ELEMENTS (pa_rekey_keys); i++) {
    const char *v = g_hash_table_lookup (a, pa_rekey_keys[i]);
    if (g_strcmp0 (v, g_hash_table_lookup (b, pa_rekey_keys[i])))
      return FALSE;
  }
  return TRUE;
}

static gboolean
pa_rekey_key_valid (GHashTable *key, gint64 *stamp)
{
  const char *id, *timestamp;
  char *end = NULL;
  g_autofree char *origin = NULL;
  g_autofree char *target = NULL;
  g_autofree char *canonical_stamp = NULL;

  guint present = 0;

  if (!key)
    return FALSE;
  for (guint i = 0; i < G_N_ELEMENTS (pa_rekey_keys); i++) {
    const char *v = g_hash_table_lookup (key, pa_rekey_keys[i]);
    /* Form-field names are optional, not aliases for empty strings. */
    if (!pa_sync_add_text_valid (v, 2048, i != 4 && i != 5))
      return FALSE;
    if (v)
      present++;
  }
  if (g_hash_table_size (key) != present)
    return FALSE;
  id = g_hash_table_lookup (key, ID_KEY);
  if (strlen (id) > 128)
    return FALSE;
  for (const char *p = id; *p; p++)
    if (!g_ascii_isalnum (*p) && *p != '-' && *p != '_' && *p != '{' && *p != '}')
      return FALSE;
  for (guint i = 3; i <= 5; i++) {
    const char *v = g_hash_table_lookup (key, pa_rekey_keys[i]);
    if (v && strlen (v) > 1024)
      return FALSE;
  }
  origin = pa_manual_origin (g_hash_table_lookup (key, ORIGIN_KEY));
  target = pa_manual_origin (g_hash_table_lookup (key, TARGET_ORIGIN_KEY));
  if (!origin || !target || g_strcmp0 (origin, g_hash_table_lookup (key, ORIGIN_KEY)) ||
      g_strcmp0 (target, g_hash_table_lookup (key, TARGET_ORIGIN_KEY)))
    return FALSE;
  timestamp = g_hash_table_lookup (key, SERVER_TIME_MODIFIED_KEY);
  errno = 0;
  *stamp = g_ascii_strtoll (timestamp, &end, 10);
  if (errno || end == timestamp || *end || *stamp < 0)
    return FALSE;
  canonical_stamp = g_strdup_printf ("%" PRId64, *stamp);
  return !g_strcmp0 (timestamp, canonical_stamp);
}

static gboolean
pa_rekey_pair_valid (PaRekey *data)
{
  gint64 old_stamp, new_stamp;
  if (!pa_rekey_key_valid (data->old_key, &old_stamp) ||
      !pa_rekey_key_valid (data->new_key, &new_stamp) || new_stamp < old_stamp ||
      pa_rekey_equal (data->old_key, data->new_key))
    return FALSE;
  /* First slice: same ID, origins and form fields. Only username and/or
   * server timestamp may change. Origin moves need a separate review. */
  for (guint i = 0; i < G_N_ELEMENTS (pa_rekey_keys); i++) {
    if (i == 3 || i == 6)
      continue;
    if (g_strcmp0 (g_hash_table_lookup (data->old_key, pa_rekey_keys[i]),
                   g_hash_table_lookup (data->new_key, pa_rekey_keys[i])))
      return FALSE;
  }
  return TRUE;
}

static char *
pa_rekey_path (void)
{
  return g_build_filename (g_get_user_data_dir (), PA_REKEY_JOURNAL, NULL);
}

static gboolean
pa_rekey_private (const struct stat *st)
{
  return S_ISREG (st->st_mode) && st->st_uid == geteuid () &&
         (st->st_mode & 0777) == 0600 && st->st_nlink == 1 &&
         st->st_size > 0 && st->st_size <= 32768;
}

/* Preserve legacy seven-element journals for complete keys. For optional
 * fields, an eighth element encodes presence (username field, password field).
 * Absent fields have empty placeholders, but are never inserted into the key. */
static void
pa_rekey_encode_key (GHashTable *key, const char **values, char *presence)
{
  for (guint i = 0; i < G_N_ELEMENTS (pa_rekey_keys); i++) {
    const char *value = g_hash_table_lookup (key, pa_rekey_keys[i]);
    values[i] = value ? value : "";
    if (i == 4 || i == 5)
      presence[i - 4] = value ? '1' : '0';
  }
  presence[2] = '\0';
  if (strcmp (presence, "11"))
    values[7] = presence;
}

static GHashTable *
pa_rekey_decode_key (GStrv values)
{
  g_autoptr (GHashTable) key = NULL;
  guint length = g_strv_length (values);
  const char *presence = "11";

  if (length == 8) {
    presence = values[7];
    if (strcmp (presence, "00") && strcmp (presence, "01") && strcmp (presence, "10"))
      return NULL;
  } else if (length != 7)
    return NULL;
  key = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  for (guint i = 0; i < G_N_ELEMENTS (pa_rekey_keys); i++) {
    if ((i == 4 || i == 5) && presence[i - 4] == '0') {
      if (*values[i])
        return NULL;
      continue;
    }
    g_hash_table_insert (key, g_strdup (pa_rekey_keys[i]), g_strdup (values[i]));
  }
  return g_steal_pointer (&key);
}

static gboolean
pa_rekey_write (PaRekey *data, gboolean commit, GError **error)
{
  g_autofree char *path = pa_rekey_path ();
  const char *old_values[9] = {NULL}, *new_values[9] = {NULL};
  char old_presence[3], new_presence[3];
  g_autoptr (GVariant) v = NULL;
  g_autofree char *text = NULL;
  struct stat st;
  int status = lstat (path, &st);

  if ((commit && (status != 0 || !pa_rekey_private (&st))) ||
      (!commit && (status == 0 || errno != ENOENT)))
    return pa_rekey_invalid (error);
  pa_rekey_encode_key (data->old_key, old_values, old_presence);
  pa_rekey_encode_key (data->new_key, new_values, new_presence);
  v = g_variant_ref_sink (g_variant_new ("(s^as^as)", commit ? "COMMIT" : "PREPARED", old_values, new_values));
  text = g_variant_print (v, TRUE);
  if (strlen (text) > 32768)
    return pa_rekey_invalid (error);
  if (!g_file_set_contents_full (path, text, -1,
                                 G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE,
                                 0600, error))
    return FALSE;
  if (lstat (path, &st) || !pa_rekey_private (&st))
    return pa_rekey_invalid (error);
  data->commit = commit;
  data->have_journal = TRUE;
  return TRUE;
}

static gboolean
pa_rekey_read (PaRekey *data, GError **error)
{
  g_autofree char *path = pa_rekey_path ();
  char text[32769];
  struct stat st;
  gsize used = 0;
  int fd = open (path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  g_autoptr (GVariant) v = NULL;
  g_auto (GStrv) old_values = NULL;
  g_auto (GStrv) new_values = NULL;
  const char *state;

  if (fd < 0) {
    if (errno == ENOENT)
      return TRUE;
    return pa_rekey_invalid (error);
  }
  if (fstat (fd, &st) || !pa_rekey_private (&st)) {
    close (fd);
    return pa_rekey_invalid (error);
  }
  while (used < sizeof (text)) {
    ssize_t n = read (fd, text + used, sizeof (text) - used);
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0) {
      close (fd);
      return pa_rekey_invalid (error);
    }
    if (!n)
      break;
    used += n;
  }
  close (fd);
  if (used != (gsize)st.st_size || used >= sizeof (text) || memchr (text, '\0', used) ||
      !g_utf8_validate (text, used, NULL))
    return pa_rekey_invalid (error);
  text[used] = '\0';
  v = g_variant_parse (G_VARIANT_TYPE ("(sasas)"), text, text + used, NULL, NULL);
  if (!v)
    return pa_rekey_invalid (error);
  {
    g_autofree char *canonical = g_variant_print (v, TRUE);
    if (strcmp (canonical, text))
      return pa_rekey_invalid (error);
  }
  g_variant_get (v, "(&s^as^as)", &state, &old_values, &new_values);
  if (strcmp (state, "PREPARED") && strcmp (state, "COMMIT"))
    return pa_rekey_invalid (error);
  data->old_key = pa_rekey_decode_key (old_values);
  data->new_key = pa_rekey_decode_key (new_values);
  if (!pa_rekey_pair_valid (data))
    return pa_rekey_invalid (error);
  data->commit = !strcmp (state, "COMMIT");
  data->have_journal = TRUE;
  return TRUE;
}

/* Both schema-specific identity and unfiltered login metadata must agree.
 * Unexpected duplicates, other schemas sharing the login, or unknown keys
 * fail closed before any storage mutation. */
static gboolean
pa_rekey_scan (PaRekey *data, gboolean *old_present, gboolean *new_present, GError **error)
{
  g_autoptr (PaBwSnapshot) snapshot = NULL;
  g_autoptr (GHashTable) query = NULL;
  GList *rows;
  guint old_count = 0, new_count = 0, old_logins = 0, new_logins = 0;
  gboolean valid = TRUE;
  const char *origin = g_hash_table_lookup (data->old_key, ORIGIN_KEY);
  const char *old_user = g_hash_table_lookup (data->old_key, USERNAME_KEY);
  const char *new_user = g_hash_table_lookup (data->new_key, USERNAME_KEY);

  snapshot = pa_bw_snapshot_current (EPHY_FORM_PASSWORD_SCHEMA->name, NULL, error);
  if (!snapshot)
    return FALSE;
  query = get_attributes_table (g_hash_table_lookup (data->old_key, ID_KEY), NULL, NULL, NULL, NULL, NULL, -1);
  rows = secret_password_searchv_sync (EPHY_FORM_PASSWORD_SCHEMA, query, SECRET_SEARCH_ALL, NULL, error);
  if (*error) {
    g_list_free_full (rows, g_object_unref);
    return FALSE;
  }
  for (GList *l = rows; l; l = l->next) {
    g_autoptr (GHashTable) attrs = secret_retrievable_get_attributes (SECRET_RETRIEVABLE (l->data));
    if (pa_rekey_equal (attrs, data->old_key))
      old_count++;
    else if (pa_rekey_equal (attrs, data->new_key))
      new_count++;
    else
      valid = FALSE;
  }
  g_list_free_full (rows, g_object_unref);
  for (gsize i = 0; i < snapshot->count; i++) {
    if (g_strcmp0 (snapshot->logins[i].origin, origin))
      continue;
    if (!g_strcmp0 (snapshot->logins[i].username, old_user))
      old_logins++;
    if (!g_strcmp0 (snapshot->logins[i].username, new_user))
      new_logins++;
  }
  if (!valid || old_count > 1 || new_count > 1 ||
      (g_strcmp0 (old_user, new_user) ?
       (old_logins != old_count || new_logins != new_count) :
       (old_logins != old_count + new_count || new_logins != old_logins)))
    return pa_rekey_invalid (error);
  *old_present = old_count == 1;
  *new_present = new_count == 1;
  return TRUE;
}

static gboolean
pa_rekey_secret (GHashTable *key, const char *expected, GError **error)
{
  char *password = secret_password_lookupv_sync (EPHY_FORM_PASSWORD_SCHEMA, key, NULL, error);
  gboolean valid = password && *password && (!expected || !g_strcmp0 (password, expected));
  if (password)
    secret_password_free (password);
  if (*error)
    return FALSE;
  return valid ? TRUE : pa_rekey_invalid (error);
}

static gboolean
pa_rekey_finish_storage (PaRekey *data, GError **error)
{
  gboolean old_present, new_present;
  GHashTable *keep = data->commit ? data->new_key : data->old_key;
  GHashTable *drop = data->commit ? data->old_key : data->new_key;
  struct stat st;
  int dirfd;

  if (!pa_rekey_scan (data, &old_present, &new_present, error))
    return FALSE;
  if (!(data->commit ? new_present : old_present))
    return pa_rekey_invalid (error);
  if (!pa_rekey_secret (keep, NULL, error))
    return FALSE;
  if (data->commit ? old_present : new_present) {
    if (!secret_password_clearv_sync (EPHY_FORM_PASSWORD_SCHEMA, drop, NULL, error)) {
      if (!*error)
        pa_rekey_invalid (error);
      return FALSE;
    }
  }
  if (!pa_rekey_scan (data, &old_present, &new_present, error))
    return FALSE;
  if (old_present == data->commit || new_present != data->commit)
    return pa_rekey_invalid (error);
  if (!pa_rekey_secret (keep, NULL, error))
    return FALSE;
  dirfd = open (g_get_user_data_dir (), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dirfd < 0)
    return pa_rekey_invalid (error);
  if (fstatat (dirfd, PA_REKEY_JOURNAL, &st, AT_SYMLINK_NOFOLLOW) || !pa_rekey_private (&st) ||
      unlinkat (dirfd, PA_REKEY_JOURNAL, 0) || fsync (dirfd)) {
    close (dirfd);
    return pa_rekey_invalid (error);
  }
  close (dirfd);
  return TRUE;
}

static void
pa_rekey_worker (GTask *worker, gpointer source, gpointer user_data, GCancellable *cancel)
{
  PaRekey *data = user_data;
  g_autoptr (GError) error = NULL;
  gboolean old_present, new_present;
  (void)source;
  (void)cancel;

  if (data->recovery) {
    if (!pa_rekey_read (data, &error))
      goto fail;
    if (data->have_journal && !pa_rekey_finish_storage (data, &error))
      goto fail;
  } else {
    if (!pa_rekey_scan (data, &old_present, &new_present, &error))
      goto fail;
    if (!old_present || new_present) {
      pa_rekey_invalid (&error);
      goto fail;
    }
    if (!pa_rekey_secret (data->old_key, ephy_password_record_get_password (data->reviewed), &error) ||
        !pa_rekey_write (data, FALSE, &error))
      goto fail;
    if (!secret_password_storev_sync (EPHY_FORM_PASSWORD_SCHEMA, data->new_key, NULL,
                                      "Post Apollo browser credential", ephy_password_record_get_password (data->replacement),
                                      NULL, &error))
      goto fail;
    if (!pa_rekey_scan (data, &old_present, &new_present, &error))
      goto fail;
    if (!old_present || !new_present) {
      pa_rekey_invalid (&error);
      goto fail;
    }
    if (!pa_rekey_secret (data->old_key, ephy_password_record_get_password (data->reviewed), &error) ||
        !pa_rekey_secret (data->new_key, ephy_password_record_get_password (data->replacement), &error) ||
        !pa_rekey_write (data, TRUE, &error) || !pa_rekey_finish_storage (data, &error))
      goto fail;
  }
  g_task_return_boolean (worker, TRUE);
  return;
fail:
  /* Never clear an uncertain journal on error. Explicit recovery owns it. */
  if (!error)
    pa_rekey_invalid (&error);
  g_task_return_error (worker, g_steal_pointer (&error));
}

static void
pa_rekey_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  EphyPasswordManager *self = EPHY_PASSWORD_MANAGER (source);
  PaRekey *data = g_task_get_task_data (task);
  g_autoptr (GError) error = NULL;
  gboolean ok = g_task_propagate_boolean (G_TASK (result), &error);
  if (ok && data->have_journal) {
    GHashTable *keep = data->commit ? data->new_key : data->old_key;
    GHashTable *drop = data->commit ? data->old_key : data->new_key;
    ephy_password_manager_cache_remove (self, g_hash_table_lookup (drop, ORIGIN_KEY), g_hash_table_lookup (drop, USERNAME_KEY));
    ephy_password_manager_cache_add (self, g_hash_table_lookup (keep, ORIGIN_KEY), g_hash_table_lookup (keep, USERNAME_KEY));
  }
  pa_password_manager_release_creation (task);
  if (ok)
    g_task_return_boolean (task, TRUE);
  else
    g_task_return_error (task, g_steal_pointer (&error));
}

static void
pa_rekey_start (GTask *task)
{
  g_autoptr (GError) error = NULL;
  g_autoptr (GTask) worker = NULL;
  PaRekey *data = g_task_get_task_data (task);
  if (!pa_reserve_creation_internal (task, data->recovery, &error)) {
    g_task_return_error (task, g_steal_pointer (&error));
    return;
  }
  worker = g_task_new (g_task_get_source_object (task), NULL, pa_rekey_done, g_object_ref (task));
  g_task_set_task_data (worker, data, NULL);
  g_task_run_in_thread (worker, pa_rekey_worker);
}

void
pa_password_manager_rekey_async (EphyPasswordManager *self, EphyPasswordRecord *reviewed,
                                  EphyPasswordRecord *replacement, GAsyncReadyCallback callback, gpointer user_data)
{
  g_autoptr (GTask) task = g_task_new (self, NULL, callback, user_data);
  PaRekey *data = g_new0 (PaRekey, 1);
  g_task_set_source_tag (task, pa_password_manager_rekey_async);
  g_task_set_task_data (task, data, (GDestroyNotify)pa_rekey_free);
  if (!EPHY_IS_PASSWORD_RECORD (reviewed) || !EPHY_IS_PASSWORD_RECORD (replacement) ||
      !pa_sync_add_text_valid (ephy_password_record_get_password (reviewed), 16384, TRUE) ||
      !pa_sync_add_text_valid (ephy_password_record_get_password (replacement), 16384, TRUE))
    goto invalid;
  data->reviewed = ephy_password_record_copy (reviewed);
  data->replacement = ephy_password_record_copy (replacement);
  data->old_key = pa_sync_remove_attributes (data->reviewed);
  data->new_key = pa_sync_remove_attributes (data->replacement);
  g_hash_table_remove (data->old_key, "xdg:schema");
  g_hash_table_remove (data->new_key, "xdg:schema");
  if (!pa_rekey_pair_valid (data))
    goto invalid;
  pa_rekey_start (task);
  return;
invalid:
  g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "Credential transition requires two complete, distinct keys with the same identity");
}

void
pa_password_manager_rekey_recover_async (EphyPasswordManager *self, GAsyncReadyCallback callback, gpointer user_data)
{
  g_autoptr (GTask) task = g_task_new (self, NULL, callback, user_data);
  PaRekey *data = g_new0 (PaRekey, 1);
  data->recovery = TRUE;
  g_task_set_source_tag (task, pa_password_manager_rekey_recover_async);
  g_task_set_task_data (task, data, (GDestroyNotify)pa_rekey_free);
  pa_rekey_start (task);
}

gboolean
pa_password_manager_rekey_finish (EphyPasswordManager *self, GAsyncResult *result, GError **error)
{
  g_return_val_if_fail (g_task_is_valid (result, self), FALSE);
  g_return_val_if_fail (g_async_result_is_tagged (result, pa_password_manager_rekey_async) ||
                        g_async_result_is_tagged (result, pa_password_manager_rekey_recover_async), FALSE);
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* PA P5c.12d: bulk removal is a sequence of acknowledged, ID-specific
 * removals under a single shared reservation. Never clear a whole schema
 * on the basis of an incomplete native query. Partial failure is reported. */
typedef struct {
  GHashTable *ids;
  GList *records;
  GList *next;
} PaBulkRemoval;

static void
pa_bulk_removal_free (PaBulkRemoval *data)
{
  g_hash_table_unref (data->ids);
  g_list_free_full (data->records, g_object_unref);
  g_free (data);
}

static void
pa_bulk_fail (GTask *task, GError *error)
{
  pa_password_manager_release_creation (task);
  g_task_return_error (task, error);
}

static void
pa_bulk_verify_cb (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  EphyPasswordManager *self = g_task_get_source_object (task);
  g_autoptr (GError) error = NULL;
  GList *matches = secret_password_search_finish (result, &error);
  gboolean empty = matches == NULL;
  g_list_free_full (matches, g_object_unref);
  if (error || !empty) {
    pa_bulk_fail (task, error ? g_steal_pointer (&error) :
                  g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED,
                                       "Credential storage is not empty after bulk removal"));
    return;
  }
  ephy_password_manager_cache_clear (self);
  pa_password_manager_release_creation (task);
  g_task_return_boolean (task, TRUE);
}

static void pa_bulk_next (GTask *task);

static void
pa_bulk_clear_cb (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  EphyPasswordManager *self = g_task_get_source_object (task);
  PaBulkRemoval *data = g_task_get_task_data (task);
  EphyPasswordRecord *record = data->next->data;
  g_autoptr (GError) error = NULL;
  gboolean cleared = secret_password_clear_finish (result, &error);
  if (error || !cleared) {
    pa_bulk_fail (task, error ? g_steal_pointer (&error) :
                  g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED,
                                       "Bulk removal stopped: storage did not confirm removal"));
    return;
  }
  ephy_password_manager_cache_remove (self, ephy_password_record_get_origin (record),
                                      ephy_password_record_get_username (record));
  g_signal_emit (self, signals[SYNCHRONIZABLE_DELETED], 0, record);
  data->next = data->next->next;
  pa_bulk_next (task);
}

static void
pa_bulk_next (GTask *task)
{
  PaBulkRemoval *data = g_task_get_task_data (task);
  g_autoptr (GHashTable) attributes = NULL;
  EphyPasswordRecord *record;
  if (!data->next) {
    attributes = secret_attributes_build (EPHY_FORM_PASSWORD_SCHEMA, NULL);
    secret_password_searchv (EPHY_FORM_PASSWORD_SCHEMA, attributes, SECRET_SEARCH_ALL,
                             NULL, pa_bulk_verify_cb, g_object_ref (task));
    return;
  }
  if (g_cancellable_is_cancelled (g_task_get_cancellable (task))) {
    pa_bulk_fail (task, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                            "Bulk removal cancelled; completed removals remain"));
    return;
  }
  record = data->next->data;
  attributes = get_attributes_table (ephy_password_record_get_id (record),
                                     ephy_password_record_get_origin (record),
                                     ephy_password_record_get_target_origin (record),
                                     ephy_password_record_get_username (record),
                                     ephy_password_record_get_username_field (record),
                                     ephy_password_record_get_password_field (record), -1);
  secret_password_clearv (EPHY_FORM_PASSWORD_SCHEMA, attributes, NULL,
                          pa_bulk_clear_cb, g_object_ref (task));
}

static void
pa_bulk_records_cb (GList **records, gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  PaBulkRemoval *data = g_task_get_task_data (task);
  g_autoptr (GHashTable) seen = g_hash_table_new (g_str_hash, g_str_equal);
  if (g_list_length (*records) != g_hash_table_size (data->ids))
    goto invalid;
  for (GList *l = *records; l; l = l->next) {
    const char *id = ephy_password_record_get_id (l->data);
    if (!id || !g_hash_table_contains (data->ids, id) || !g_hash_table_add (seen, (gpointer)id))
      goto invalid;
  }
  data->records = g_list_copy_deep (*records, (GCopyFunc)g_object_ref, NULL);
  data->next = data->records;
  pa_bulk_next (task);
  return;
invalid:
  pa_bulk_fail (task, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                                          "Incomplete or ambiguous bulk credential query"));
}

static void
pa_bulk_metadata_cb (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (GTask) task = user_data;
  EphyPasswordManager *self = g_task_get_source_object (task);
  PaBulkRemoval *data = g_task_get_task_data (task);
  g_autoptr (GError) error = NULL;
  GList *matches = secret_password_search_finish (result, &error);
  if (!error) {
    for (GList *l = matches; l; l = l->next) {
      g_autoptr (GHashTable) attrs = secret_retrievable_get_attributes (SECRET_RETRIEVABLE (l->data));
      const char *id = attrs ? g_hash_table_lookup (attrs, ID_KEY) : NULL;
      if (!id || !*id || g_hash_table_contains (data->ids, id)) {
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                                     "Bulk removal refused missing or ambiguous credential ID");
        break;
      }
      g_hash_table_add (data->ids, g_strdup (id));
    }
  }
  g_list_free_full (matches, g_object_unref);
  if (error || g_cancellable_is_cancelled (g_task_get_cancellable (task))) {
    pa_bulk_fail (task, error ? g_steal_pointer (&error) :
                  g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "Bulk removal cancelled"));
    return;
  }
  if (!g_hash_table_size (data->ids)) {
    pa_bulk_next (task);
    return;
  }
  ephy_password_manager_query (self, NULL, NULL, NULL, NULL, NULL, NULL, FALSE,
                               pa_bulk_records_cb, g_object_ref (task));
}

void
ephy_password_manager_forget_all (EphyPasswordManager *self,
                                  GCancellable *cancellable,
                                  GAsyncReadyCallback callback,
                                  gpointer user_data)
{
  g_autoptr (GTask) task = g_task_new (self, cancellable, callback, user_data);
  g_autoptr (GError) error = NULL;
  g_autoptr (GHashTable) attributes = NULL;
  PaBulkRemoval *data;
  g_task_set_source_tag (task, ephy_password_manager_forget_all);
  g_task_set_check_cancellable (task, FALSE);
  if (g_cancellable_is_cancelled (cancellable)) {
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Bulk removal cancelled");
    return;
  }
  if (!pa_password_manager_reserve_creation (task, &error)) {
    g_task_return_error (task, g_steal_pointer (&error));
    return;
  }
  data = g_new0 (PaBulkRemoval, 1);
  data->ids = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  g_task_set_task_data (task, data, (GDestroyNotify)pa_bulk_removal_free);
  attributes = secret_attributes_build (EPHY_FORM_PASSWORD_SCHEMA, NULL);
  secret_password_searchv (EPHY_FORM_PASSWORD_SCHEMA, attributes, SECRET_SEARCH_ALL,
                           cancellable, pa_bulk_metadata_cb, g_steal_pointer (&task));
}

gboolean
ephy_password_manager_forget_all_finish (EphyPasswordManager *self, GAsyncResult *result, GError **error)
{
  g_return_val_if_fail (g_task_is_valid (result, self), FALSE);
  g_return_val_if_fail (g_async_result_is_tagged (result, ephy_password_manager_forget_all), FALSE);
  return g_task_propagate_boolean (G_TASK (result), error);
}

static const char *
synchronizable_manager_get_collection_name (EphySynchronizableManager *manager)
{
  return ephy_sync_utils_sync_with_firefox () ? "passwords" : "ephy-passwords";
}

static GType
synchronizable_manager_get_synchronizable_type (EphySynchronizableManager *manager)
{
  return EPHY_TYPE_PASSWORD_RECORD;
}

static gboolean
synchronizable_manager_is_initial_sync (EphySynchronizableManager *manager)
{
  return ephy_sync_utils_get_passwords_sync_is_initial ();
}

static void
synchronizable_manager_set_is_initial_sync (EphySynchronizableManager *manager,
                                            gboolean                   is_initial)
{
  ephy_sync_utils_set_passwords_sync_is_initial (is_initial);
}

static gint64
synchronizable_manager_get_sync_time (EphySynchronizableManager *manager)
{
  return ephy_sync_utils_get_passwords_sync_time ();
}

static void
synchronizable_manager_set_sync_time (EphySynchronizableManager *manager,
                                      gint64                     sync_time)
{
  ephy_sync_utils_set_passwords_sync_time (sync_time);
}

/* Temporary Security Lab containment. Do not enable until every remote
 * mutation path has an acknowledged reservation and retry contract. */
gboolean
pa_password_manager_sync_is_available (void)
{
  return FALSE;
}

static void
synchronizable_manager_add (EphySynchronizableManager *manager,
                            EphySynchronizable        *synchronizable)
{
  EphyPasswordManager *self = EPHY_PASSWORD_MANAGER (manager);
  EphyPasswordRecord *record = EPHY_PASSWORD_RECORD (synchronizable);

  if (!pa_password_manager_sync_is_available ()) {
    g_warning ("Password synchronization mutation deferred by Security Lab");
    return;
  }

  ephy_password_manager_store_record (self, record);
}

static void
synchronizable_manager_remove (EphySynchronizableManager *manager,
                               EphySynchronizable        *synchronizable)
{
  EphyPasswordManager *self = EPHY_PASSWORD_MANAGER (manager);
  EphyPasswordRecord *record = EPHY_PASSWORD_RECORD (synchronizable);

  if (!pa_password_manager_sync_is_available ()) {
    g_warning ("Password synchronization mutation deferred by Security Lab");
    return;
  }

  ephy_password_manager_forget_record (self, record, NULL, NULL);
}

static void
replace_existing_cb (GList    **records,
                     gpointer   user_data)
{
  ManageRecordAsyncData *data = (ManageRecordAsyncData *)user_data;

  /* Since we included ID in our query, this list should always be of length 1.
   * But older versions of EphyPasswordManager would accidentally create
   * duplicate records with the same ID, so we have to handle this.
   *
   * Note: a second copy of this comment exists in replace_existing_cb().
   */
  if (g_list_length (*records) > 1) {
    g_warning ("Deleting unexpected duplicate password records (this likely indicates a bug in EphyPasswordManager)");
    *records = deduplicate_records (data->manager, *records);
  }

  ephy_password_manager_forget_record (data->manager, (*records)->data, data->record, NULL);
  manage_record_async_data_free (data);
}

static void
ephy_password_manager_replace_existing (EphyPasswordManager *self,
                                        EphyPasswordRecord  *record)
{
  g_assert (EPHY_IS_PASSWORD_MANAGER (self));
  g_assert (EPHY_IS_PASSWORD_RECORD (record));

  ephy_password_manager_query (self, ephy_password_record_get_id (record),
                               NULL, NULL, NULL, NULL, NULL,
                               FALSE,
                               replace_existing_cb,
                               manage_record_async_data_new (self, record, NULL));
}

static void
synchronizable_manager_save (EphySynchronizableManager *manager,
                             EphySynchronizable        *synchronizable)
{
  EphyPasswordManager *self = EPHY_PASSWORD_MANAGER (manager);
  EphyPasswordRecord *record = EPHY_PASSWORD_RECORD (synchronizable);

  if (!pa_password_manager_sync_is_available ()) {
    g_warning ("Password synchronization mutation deferred by Security Lab");
    return;
  }

  ephy_password_manager_replace_existing (self, record);
}

static EphyPasswordRecord *
get_record_by_id (GList      *records,
                  const char *id)
{
  g_assert (id);

  for (GList *l = records; l && l->data; l = l->next) {
    if (g_strcmp0 (ephy_password_record_get_id (l->data), id) == 0)
      return l->data;
  }

  return NULL;
}

static EphyPasswordRecord *
get_record_by_parameters (GList      *records,
                          const char *origin,
                          const char *target_origin,
                          const char *username,
                          const char *username_field,
                          const char *password_field)
{
  for (GList *l = records; l && l->data; l = l->next) {
    if (g_strcmp0 (ephy_password_record_get_username (l->data), username) == 0 &&
        g_strcmp0 (ephy_password_record_get_origin (l->data), origin) == 0 &&
        g_strcmp0 (ephy_password_record_get_target_origin (l->data), target_origin) == 0 &&
        g_strcmp0 (ephy_password_record_get_username_field (l->data), username_field) == 0 &&
        g_strcmp0 (ephy_password_record_get_password_field (l->data), password_field) == 0)
      return l->data;
  }

  return NULL;
}


static GList *
delete_record_by_id (GList      *records,
                     const char *id)
{
  for (GList *l = records; l && l->data; l = l->next) {
    if (g_strcmp0 (ephy_password_record_get_id (l->data), id) == 0) {
      g_object_unref (l->data);
      return g_list_delete_link (records, l);
    }
  }

  return records;
}

static GPtrArray *
ephy_password_manager_handle_initial_merge (EphyPasswordManager *self,
                                            GList               *local_records,
                                            GList               *remote_records)
{
  EphyPasswordRecord *record;
  GHashTable *dont_upload;
  GPtrArray *to_upload;
  const char *remote_id;
  const char *remote_origin;
  const char *remote_target_origin;
  const char *remote_username;
  const char *remote_password;
  const char *remote_username_field;
  const char *remote_password_field;
  guint64 remote_timestamp;
  guint64 local_timestamp;
  gint64 remote_server_time_modified;
  gint64 local_server_time_modified;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));

  /* A saved password record is uniquely identified by its ID or by its tuple
   * of (origin, username, username field, password field). When importing
   * password records from server, we may encounter duplicates either by ID
   * or by mentioned tuple. We start from the assumption that same ID means
   * same tuple but same tuple does not necessarily mean same ID. This is what
   * our merge logic is based on.
   */
  to_upload = g_ptr_array_new_with_free_func (g_object_unref);
  dont_upload = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);

  for (GList *l = remote_records; l && l->data; l = l->next) {
    remote_id = ephy_password_record_get_id (l->data);
    remote_origin = ephy_password_record_get_origin (l->data);
    remote_target_origin = ephy_password_record_get_target_origin (l->data);
    remote_username = ephy_password_record_get_username (l->data);
    remote_password = ephy_password_record_get_password (l->data);
    remote_username_field = ephy_password_record_get_username_field (l->data);
    remote_password_field = ephy_password_record_get_password_field (l->data);
    remote_timestamp = ephy_password_record_get_time_password_changed (l->data);
    remote_server_time_modified = ephy_synchronizable_get_server_time_modified (l->data);

    record = get_record_by_id (local_records, remote_id);
    if (record) {
      if (g_strcmp0 (ephy_password_record_get_password (record), remote_password) == 0) {
        /* Same id, same password. Nothing to do. */
        g_hash_table_add (dont_upload, g_strdup (remote_id));
      } else {
        /* Same id, different password. Keep the most recent modified. */
        local_timestamp = ephy_password_record_get_time_password_changed (record);
        if (local_timestamp > remote_timestamp) {
          /* Local record is newer. Keep it and upload it to server.
          * Also, must keep the most recent server time modified. */
          local_server_time_modified = ephy_synchronizable_get_server_time_modified (EPHY_SYNCHRONIZABLE (record));
          if (local_server_time_modified < remote_server_time_modified) {
            ephy_synchronizable_set_server_time_modified (EPHY_SYNCHRONIZABLE (record),
                                                          remote_server_time_modified);
            ephy_password_manager_replace_existing (self, record);
          }
        } else {
          /* Remote record is newer. Forget local record and store remote record. */
          ephy_password_manager_forget_record (self, record, l->data, NULL);
          g_hash_table_add (dont_upload, g_strdup (remote_id));
        }
      }
    } else {
      record = get_record_by_parameters (local_records,
                                         remote_origin,
                                         remote_target_origin,
                                         remote_username,
                                         remote_username_field,
                                         remote_password_field);
      if (record) {
        /* Different id, same tuple. Keep the most recent modified. */
        local_timestamp = ephy_password_record_get_time_password_changed (record);
        if (local_timestamp > remote_timestamp) {
          /* Local record is newer. Keep it, upload it and delete remote record from server. */
          g_signal_emit (self, signals[SYNCHRONIZABLE_DELETED], 0, l->data);
        } else {
          /* Remote record is newer. Forget local record and store remote record. */
          ephy_password_manager_forget_record (self, record, l->data, NULL);
          g_hash_table_add (dont_upload, g_strdup (remote_id));
        }
      } else {
        record = get_record_by_parameters (local_records,
                                           remote_origin,
                                           remote_origin,
                                           remote_username,
                                           remote_username_field,
                                           remote_password_field);
        if (record) {
          /* A leftover from migration: the local record has incorrect target_origin
           * Replace it with remote record */
          ephy_password_manager_forget_record (self, record, l->data, NULL);
          g_hash_table_add (dont_upload, g_strdup (ephy_password_record_get_id (record)));
        } else {
          /* Different id, different tuple. This is a new record. */
          ephy_password_manager_store_record (self, l->data);
          g_hash_table_add (dont_upload, g_strdup (remote_id));
        }
      }
    }
  }

  /* Set the remaining local records to be uploaded to server. */
  for (GList *l = local_records; l && l->data; l = l->next) {
    record = EPHY_PASSWORD_RECORD (l->data);
    if (!g_hash_table_contains (dont_upload, ephy_password_record_get_id (record)))
      g_ptr_array_add (to_upload, g_object_ref (record));
  }

  g_hash_table_unref (dont_upload);

  return to_upload;
}

static GPtrArray *
ephy_password_manager_handle_regular_merge (EphyPasswordManager  *self,
                                            GList               **local_records,
                                            GList                *deleted_records,
                                            GList                *updated_records)
{
  EphyPasswordRecord *record;
  GPtrArray *to_upload;
  const char *remote_id;
  const char *remote_origin;
  const char *remote_target_origin;
  const char *remote_username;
  const char *remote_username_field;
  const char *remote_password_field;
  guint64 remote_timestamp;
  guint64 local_timestamp;

  g_assert (EPHY_IS_PASSWORD_MANAGER (self));

  to_upload = g_ptr_array_new_with_free_func (g_object_unref);

  for (GList *l = deleted_records; l && l->data; l = l->next) {
    remote_id = ephy_password_record_get_id (l->data);
    record = get_record_by_id (*local_records, remote_id);
    if (record) {
      ephy_password_manager_forget_record (self, record, NULL, NULL);
      *local_records = delete_record_by_id (*local_records, remote_id);
    }
  }

  /* See comment in ephy_password_manager_handle_initial_merge. */
  for (GList *l = updated_records; l && l->data; l = l->next) {
    remote_id = ephy_password_record_get_id (l->data);
    remote_origin = ephy_password_record_get_origin (l->data);
    remote_target_origin = ephy_password_record_get_target_origin (l->data);
    remote_username = ephy_password_record_get_username (l->data);
    remote_username_field = ephy_password_record_get_username_field (l->data);
    remote_password_field = ephy_password_record_get_password_field (l->data);
    remote_timestamp = ephy_password_record_get_time_password_changed (l->data);

    record = get_record_by_id (*local_records, remote_id);
    if (record) {
      /* Same id. Overwrite local record. */
      ephy_password_manager_forget_record (self, record, l->data, NULL);
    } else {
      record = get_record_by_parameters (*local_records,
                                         remote_origin,
                                         remote_target_origin,
                                         remote_username,
                                         remote_username_field,
                                         remote_password_field);
      if (record) {
        /* Different id, same tuple. Keep the most recent modified. */
        local_timestamp = ephy_password_record_get_time_password_changed (record);
        if (local_timestamp > remote_timestamp) {
          /* Local record is newer. Keep it, upload it and delete remote record from server. */
          g_ptr_array_add (to_upload, g_object_ref (record));
          g_signal_emit (self, signals[SYNCHRONIZABLE_DELETED], 0, l->data);
        } else {
          /* Remote record is newer. Forget local record and store remote record. */
          ephy_password_manager_forget_record (self, record, l->data, NULL);
        }
      } else {
        /* Different id, different tuple. This is a new record. */
        ephy_password_manager_store_record (self, l->data);
      }
    }
  }

  return to_upload;
}

static void
merge_cb (GList    **records,
          gpointer   user_data)
{
  MergePasswordsAsyncData *data = (MergePasswordsAsyncData *)user_data;
  GPtrArray *to_upload;

  if (data->is_initial)
    to_upload = ephy_password_manager_handle_initial_merge (data->manager, *records,
                                                            data->remotes_updated);
  else
    to_upload = ephy_password_manager_handle_regular_merge (data->manager, records,
                                                            data->remotes_deleted,
                                                            data->remotes_updated);

  data->callback (to_upload, data->user_data);

  merge_passwords_async_data_free (data);
}

static void
synchronizable_manager_merge (EphySynchronizableManager              *manager,
                              gboolean                                is_initial,
                              GList                                  *remotes_deleted,
                              GList                                  *remotes_updated,
                              EphySynchronizableManagerMergeCallback  callback,
                              gpointer                                user_data)
{
  EphyPasswordManager *self = EPHY_PASSWORD_MANAGER (manager);

  if (!pa_password_manager_sync_is_available ()) {
    g_warning ("Password synchronization merge deferred by Security Lab");
    /* NULL is a refusal for the password collection, not an empty upload. */
    callback (NULL, user_data);
    return;
  }

  ephy_password_manager_query (self, NULL, NULL, NULL, NULL, NULL, NULL, FALSE,
                               merge_cb,
                               merge_passwords_async_data_new (self,
                                                               is_initial,
                                                               g_list_copy_deep (remotes_deleted, (GCopyFunc)g_object_ref, NULL),
                                                               g_list_copy_deep (remotes_updated, (GCopyFunc)g_object_ref, NULL),
                                                               callback,
                                                               user_data));
}

static void
ephy_synchronizable_manager_iface_init (EphySynchronizableManagerInterface *iface)
{
  iface->get_collection_name = synchronizable_manager_get_collection_name;
  iface->get_synchronizable_type = synchronizable_manager_get_synchronizable_type;
  iface->is_initial_sync = synchronizable_manager_is_initial_sync;
  iface->set_is_initial_sync = synchronizable_manager_set_is_initial_sync;
  iface->get_sync_time = synchronizable_manager_get_sync_time;
  iface->set_sync_time = synchronizable_manager_set_sync_time;
  iface->add = synchronizable_manager_add;
  iface->remove = synchronizable_manager_remove;
  iface->save = synchronizable_manager_save;
  iface->merge = synchronizable_manager_merge;
}
