/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-write.h"
#include "pa-bitwarden-current-snapshot.h"
#include <stdlib.h>
#include <string.h>
#define SCHEMA "io.github.kudokudo1.PostApolloBrowser.Security.FormPassword"
#define PENDING "pa-bitwarden-write-pending"

typedef struct {
  GPtrArray *rows;
  guint index;
  gboolean match_ack, extra_ack;
} WriteRequest;
static void request_free(gpointer data)
{
  WriteRequest *r = data;
  g_ptr_array_unref(r->rows);
  g_free(r);
}
static void fail(GTask *task, GIOErrorEnum code, const char *message)
{
  GObject *manager = g_task_get_source_object(task);
  g_object_set_data(manager, PENDING, NULL);
  g_task_return_new_error(task, G_IO_ERROR, code, "%s", message);
}
static void recheck(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
  WriteRequest *r = data;
  g_autoptr(PaBwSnapshot) snapshot = NULL;
  PaBwPreviewEntry *plan = NULL;
  gboolean allowed;
  (void)source;
  if (g_task_return_error_if_cancelled(task)) return;
  snapshot = pa_bw_snapshot_current(SCHEMA, cancel, NULL);
  if (snapshot) plan = pa_bw_preview_from_rows(r->rows, snapshot->logins, snapshot->count, true);
  if (!plan) {
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_FAILED, "Fresh metadata snapshot unavailable");
    return;
  }
  allowed = pa_bw_preview_can_import(&plan[r->index], true, r->match_ack, r->extra_ack);
  free(plan);
  if (!allowed) {
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_EXISTS, "Fresh preview no longer permits this login");
    return;
  }
  g_task_return_boolean(task, TRUE);
}
static void stored(GObject *source, GAsyncResult *result, gpointer data)
{
  g_autoptr(GTask) task = data;
  g_autoptr(GError) error = NULL;
  gboolean ok = pa_password_manager_create_finish(EPHY_PASSWORD_MANAGER(source), result, &error);
  g_object_set_data(source, PENDING, NULL);
  if (ok) g_task_return_boolean(task, TRUE);
  else if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_EXISTS))
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_EXISTS, "Credential already exists");
  else g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_FAILED, "Storage did not acknowledge creation; inspect storage before retrying");
}
static void checked(GObject *source, GAsyncResult *result, gpointer data)
{
  g_autoptr(GTask) task = data;
  WriteRequest *r = g_task_get_task_data(task);
  g_autoptr(GError) error = NULL;
  const PaBwRow *row = g_ptr_array_index(r->rows, r->index);
  if (!g_task_propagate_boolean(G_TASK(result), &error)) {
    fail(task, g_error_matches(error,G_IO_ERROR,G_IO_ERROR_CANCELLED) ? G_IO_ERROR_CANCELLED :
         g_error_matches(error,G_IO_ERROR,G_IO_ERROR_EXISTS) ? G_IO_ERROR_EXISTS : G_IO_ERROR_FAILED,
         "Fresh metadata check did not permit a write");
    return;
  }
  if (g_task_get_cancellable(task) && g_cancellable_is_cancelled(g_task_get_cancellable(task))) {
    fail(task, G_IO_ERROR_CANCELLED, "Cancelled before storage request");
    return;
  }
  /* From this point onward, await the definitive backend result. */
  pa_password_manager_create(EPHY_PASSWORD_MANAGER(source), row->origin, row->username,
                             row->password, stored, g_object_ref(task));
}
void pa_bw_write_one_async(EphyPasswordManager *manager, GPtrArray *rows,
                           const PaBwPreviewEntry *reviewed, gboolean selected,
                           gboolean match_ack, gboolean extra_ack,
                           GCancellable *cancel, GAsyncReadyCallback callback,
                           gpointer user_data)
{
  g_autoptr(GTask) task = g_task_new(manager, cancel, callback, user_data);
  g_autoptr(GTask) worker = NULL;
  const SecretSchema *schema = ephy_password_manager_get_password_schema();
  const PaBwRow *row;
  WriteRequest *r;
  /* Cancellation after dispatch cannot turn an acknowledged save into a failure. */
  g_task_set_check_cancellable(task, FALSE);
  if (!schema || g_strcmp0(schema->name, SCHEMA) || !rows || rows->len > 10000 ||
      !reviewed || reviewed->index >= rows->len ||
      !pa_bw_preview_can_import(reviewed, selected, match_ack, extra_ack)) {
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "Reviewed selection and acknowledgments required in Security Lab");
    return;
  }
  row = g_ptr_array_index(rows, reviewed->index);
  if (!row || row->index != reviewed->index || row->status != PA_BW_ROW_CANDIDATE ||
      !row->origin || !row->username || !row->password || !*row->password ||
      (!!row->extra_data != reviewed->extra_data) || (!!row->default_match != reviewed->default_match)) {
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Reviewed row unavailable or inconsistent");
    return;
  }
  if (cancel && g_cancellable_is_cancelled(cancel)) {
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Cancelled before storage request");
    return;
  }
  if (g_object_get_data(G_OBJECT(manager), PENDING)) {
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_PENDING, "Another migration write is pending");
    return;
  }
  r = g_new0(WriteRequest,1);
  r->rows = g_ptr_array_ref(rows);
  r->index = reviewed->index;
  r->match_ack = match_ack;
  r->extra_ack = extra_ack;
  g_task_set_task_data(task,r,request_free);
  g_object_set_data(G_OBJECT(manager),PENDING,GINT_TO_POINTER(1));
  worker = g_task_new(manager,cancel,checked,g_object_ref(task));
  /* Worker borrows request through the callback's retained parent task. */
  g_task_set_task_data(worker,r,NULL);
  g_task_run_in_thread(worker,recheck);
}
gboolean pa_bw_write_one_finish(EphyPasswordManager *manager,GAsyncResult *result,GError **error)
{
  g_return_val_if_fail(g_task_is_valid(result,manager),FALSE);
  return g_task_propagate_boolean(G_TASK(result),error);
}
