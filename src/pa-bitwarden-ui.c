/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _DEFAULT_SOURCE
#include "config.h"
#include "pa-bitwarden-ui.h"
#include "pa-bitwarden-envelope.h"
#include "pa-bitwarden-preview-adapter.h"
#include "pa-bitwarden-current-snapshot.h"
#include "ephy-password-manager.h"
#include "pa-bitwarden-write.h"
#include <adwaita.h>
#include <gio/gunixinputstream.h>
#include <gio/gunixoutputstream.h>
#include <glib/gstdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <glib/gi18n.h>

#define SECURITY_ID "io.github.kudokudo1.PostApolloBrowser.Security"
#define PAGE_SIZE 40u
#define FILE_LIMIT (24u * 1024u * 1024u)
/* Public, synthetic encrypted test vector, never a real user's credentials. */
static const char synthetic_envelope[] = "{\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":0,\"kdfIterations\":600000,\"salt\":\"AAECAwQFBgcICQoLDA0ODw==\",\"encKeyValidation_DO_NOT_EDIT\":\"2.EBESExQVFhcYGRobHB0eHw==|GTCMpcrTHkb2uPkNEj4VomwqT/Z4Uf3B2g9PbhJ3A7i1PgWcBY9x4sc8voX0E8fF|CwgNP3exlXzOLUyuUXV2k2jfuqwMpcb6UDjw1gEhLHE=\",\"data\":\"2.ICEiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=\"}";
/* P4f.1 public multi-record synthetic external fixture. */
static const char external_fixture[] = "{\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":0,\"kdfIterations\":600000,\"salt\":\"MDEyMzQ1Njc4OTo7PD0+Pw==\",\"encKeyValidation_DO_NOT_EDIT\":\"2.QEFCQ0RFRkdISUpLTE1OTw==|Mu7PG3wmC8djdIqvv9ezQdD7qI0SEDCrGxzJ19ZTKx5lZaz9Vo43dbwMDgJDs/Ll|HupXORkPObNHElXaeCKwvaTpyUxI8UoKLPzC3vUV8bc=\",\"data\":\"2.UFFSU1RVVldYWVpbXF1eXw==|7p4enWJXgs8MXhueMbQqSsHek7w8/WYvXJ/z5Dtbm4FyoA47SRS2ZSFb4ikGIQGCQxKkQAcsIYScMxRkWdNCIfjicn9ot3Wi5HRwO6MOz9DGensdgx+PcEktNruF2thpL1dOKZxi2V+BrvZUNL/Sbkgb4SUBzRdss+TSVEM1l6odChzPaZUtCq/O+ZNXG/aE+BRdoPNzD+sTGuW9Ht0LrGz9twsXxJikTz2qT69xXuO9Uaf37ZE55ZpBIByH9K3Dw0OKxfjQh2O96k723RqqaEph2pkoMUOlkQnlNRxXdwkV4FK6++z8+HOUaQ/9y1semiy1Yi8ESsMn6Um/WXjhVBt0J7vN5wU66ZXbgS7k33oGZYq85dpsFJS2zTdwN5gG6/y08b5YNKPxw5ZRNXvaxiPxlCY2l7bWSPIEOlhgnvvLfmk9lddSE44wW81dUqc+E4btHnNA5NAmx/5zGV85YmqCdRo9WxdbBCslkNvE6w+i1QrxDtUeEE+f4jB558C1ghv/GV043Hx20R0XylBrH+Po0XAccDZCs6+RXfspdd2W9n4N+uxEWBfs4uYk1u1Lw8q90sgXvfJ96tcnQczX62ABpQzyfa8D3VDuGE4WahE/6aqw6U6EL0azQN6t2WN2LZHw745fg7RGUBWylEtuBCPmxqrUAiJGm/XwcpOMnlkSjjevCp+ss4e4PDFJ2wr2VrYp79N05BgLfRdfSZ8JJJn3cChJRw3NsMVWzN07wPZT0GJHhCjk6ZZ3PGRYsBSr2rI5DGvabhLaCW6AOV+oVlW8v8TKal5eJQ8lTqZCPeS20CdvlLO3RJ3My9Gm/HYtsf3KcJSaVMikO16WOAvrxgbxp5g/CPvRmGE57AsYCslEc8mPgR0ormhqdOem/HWRaNe2LnZuQxa3Tgd2Opbas67hayFII9TdtpcJQKhOm8+3myfP+hfRaldJcN8h9a4qxVF+0o7FmmhYn+SRqmBiTQ7nnrod0592iSqfWh6MuTniecT8UGH8uXFOjldOBagefpNkW8etUxrWlf/8nYJrdA==|XHQdHry0TJBYqcZnNO3xuKQRsQEA51IC6yYk9HB7yWk=\"}";

typedef struct {
  GFile *file;
  gboolean fixture;
  char *schema;
  char *passphrase;
  gsize length;
} PreviewRequest;

typedef struct {
  GPtrArray *lines; /* Display metadata only; no passwords. */
  guint eligible, conflicts, skipped, extra;
  GPtrArray *rows; /* Only authenticated, exact synthetic fixtures may retain secrets. */
  gboolean synthetic_write_allowed;
  PaBwPreviewEntry *plan;
  gboolean *selected;
} PreviewResult;

typedef struct {
  GtkWidget *pick, *sample, *stage, *password, *run, *status, *file_label;
  char *staged_path;
  GtkWidget *list, *previous, *next, *page_label;
  GCancellable *cancel;
  GFile *file;
  gboolean fixture, busy, closed;
  PreviewResult *result;
  guint page;
  GtkWidget *match_ack, *extra_ack, *select_all, *import;
  EphyPasswordManager *manager;
  guint cursor, total, saved, failed;
  gboolean batch_match, batch_extra;
  gboolean batch_active, stop_requested, paused, pause_each;
  GtkWidget *pause, *stop, *resume;
} PreviewUi;

static void request_free (gpointer data)
{
  PreviewRequest *r = data;
  if (r->passphrase) explicit_bzero (r->passphrase, r->length);
  g_free (r->passphrase);
  g_free (r->schema);
  g_clear_object (&r->file);
  g_free (r);
}
static void result_free (gpointer data)
{
  PreviewResult *r = data;
  if (!r) return;
  g_ptr_array_unref (r->lines);
  g_clear_pointer (&r->rows, g_ptr_array_unref);
  free (r->plan);
  g_free (r->selected);
  g_free (r);
}
static void ui_free (gpointer data)
{
  PreviewUi *u = data;
  g_cancellable_cancel (u->cancel);
  g_clear_object (&u->cancel);
  g_clear_object (&u->file);
  result_free (u->result);
  if (u->staged_path) g_unlink (u->staged_path);
  g_free (u->staged_path);
  g_clear_object (&u->manager);
  g_free (u);
}
static const char *skip_reason (PaBwRowStatus status)
{
  switch (status) {
    case PA_BW_ROW_NOT_LOGIN: return _("Not a login");
    case PA_BW_ROW_MALFORMED: return _("Invalid or incomplete login");
    case PA_BW_ROW_SHARED_OR_DELETED: return _("Shared or deleted item");
    case PA_BW_ROW_MULTIPLE_URIS: return _("Multiple website addresses");
    case PA_BW_ROW_UNSUPPORTED_URI: return _("Unsupported website address");
    case PA_BW_ROW_MATCH_POLICY: return _("Unsupported matching rule");
    case PA_BW_ROW_REPROMPT: return _("Reprompt-protected item");
    default: return _("Unsupported item");
  }
}
/* Escape controls, bidi controls and non-ASCII bytes; bounded plain labels. */
static char *safe_display (const char *s)
{
  g_autofree char *shortened = g_strndup (s ? s : "", 160);
  return g_strescape (shortened, NULL);
}
static void preview_worker (GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
  PreviewRequest *r = data;
  g_autoptr(GInputStream) stream = NULL;
  g_autoptr(PaBwSnapshot) snapshot = NULL;
  g_autoptr(GPtrArray) rows = NULL;
  PaBwPreviewEntry *plan = NULL;
  PreviewResult *result;
  PaBwOpenResult opened;
  gboolean synthetic = r->fixture;
  (void)source;
  if (g_task_return_error_if_cancelled (task)) return;
  if (r->fixture) {
    stream = g_memory_input_stream_new_from_data (synthetic_envelope, sizeof synthetic_envelope - 1, NULL);
  } else {
    g_autofree char *path = r->file ? g_file_get_path (r->file) : NULL;
    struct stat st;
    int fd = path ? open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY) : -1;
    if (fd < 0 || fstat (fd, &st) != 0 || !S_ISREG (st.st_mode) || st.st_size < 1 || st.st_size > FILE_LIMIT) {
      if (fd >= 0) close (fd);
      g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "%s", _("Choose a readable local regular encrypted JSON file (maximum 24 MiB)."));
      return;
    }
    stream = g_unix_input_stream_new (fd, TRUE);
    /* Classify only the exact bytes which are then authenticated. Never
     * authorize writes using a filename, path, or a second read. */
    if (st.st_size == (off_t)(sizeof external_fixture - 1)) {
      g_autofree char *bytes = g_malloc (sizeof external_fixture);
      gsize got = 0;
      char extra_byte;
      if (!g_input_stream_read_all (stream, bytes, sizeof external_fixture - 1, &got, cancel, NULL) ||
          got != sizeof external_fixture - 1 ||
          g_input_stream_read (stream, &extra_byte, 1, cancel, NULL) != 0) {
        g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "%s", _("File changed or could not be read. Choose the file again."));
        return;
      }
      synthetic = memcmp (bytes, external_fixture, got) == 0;
      g_clear_object (&stream);
      stream = g_memory_input_stream_new_from_data (g_steal_pointer (&bytes), got, g_free);
    }
  }
  opened = pa_bw_open_stream (stream, (const guint8 *)r->passphrase, r->length, cancel, &rows);
  explicit_bzero (r->passphrase, r->length);
  if (g_task_return_error_if_cancelled (task)) return;
  if (opened != PA_BW_OPEN_OK || !rows) {
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "%s",
      opened == PA_BW_OPEN_AUTH ? _("Authentication failed: incorrect password or modified export.") : _("The encrypted export could not be opened. Check its format and supported encryption settings."));
    return;
  }
  /* Unrecognized external files remain preview-only. */
  for (guint i = 0; !synthetic && i < rows->len; i++) {
    PaBwRow *row = g_ptr_array_index (rows, i);
    if (row->password) {
      explicit_bzero (row->password, strlen (row->password));
      g_clear_pointer (&row->password, g_free);
    }
  }
  snapshot = pa_bw_snapshot_current (r->schema, cancel, NULL);
  if (snapshot) plan = pa_bw_preview_from_rows (rows, snapshot->logins, snapshot->count, true);
  if (!plan) {
    g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_FAILED, "%s", _("A complete credential metadata snapshot could not be obtained. No preview or import is allowed."));
    return;
  }
  result = g_new0 (PreviewResult, 1);
  result->lines = g_ptr_array_new_with_free_func (g_free);
  for (guint i = 0; i < rows->len; i++) {
    const PaBwRow *row = g_ptr_array_index (rows, i);
    const PaBwPreviewEntry *entry = &plan[i];
    if (!entry->candidate) {
      result->skipped++;
      g_ptr_array_add (result->lines, g_strdup_printf ("%u. %s", i+1, skip_reason (row->status)));
    } else {
      g_autofree char *origin = safe_display (row->origin);
      g_autofree char *username = safe_display (row->username);
      const char *status;
      if (entry->source_conflict || entry->existing_conflict) {
        result->conflicts++;
        status = entry->source_conflict && entry->existing_conflict ? _("Duplicate in export and storage") :
          entry->source_conflict ? _("Duplicate in export") : _("Already exists");
      } else {
        result->eligible++;
        status = synthetic ? _("Eligible for synthetic import; origin-only matching") : _("Eligible for future review; origin-only matching");
      }
      if (entry->extra_data) result->extra++;
      g_ptr_array_add (result->lines, g_strdup_printf ("%u. %s — %s\n%s%s", i+1, origin, username, status,
        entry->extra_data ? _("; additional vault data omitted") : ""));
    }
  }
  result->synthetic_write_allowed = synthetic;
  if (synthetic) {
    result->selected = g_new0 (gboolean, rows->len);
    result->rows = g_steal_pointer (&rows);
    result->plan = plan;
  } else free (plan);
  g_task_return_pointer (task, result, result_free);
}
static void update_controls (PreviewUi *u);
static gboolean row_eligible (PreviewResult *r, guint i)
{
  return r && r->synthetic_write_allowed && r->rows && i < r->rows->len &&
    pa_bw_preview_can_import (&r->plan[i], TRUE, TRUE, TRUE);
}
static void selection_changed (GtkCheckButton *button, gpointer data)
{
  PreviewUi *u = data;
  guint i = GPOINTER_TO_UINT (g_object_get_data (G_OBJECT (button), "pa-row-index"));
  if (u->closed || u->busy || !row_eligible (u->result, i)) return;
  u->result->selected[i] = gtk_check_button_get_active (button);
  update_controls (u);
}
static void ack_changed (GtkCheckButton *button, gpointer data)
{
  PreviewUi *u = data;
  (void)button;
  if (!u->closed) update_controls (u);
}
static void refresh_page (PreviewUi *u)
{
  GtkWidget *child;
  guint n = u->result ? u->result->lines->len : 0;
  guint first = u->page * PAGE_SIZE;
  guint end = MIN (first + PAGE_SIZE, n);
  g_autofree char *position = NULL;

  while ((child = gtk_widget_get_first_child (u->list))) gtk_box_remove (GTK_BOX (u->list), child);
  for (guint i = first; i < end; i++) {
    GtkWidget *label = gtk_label_new (g_ptr_array_index (u->result->lines, i));
    if (row_eligible (u->result, i)) {
      GtkWidget *check = gtk_check_button_new_with_label (_("Select this synthetic login"));
      gtk_check_button_set_active (GTK_CHECK_BUTTON (check), u->result->selected[i]);
      gtk_widget_set_sensitive (check, !u->busy);
      g_object_set_data (G_OBJECT (check), "pa-row-index", GUINT_TO_POINTER (i));
      g_signal_connect (check, "toggled", G_CALLBACK (selection_changed), u);
      gtk_box_append (GTK_BOX (u->list), check);
    }
    gtk_label_set_xalign (GTK_LABEL (label), 0.0);
    gtk_label_set_wrap (GTK_LABEL (label), TRUE);
    gtk_label_set_wrap_mode (GTK_LABEL (label), PANGO_WRAP_WORD_CHAR);
    gtk_box_append (GTK_BOX (u->list), label);
    gtk_box_append (GTK_BOX (u->list), gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
  }
  position = n ? g_strdup_printf ("%u–%u / %u", first+1, end, n) : g_strdup ("0 / 0");
  gtk_label_set_text (GTK_LABEL (u->page_label), position);
  gtk_widget_set_sensitive (u->previous, !u->busy && u->page > 0);
  gtk_widget_set_sensitive (u->next, !u->busy && end < n);
}
static void update_controls (PreviewUi *u)
{
  gboolean available = !u->busy && u->result && u->result->synthetic_write_allowed && u->result->rows && u->result->eligible;
  gboolean match = gtk_check_button_get_active (GTK_CHECK_BUTTON (u->match_ack));
  gboolean extra = gtk_check_button_get_active (GTK_CHECK_BUTTON (u->extra_ack));
  gboolean any = FALSE, all_allowed = TRUE;
  if (available) {
    for (guint i = 0; i < u->result->rows->len; i++) {
      if (!u->result->selected[i]) continue;
      any = TRUE;
      if (!pa_bw_preview_can_import (&u->result->plan[i], TRUE, match, extra)) all_allowed = FALSE;
    }
  }
  gtk_widget_set_sensitive (u->select_all, available);
  gtk_widget_set_sensitive (u->match_ack, available);
  gtk_widget_set_sensitive (u->extra_ack, available && u->result->extra);
  gtk_widget_set_sensitive (u->import, available && any && all_allowed);
  gtk_widget_set_sensitive (u->pick, !u->busy);
  gtk_widget_set_sensitive (u->sample, !u->busy);
  gtk_widget_set_sensitive (u->stage, !u->busy);
  gtk_widget_set_sensitive (u->password, !u->busy);
  gtk_widget_set_sensitive (u->run, !u->busy && (u->file || u->fixture));
  gtk_widget_set_sensitive (u->pause, available);
  gtk_widget_set_sensitive (u->stop, u->batch_active && !u->stop_requested);
  gtk_widget_set_sensitive (u->resume, u->batch_active && u->paused && !u->stop_requested);
}
static void clear_preview (PreviewUi *u)
{
  g_clear_pointer (&u->result, result_free);
  gtk_check_button_set_active (GTK_CHECK_BUTTON (u->match_ack), FALSE);
  gtk_check_button_set_active (GTK_CHECK_BUTTON (u->extra_ack), FALSE);
  u->page = 0;
  refresh_page (u);
}
static void preview_done (GObject *source, GAsyncResult *res, gpointer data)
{
  PreviewUi *u = g_object_get_data (source, "pa-bitwarden-preview-ui");
  g_autoptr(GError) error = NULL;
  PreviewResult *result = g_task_propagate_pointer (G_TASK (res), &error);
  (void)data;
  if (u->closed) { result_free (result); return; }
  u->busy = FALSE;
  clear_preview (u);
  u->result = result;
  if (result) {
    g_autofree char *summary = g_strdup_printf (_("%u eligible · %u conflicts · %u skipped · %u additional-data warnings. Nothing saved yet."),
      result->eligible, result->conflicts, result->skipped, result->extra);
    gtk_label_set_text (GTK_LABEL (u->status), summary);
  } else gtk_label_set_text (GTK_LABEL (u->status), error ? error->message : _("Preview failed."));
  refresh_page (u);
  update_controls (u);
}
static void run_preview (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  const char *passphrase = gtk_editable_get_text (GTK_EDITABLE (u->password));
  const SecretSchema *schema = ephy_password_manager_get_password_schema ();
  PreviewRequest *r;
  GTask *task;
  (void)button;
  if (u->closed || u->busy || (!u->file && !u->fixture)) return;
  if (!*passphrase || strlen (passphrase) > 4096) {
    gtk_label_set_text (GTK_LABEL (u->status), _("Enter the export password (1–4096 bytes)."));
    return;
  }
  /* The lab may never inspect another browser's namespace. */
  if (!schema || g_strcmp0 (schema->name, SECURITY_ID ".FormPassword") != 0) {
    gtk_label_set_text (GTK_LABEL (u->status), _("Security Lab credential namespace unavailable."));
    return;
  }
  r = g_new0 (PreviewRequest, 1);
  r->file = u->file ? g_object_ref (u->file) : NULL;
  r->fixture = u->fixture;
  r->schema = g_strdup (schema->name);
  r->passphrase = g_strdup (passphrase);
  r->length = strlen (passphrase);
  gtk_editable_set_text (GTK_EDITABLE (u->password), "");
  u->busy = TRUE;
  clear_preview (u);
  gtk_label_set_text (GTK_LABEL (u->status), _("Authenticating export and reading credential metadata…"));
  update_controls (u);
  task = g_task_new (dialog, u->cancel, preview_done, NULL);
  g_task_set_task_data (task, r, request_free);
  g_task_run_in_thread (task, preview_worker);
  g_object_unref (task);
}
static void file_selected (GObject *source, GAsyncResult *res, gpointer data)
{
  AdwDialog *dialog = data;
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  g_autoptr(GFile) file = gtk_file_dialog_open_finish (GTK_FILE_DIALOG (source), res, NULL);
  if (!u->closed) {
    u->busy = FALSE;
    if (file) {
      clear_preview (u);
      g_clear_object (&u->file);
      u->fixture = FALSE;
      gtk_editable_set_text (GTK_EDITABLE (u->password), "");
      if (g_file_is_native (file)) {
        g_autofree char *name = g_file_get_basename (file);
        g_autofree char *safe = safe_display (name);
        u->file = g_object_ref (file);
        gtk_label_set_text (GTK_LABEL (u->file_label), safe);
        gtk_label_set_text (GTK_LABEL (u->status), _("Enter the export password, then preview."));
      } else {
        gtk_label_set_text (GTK_LABEL (u->file_label), _("No file selected"));
        gtk_label_set_text (GTK_LABEL (u->status), _("Only local files are accepted."));
      }
    }
    update_controls (u);
    refresh_page (u);
  }
  g_object_unref (dialog);
}
static void pick_file (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  GtkRoot *root = gtk_widget_get_root (GTK_WIDGET (button));
  GtkFileDialog *chooser;
  if (u->closed || u->busy || !GTK_IS_WINDOW (root)) return;
  u->busy = TRUE;
  update_controls (u);
  refresh_page (u);
  chooser = gtk_file_dialog_new ();
  gtk_file_dialog_set_title (chooser, _("Choose password-protected Bitwarden JSON"));
  if (u->staged_path) {
    g_autoptr(GFile) initial = g_file_new_for_path (u->staged_path);
    gtk_file_dialog_set_initial_file (chooser, initial);
  }
  gtk_file_dialog_open (chooser, GTK_WINDOW (root), u->cancel, file_selected, g_object_ref (dialog));
  g_object_unref (chooser);
}
static void use_fixture (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  (void)button;
  if (u->closed || u->busy) return;
  clear_preview (u);
  g_clear_object (&u->file);
  u->fixture = TRUE;
  gtk_editable_set_text (GTK_EDITABLE (u->password), "");
  gtk_label_set_text (GTK_LABEL (u->file_label), _("Built-in synthetic encrypted fixture"));
  gtk_label_set_text (GTK_LABEL (u->status), _("Test password: fixture-export-passphrase"));
  update_controls (u);
}
/* Create a synthetic encrypted file in the lab's temporary filesystem.
 * The existing external file reader must open and authenticate its bytes. */
static void stage_external_fixture (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  g_autofree char *path = NULL;
  g_autoptr(GOutputStream) output = NULL;
  gsize written = 0;
  int fd;
  (void)button;
  if (u->closed || u->busy) return;
  fd = g_file_open_tmp ("pa-bitwarden-p4f-XXXXXX", &path, NULL);
  if (fd < 0) {
    gtk_label_set_text (GTK_LABEL (u->status), _("Could not create the synthetic test file."));
    return;
  }
  output = g_unix_output_stream_new (fd, TRUE);
  if (!g_output_stream_write_all (output, external_fixture, sizeof external_fixture - 1, &written, NULL, NULL) ||
      written != sizeof external_fixture - 1 || !g_output_stream_close (output, NULL, NULL)) {
    g_unlink (path);
    gtk_label_set_text (GTK_LABEL (u->status), _("Could not finish the synthetic test file."));
    return;
  }
  clear_preview (u);
  g_clear_object (&u->file);
  if (u->staged_path) g_unlink (u->staged_path);
  g_free (u->staged_path);
  u->staged_path = g_steal_pointer (&path);
  u->file = g_file_new_for_path (u->staged_path);
  u->fixture = FALSE;
  gtk_editable_set_text (GTK_EDITABLE (u->password), "");
  gtk_label_set_text (GTK_LABEL (u->file_label), _("External synthetic test file staged"));
  gtk_label_set_text (GTK_LABEL (u->status), _("Use fixture-export-passphrase. Choose encrypted JSON to test the file picker, or preview the staged file directly."));
  update_controls (u);
}
static void page_previous (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  (void)button;
  if (!u->busy && u->page) { u->page--; refresh_page (u); }
}
static void page_next (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  (void)button;
  if (!u->busy && u->result && (u->page+1)*PAGE_SIZE < u->result->lines->len) { u->page++; refresh_page (u); }
}
static void select_all_clicked (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  (void)button;
  if (u->closed || u->busy || !u->result || !u->result->rows) return;
  for (guint i = 0; i < u->result->rows->len; i++)
    u->result->selected[i] = row_eligible (u->result, i);
  refresh_page (u);
  update_controls (u);
}
static void finish_batch (AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  guint not_attempted = u->total - u->saved - u->failed;
  guint first_unattempted = u->cursor + (u->failed ? 1 : 0);
  g_autofree char *summary = g_strdup_printf (_("%s Saved (acknowledged): %u · Failed or unconfirmed: %u · Selected but not attempted: %u. Reopen Logins to inspect storage; preview again before retrying."),
    u->failed ? _("Stopped on failure.") : u->stop_requested && not_attempted ? _("Stopped by user.") : _("Batch finished."),
    u->saved, u->failed, not_attempted);
  for (guint i = first_unattempted; i < u->result->rows->len; i++) {
    if (u->result->selected[i]) {
      char *line = g_ptr_array_index (u->result->lines, i);
      g_ptr_array_index (u->result->lines, i) = g_strdup_printf ("%s\n%s", line, _("Not attempted — no storage request made"));
      g_free (line);
    }
  }
  g_clear_pointer (&u->result->rows, g_ptr_array_unref);
  u->batch_active = u->paused = FALSE;
  u->busy = FALSE;
  gtk_label_set_text (GTK_LABEL (u->status), summary);
  refresh_page (u);
  update_controls (u);
  adw_dialog_set_can_close (dialog, TRUE);
}
static void dispatch_next (AdwDialog *dialog);
static void imported (GObject *source, GAsyncResult *res, gpointer data)
{
  g_autoptr(AdwDialog) dialog = data;
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  g_autoptr(GError) error = NULL;
  gboolean saved = pa_bw_write_one_finish (EPHY_PASSWORD_MANAGER (source), res, &error);
  char *old_line;
  if (u->closed) return;
  old_line = g_ptr_array_index (u->result->lines, u->cursor);
  g_ptr_array_index (u->result->lines, u->cursor) = g_strdup_printf ("%s\n%s", old_line,
    saved ? _("Saved — storage acknowledged") :
    g_error_matches (error, G_IO_ERROR, G_IO_ERROR_EXISTS) ? _("Blocked — credential now exists") : _("Failed or unconfirmed — inspect storage before retrying"));
  g_free (old_line);
  if (!saved) {
    u->failed++;
    finish_batch (dialog); /* Never automatically retry or continue after failure. */
    return;
  }
  u->saved++;
  u->cursor++;
  if (u->stop_requested || u->saved == u->total) {
    finish_batch (dialog);
  } else if (u->pause_each) {
    u->paused = TRUE;
    gtk_label_set_text (GTK_LABEL (u->status), _("Paused after acknowledged save. Continue or stop; no next write has started."));
    refresh_page (u);
    update_controls (u);
  } else {
    dispatch_next (dialog);
  }
}
static void dispatch_next (AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  if (u->stop_requested) { finish_batch (dialog); return; }
  while (u->cursor < u->result->rows->len && !u->result->selected[u->cursor]) u->cursor++;
  if (u->cursor >= u->result->rows->len) { finish_batch (dialog); return; }
  pa_bw_write_one_async (u->manager, u->result->rows, &u->result->plan[u->cursor], TRUE,
                         u->batch_match, u->batch_extra, u->cancel, imported, g_object_ref (dialog));
}
static void stop_batch_clicked (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  (void)button;
  if (u->closed || !u->batch_active || u->stop_requested) return;
  u->stop_requested = TRUE;
  if (u->paused) {
    finish_batch (dialog);
  } else {
    gtk_label_set_text (GTK_LABEL (u->status), _("Stop requested. Waiting for the current credential result; no further writes will be started."));
    update_controls (u);
  }
}
static void resume_batch_clicked (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  (void)button;
  if (u->closed || !u->batch_active || !u->paused || u->stop_requested) return;
  u->paused = FALSE;
  gtk_label_set_text (GTK_LABEL (u->status), _("Importing; awaiting storage acknowledgment."));
  update_controls (u);
  dispatch_next (dialog);
}
static void import_clicked (GtkButton *button, AdwDialog *dialog)
{
  PreviewUi *u = g_object_get_data (G_OBJECT (dialog), "pa-bitwarden-preview-ui");
  guint total = 0;
  gboolean match = gtk_check_button_get_active (GTK_CHECK_BUTTON (u->match_ack));
  gboolean extra = gtk_check_button_get_active (GTK_CHECK_BUTTON (u->extra_ack));
  (void)button;
  if (u->closed || u->busy || !u->manager || !u->result || !u->result->synthetic_write_allowed || !u->result->rows) return;
  for (guint i = 0; i < u->result->rows->len; i++) {
    if (!u->result->selected[i]) continue;
    if (!pa_bw_preview_can_import (&u->result->plan[i], TRUE, match, extra)) return;
    total++;
  }
  if (!total) return;
  u->total = total;
  u->cursor = u->saved = u->failed = 0;
  u->batch_match = match;
  u->batch_extra = extra;
  u->pause_each = gtk_check_button_get_active (GTK_CHECK_BUTTON (u->pause));
  u->batch_active = TRUE;
  u->stop_requested = u->paused = FALSE;
  u->busy = TRUE;
  adw_dialog_set_can_close (dialog, FALSE);
  gtk_label_set_text (GTK_LABEL (u->status), _("Importing selected synthetic logins; awaiting storage acknowledgment. Keep this browser open."));
  update_controls (u);
  refresh_page (u);
  dispatch_next (dialog);
}
static void dialog_closed (AdwDialog *dialog, gpointer data)
{
  PreviewUi *u = data;
  (void)dialog;
  u->closed = TRUE;
  g_cancellable_cancel (u->cancel);
  gtk_editable_set_text (GTK_EDITABLE (u->password), "");
  clear_preview (u);
  g_clear_object (&u->file);
  if (u->staged_path) g_unlink (u->staged_path);
  g_clear_pointer (&u->staged_path, g_free);
}
static GtkWidget *append_label (GtkWidget *box, const char *text)
{
  GtkWidget *label = gtk_label_new (text);
  gtk_label_set_wrap (GTK_LABEL (label), TRUE);
  gtk_label_set_xalign (GTK_LABEL (label), 0);
  gtk_box_append (GTK_BOX (box), label);
  return label;
}
static GtkWidget *append_button (GtkWidget *box, const char *label, GCallback callback, AdwDialog *dialog)
{
  GtkWidget *button = gtk_button_new_with_label (label);
  gtk_box_append (GTK_BOX (box), button);
  g_signal_connect (button, "clicked", callback, dialog);
  return button;
}
static void open_preview (GtkButton *button, gpointer data)
{
  GtkRoot *root = gtk_widget_get_root (GTK_WIDGET (button));
  AdwDialog *dialog;
  GtkWidget *toolbar, *header, *scroll, *body, *pages;
  PreviewUi *u;
  EphyPasswordManager *manager = data;
  if (!GTK_IS_WINDOW (root) || !EPHY_IS_PASSWORD_MANAGER (manager)) return;
  dialog = ADW_DIALOG (adw_dialog_new ());
  adw_dialog_set_title (dialog, _("Bitwarden migration preview"));
  adw_dialog_set_content_width (dialog, 560);
  adw_dialog_set_content_height (dialog, 620);
  u = g_new0 (PreviewUi, 1);
  u->cancel = g_cancellable_new ();
  u->manager = g_object_ref (manager);
  g_object_set_data_full (G_OBJECT (dialog), "pa-bitwarden-preview-ui", u, ui_free);
  toolbar = adw_toolbar_view_new ();
  header = adw_header_bar_new ();
  adw_toolbar_view_add_top_bar (ADW_TOOLBAR_VIEW (toolbar), header);
  scroll = gtk_scrolled_window_new ();
  gtk_scrolled_window_set_policy (GTK_SCROLLED_WINDOW (scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
  body = gtk_box_new (GTK_ORIENTATION_VERTICAL, 10);
  gtk_widget_set_margin_start (body, 16); gtk_widget_set_margin_end (body, 16);
  gtk_widget_set_margin_top (body, 16); gtk_widget_set_margin_bottom (body, 16);
  append_label (body, _("Security Lab · only verified synthetic fixtures permit writes. Other external files remain preview-only."));
  u->pick = append_button (body, _("Choose encrypted JSON…"), G_CALLBACK (pick_file), dialog);
  u->sample = append_button (body, _("Use synthetic fixture"), G_CALLBACK (use_fixture), dialog);
  u->stage = append_button (body, _("Stage external synthetic test file"), G_CALLBACK (stage_external_fixture), dialog);
  u->file_label = append_label (body, _("No file selected"));
  u->password = gtk_password_entry_new ();
  gtk_password_entry_set_show_peek_icon (GTK_PASSWORD_ENTRY (u->password), FALSE);
  g_object_set (u->password, "placeholder-text", _("Export password"), NULL);
  gtk_box_append (GTK_BOX (body), u->password);
  u->run = append_button (body, _("Authenticate and preview"), G_CALLBACK (run_preview), dialog);
  gtk_widget_add_css_class (u->run, "suggested-action");
  u->status = append_label (body, _("Select a synthetic test file or the built-in fixture."));
  pages = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
  gtk_box_append (GTK_BOX (body), pages);
  u->previous = append_button (pages, _("Previous"), G_CALLBACK (page_previous), dialog);
  u->page_label = append_label (pages, "0 / 0");
  u->next = append_button (pages, _("Next"), G_CALLBACK (page_next), dialog);
  u->list = gtk_box_new (GTK_ORIENTATION_VERTICAL, 8);
  gtk_box_append (GTK_BOX (body), u->list);
  u->select_all = append_button (body, _("Select all eligible synthetic logins"), G_CALLBACK (select_all_clicked), dialog);
  u->match_ack = gtk_check_button_new_with_label (_("I accept origin-only matching"));
  u->extra_ack = gtk_check_button_new_with_label (_("I accept omission of additional vault data"));
  gtk_box_append (GTK_BOX (body), u->match_ack);
  gtk_box_append (GTK_BOX (body), u->extra_ack);
  u->pause = gtk_check_button_new_with_label (_("Lab test: pause after each acknowledged save"));
  gtk_box_append (GTK_BOX (body), u->pause);
  u->import = append_button (body, _("Import selected synthetic logins"), G_CALLBACK (import_clicked), dialog);
  u->resume = append_button (body, _("Continue batch"), G_CALLBACK (resume_batch_clicked), dialog);
  u->stop = append_button (body, _("Stop batch after current result"), G_CALLBACK (stop_batch_clicked), dialog);
  g_signal_connect (u->match_ack, "toggled", G_CALLBACK (ack_changed), u);
  g_signal_connect (u->extra_ack, "toggled", G_CALLBACK (ack_changed), u);
  gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (scroll), body);
  adw_toolbar_view_set_content (ADW_TOOLBAR_VIEW (toolbar), scroll);
  adw_dialog_set_child (dialog, toolbar);
  g_signal_connect (dialog, "closed", G_CALLBACK (dialog_closed), u);
  update_controls (u);
  refresh_page (u);
  adw_dialog_present (dialog, GTK_WIDGET (root));
}
void pa_bw_install_preview_button (GtkWidget *body, EphyPasswordManager *manager)
{
  GApplication *app = g_application_get_default ();
  GtkWidget *button;
  if (!app || g_strcmp0 (g_application_get_application_id (app), SECURITY_ID) != 0) return;
  button = gtk_button_new_with_label (_("Bitwarden encrypted migration preview…"));
  gtk_widget_add_css_class (button, "pa-bitwarden-preview");
  gtk_box_append (GTK_BOX (body), button);
  g_object_set_data_full (G_OBJECT (button), "pa-bitwarden-manager", g_object_ref (manager), g_object_unref);
  g_signal_connect (button, "clicked", G_CALLBACK (open_preview), manager);
}
