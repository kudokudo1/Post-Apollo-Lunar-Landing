/* -*- Mode: C; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/*
 *  Copyright © 2025 Jan-Michael Brummer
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

#include "ephy-passwords-view.h"
#include "pa-bitwarden-ui.h"

#include "ephy-shell.h"

#include "preferences/ephy-data-view.h"

struct _EphyPasswordsView {
  AdwDialog parent_instance;

  GtkWidget *remember_switch;

  EphyPasswordManager *manager;
  EphyDataView *data_view;
  GList *records;
  GtkWidget *toast_overlay;
  GtkWidget *listbox;
  GtkWidget *confirmation_dialog;
  GtkWidget *workspace_stack;
  GtkWidget *listing_status;

  GActionGroup *action_group;
  GCancellable *cancellable;
  GMenu *options_menu;
};

G_DEFINE_FINAL_TYPE (EphyPasswordsView, ephy_passwords_view, ADW_TYPE_DIALOG)

static void populate_model (EphyPasswordsView *passwords_view);

static void
on_search_text_changed (EphyPasswordsView *passwords_view)
{
  ephy_data_view_set_has_search_results (EPHY_DATA_VIEW (passwords_view->data_view), FALSE);
  gtk_list_box_invalidate_filter (GTK_LIST_BOX (passwords_view->listbox));
}

static void
forget_operation_finished_cb (GObject      *source_object,
                              GAsyncResult *result,
                              gpointer      user_data)
{
  EphyPasswordsView *passwords_view = user_data;
  g_autoptr (GError) error = NULL;

  if (!ephy_password_manager_forget_finish (EPHY_PASSWORD_MANAGER (source_object), result, &error)) {
    if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
      return;
    adw_toast_overlay_add_toast (ephy_data_view_get_toast_overlay (passwords_view->data_view),
                               adw_toast_new (_("Password removal was not confirmed. Try again.")));
    /* A busy or refused removal must restore the list, not leave the spinner. */
  }

  /* Repopulate the list */
  ephy_data_view_set_has_data (EPHY_DATA_VIEW (passwords_view->data_view), FALSE);
  populate_model (passwords_view);
}

static void
forget_clicked (GtkWidget *button,
                gpointer   user_data)
{
  EphyPasswordRecord *record = EPHY_PASSWORD_RECORD (user_data);
  EphyPasswordsView *passwords_view = g_object_get_data (G_OBJECT (record), "passwords-view");

  ephy_password_manager_forget (passwords_view->manager,
                                ephy_password_record_get_id (record),
                                passwords_view->cancellable,
                                forget_operation_finished_cb,
                                passwords_view);

  /* Clear internal state */
  gtk_list_box_remove_all (GTK_LIST_BOX (passwords_view->listbox));
  g_clear_list (&passwords_view->records, g_object_unref);

  /* Present loading spinner while waiting for the async forget op to finish */
  ephy_data_view_set_is_loading (EPHY_DATA_VIEW (passwords_view->data_view), TRUE);
}


/* PA P5a shared password clipboard expiry. */
typedef struct {
  GdkClipboard *clipboard;
  GWeakRef provider;
} PaClipboardExpiry;

static void
pa_clipboard_expiry_free (gpointer data)
{
  PaClipboardExpiry *expiry = data;

  g_weak_ref_clear (&expiry->provider);
  g_object_unref (expiry->clipboard);
  g_free (expiry);
}

static gboolean
pa_clipboard_expire (gpointer data)
{
  PaClipboardExpiry *expiry = data;
  GObject *provider = g_weak_ref_get (&expiry->provider);

  /* Compare provider identity, never read back arbitrary clipboard text. */
  if (provider && gdk_clipboard_is_local (expiry->clipboard) &&
      gdk_clipboard_get_content (expiry->clipboard) == GDK_CONTENT_PROVIDER (provider))
    gdk_clipboard_set_content (expiry->clipboard, NULL);
  g_clear_object (&provider);
  return G_SOURCE_REMOVE;
}

static gboolean
pa_copy_password_with_expiry (GtkWidget *widget,
                              const char *password)
{
  GdkClipboard *clipboard;
  GdkContentProvider *provider;
  PaClipboardExpiry *expiry;

  if (!password || !*password)
    return FALSE;
  clipboard = gtk_widget_get_clipboard (widget);
  provider = gdk_content_provider_new_typed (G_TYPE_STRING, password);
  if (!gdk_clipboard_set_content (clipboard, provider)) {
    g_object_unref (provider);
    return FALSE;
  }
  expiry = g_new0 (PaClipboardExpiry, 1);
  expiry->clipboard = g_object_ref (clipboard);
  g_weak_ref_init (&expiry->provider, G_OBJECT (provider));
  g_timeout_add_full (G_PRIORITY_DEFAULT, 30000, pa_clipboard_expire, expiry, pa_clipboard_expiry_free);
  g_object_unref (provider);
  return TRUE;
}

static void
copy_password_clicked (GtkWidget *button,
                       gpointer   user_data)
{
  const char *password = user_data;
  GtkWidget *ancestor = gtk_widget_get_ancestor (button, EPHY_TYPE_PASSWORDS_VIEW);
  EphyPasswordsView *self;
  AdwToastOverlay *toast_overlay;
  AdwToast *toast;

  if (!ancestor)
    return;
  self = EPHY_PASSWORDS_VIEW (ancestor);
  toast_overlay = ephy_data_view_get_toast_overlay (self->data_view);
  if (pa_copy_password_with_expiry (button, password))
    toast = adw_toast_new (_("Password copied. Clipboard clear attempted after 30 seconds; history may retain it."));
  else
    toast = adw_toast_new (_("Password copy failed."));
  adw_toast_overlay_add_toast (toast_overlay, toast);
}

static void
copy_username_clicked (GtkWidget *button,
                       gpointer   user_data)
{
  const char *username = user_data;

  if (username)
    gdk_clipboard_set_text (gtk_widget_get_clipboard (GTK_WIDGET (button)), username);
}

static void
ephy_passwords_view_class_init (EphyPasswordsViewClass *klass)
{
  GtkWidgetClass *widget_class = GTK_WIDGET_CLASS (klass);

  gtk_widget_class_set_template_from_resource (widget_class,
                                               "/org/gnome/epiphany/gtk/passwords-view.ui");

  gtk_widget_class_bind_template_child (widget_class, EphyPasswordsView, listbox);
  gtk_widget_class_bind_template_child (widget_class, EphyPasswordsView, data_view);
  gtk_widget_class_bind_template_child (widget_class, EphyPasswordsView, options_menu);
  gtk_widget_class_bind_template_callback (widget_class, on_search_text_changed);
}

static void populate_model_cb (GList **records, gpointer user_data);

static void
pa_bulk_reload_cb (GList **records, gpointer user_data)
{
  g_autoptr (EphyPasswordsView) self = user_data;
  guint count = g_list_length (*records);
  populate_model_cb (records, self);
  gtk_label_set_text (GTK_LABEL (self->listing_status), count ? "" :
                      _("No records returned. Storage errors may also produce an empty result."));
  gtk_widget_set_visible (self->listing_status, count == 0);
  gtk_widget_set_sensitive (adw_dialog_get_child (ADW_DIALOG (self)), TRUE);
  g_print ("PA-LOGINS: presentation=list data_visible=%d workspace_sensitive=%d\n",
           gtk_widget_get_visible (GTK_WIDGET (self->data_view)),
           gtk_widget_get_sensitive (adw_dialog_get_child (ADW_DIALOG (self))));
}

static void
pa_bulk_finished_cb (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (EphyPasswordsView) self = user_data;
  g_autoptr (GError) error = NULL;
  gboolean ok = ephy_password_manager_forget_all_finish (EPHY_PASSWORD_MANAGER (source), result, &error);
  if (!ok)
    adw_toast_overlay_add_toast (ephy_data_view_get_toast_overlay (self->data_view),
                                 adw_toast_new (_("Not all password removals were confirmed. Check Logins before retrying.")));
  gtk_list_box_remove_all (GTK_LIST_BOX (self->listbox));
  g_clear_list (&self->records, g_object_unref);
  ephy_data_view_set_has_data (EPHY_DATA_VIEW (self->data_view), FALSE);
  populate_model (self);
}

static void
confirmation_dialog_response_cb (EphyPasswordsView *self)
{
  if (ephy_data_view_get_is_loading (self->data_view))
    return;
  gtk_widget_set_sensitive (adw_dialog_get_child (ADW_DIALOG (self)), FALSE);
  ephy_data_view_set_is_loading (EPHY_DATA_VIEW (self->data_view), TRUE);
  ephy_password_manager_forget_all (self->manager, self->cancellable,
                                    pa_bulk_finished_cb, g_object_ref (self));
}

static GtkWidget *
confirmation_dialog_construct (EphyPasswordsView *self)
{
  AdwDialog *dialog;

  dialog = adw_alert_dialog_new (_("Delete All Passwords?"),
                                 _("This will clear all locally stored passwords, and can not be undone."));

  adw_alert_dialog_add_responses (ADW_ALERT_DIALOG (dialog),
                                  "cancel", _("_Cancel"),
                                  "delete", _("_Delete"),
                                  NULL);
  adw_alert_dialog_set_response_appearance (ADW_ALERT_DIALOG (dialog),
                                            "delete",
                                            ADW_RESPONSE_DESTRUCTIVE);

  g_signal_connect_swapped (dialog, "response::delete",
                            G_CALLBACK (confirmation_dialog_response_cb),
                            self);

  return GTK_WIDGET (dialog);
}

static void
forget_all (GSimpleAction *action,
            GVariant      *parameter,
            gpointer       user_data)
{
  EphyPasswordsView *self = EPHY_PASSWORDS_VIEW (user_data);

  if (!self->confirmation_dialog) {
    GtkWidget **confirmation_dialog;

    self->confirmation_dialog = confirmation_dialog_construct (self);
    confirmation_dialog = &self->confirmation_dialog;
    g_object_add_weak_pointer (G_OBJECT (self->confirmation_dialog),
                               (gpointer *)confirmation_dialog);
  }

  adw_dialog_present (ADW_DIALOG (self->confirmation_dialog), GTK_WIDGET (gtk_widget_get_root (GTK_WIDGET (self))));
}

static void
pa_edit_finished_cb (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (EphyPasswordsView) self = user_data;
  g_autoptr (GError) error = NULL;
  gboolean username_edit = g_async_result_is_tagged (result, pa_password_manager_rekey_async);
  gboolean ok = username_edit ?
    pa_password_manager_rekey_finish (EPHY_PASSWORD_MANAGER (source), result, &error) :
    pa_password_manager_update_finish (EPHY_PASSWORD_MANAGER (source), result, &error);

  g_print ("PA-LOGINS: edit=%s acknowledged=%d error_domain=%s error_code=%d\n",
           username_edit ? "username" : "password", ok,
           error ? g_quark_to_string (error->domain) : "none", error ? error->code : 0);
  if (!ok)
    adw_toast_overlay_add_toast (ephy_data_view_get_toast_overlay (self->data_view),
                                 adw_toast_new (_("Login edit was not confirmed. Check Logins before retrying.")));
  else if (username_edit)
    adw_toast_overlay_add_toast (ephy_data_view_get_toast_overlay (self->data_view),
                                 adw_toast_new (_("Username saved.")));
  gtk_list_box_remove_all (GTK_LIST_BOX (self->listbox));
  g_clear_list (&self->records, g_object_unref);
  ephy_data_view_set_has_data (EPHY_DATA_VIEW (self->data_view), FALSE);
  /* Do not display a partially staged replacement if the edit failed. */
  populate_model (self);
}

static void
pa_apply_edit (AdwEntryRow *row, EphyPasswordsView *self, gboolean username_edit)
{
  GtkWidget *expander_row = gtk_widget_get_ancestor (GTK_WIDGET (row), ADW_TYPE_EXPANDER_ROW);
  EphyPasswordRecord *record = g_object_get_data (G_OBJECT (expander_row), "record");

  if (ephy_data_view_get_is_loading (self->data_view))
    return;
  gtk_widget_set_sensitive (adw_dialog_get_child (ADW_DIALOG (self)), FALSE);
  ephy_data_view_set_is_loading (EPHY_DATA_VIEW (self->data_view), TRUE);
  if (username_edit) {
    g_autoptr (EphyPasswordRecord) replacement = ephy_password_record_copy (record);
    ephy_password_record_set_username (replacement, gtk_editable_get_text (GTK_EDITABLE (row)));
    pa_password_manager_rekey_async (self->manager, record, replacement,
                                     pa_edit_finished_cb, g_object_ref (self));
    return;
  }
  pa_password_manager_update (self->manager, ephy_password_record_get_id (record),
                              ephy_password_record_get_origin (record),
                              ephy_password_record_get_target_origin (record),
                              ephy_password_record_get_username (record),
                              ephy_password_record_get_username (record),
                              gtk_editable_get_text (GTK_EDITABLE (row)),
                              ephy_password_record_get_username_field (record),
                              ephy_password_record_get_password_field (record),
                              pa_edit_finished_cb, g_object_ref (self));
}

static void
on_username_apply (AdwEntryRow *row, gpointer user_data)
{
  pa_apply_edit (row, user_data, TRUE);
}

static void
on_password_apply (AdwEntryRow *row, gpointer user_data)
{
  pa_apply_edit (row, user_data, FALSE);
}

static void
populate_model_cb (GList    **records,
                   gpointer   user_data)
{
  EphyPasswordsView *passwords_view = EPHY_PASSWORDS_VIEW (user_data);
  guint displayed = 0;

  ephy_data_view_set_is_loading (EPHY_DATA_VIEW (passwords_view->data_view), FALSE);

  for (GList *l = *records; l && l->data; l = l->next) {
    EphyPasswordRecord *record = EPHY_PASSWORD_RECORD (l->data);
    GtkWidget *row;
    GtkWidget *sub_row;
    GtkWidget *button;
    const char *text;
    const char *username;

    row = adw_expander_row_new ();
    g_object_set_data (G_OBJECT (row), "record", record);
    adw_preferences_row_set_use_markup (ADW_PREFERENCES_ROW (row), FALSE);
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (row), ephy_password_record_get_origin (record));
    username = ephy_password_record_get_username (record);
    if (username)
      adw_expander_row_set_subtitle (ADW_EXPANDER_ROW (row), username);
    adw_expander_row_set_show_enable_switch (ADW_EXPANDER_ROW (row), FALSE);

    button = gtk_button_new_from_icon_name ("edit-copy-symbolic");
    gtk_widget_set_valign (button, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text (button, _("Copy password"));
    gtk_widget_add_css_class (button, "flat");
    adw_expander_row_add_suffix (ADW_EXPANDER_ROW (row), button);
    g_signal_connect (button, "clicked", G_CALLBACK (copy_password_clicked), (void *)(ephy_password_record_get_password (record)));

    /* Username */
    sub_row = adw_entry_row_new ();
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (sub_row), _("Username"));
    adw_entry_row_set_show_apply_button (ADW_ENTRY_ROW (sub_row), TRUE);
    g_signal_connect (sub_row, "apply", G_CALLBACK (on_username_apply), passwords_view);
    adw_expander_row_add_row (ADW_EXPANDER_ROW (row), sub_row);

    text = ephy_password_record_get_username (record);
    if (text)
      gtk_editable_set_text (GTK_EDITABLE (sub_row), text);

    button = gtk_button_new_from_icon_name ("edit-copy-symbolic");
    g_signal_connect (button, "clicked", G_CALLBACK (copy_username_clicked), (void *)(ephy_password_record_get_username (record)));
    gtk_widget_set_tooltip_text (button, _("Copy username"));
    gtk_widget_set_valign (button, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class (button, "flat");
    adw_entry_row_add_suffix (ADW_ENTRY_ROW (sub_row), button);

    /* Password */
    sub_row = adw_password_entry_row_new ();
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (sub_row), _("Password"));
    adw_entry_row_set_show_apply_button (ADW_ENTRY_ROW (sub_row), TRUE);
    g_signal_connect (sub_row, "apply", G_CALLBACK (on_password_apply), passwords_view);
    adw_expander_row_add_row (ADW_EXPANDER_ROW (row), sub_row);

    text = ephy_password_record_get_password (record);
    if (text)
      gtk_editable_set_text (GTK_EDITABLE (sub_row), text);

    /* Remove button */
    sub_row = adw_action_row_new ();
    adw_expander_row_add_row (ADW_EXPANDER_ROW (row), sub_row);

    button = gtk_button_new_with_label (_("Remove Password"));
    gtk_widget_set_valign (button, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class (button, "destructive-action");
    g_signal_connect (button, "clicked", G_CALLBACK (forget_clicked), record);
    adw_action_row_add_suffix (ADW_ACTION_ROW (sub_row), button);

    g_object_set_data (G_OBJECT (record), "passwords-view", passwords_view);

    gtk_list_box_append (GTK_LIST_BOX (passwords_view->listbox), row);
  }

  if (g_list_length (*records))
    ephy_data_view_set_has_data (EPHY_DATA_VIEW (passwords_view->data_view), TRUE);

  g_assert (!passwords_view->records);
  passwords_view->records = g_list_copy_deep (*records, (GCopyFunc)g_object_ref, NULL);
  for (GtkWidget *child = gtk_widget_get_first_child (passwords_view->listbox); child;
       child = gtk_widget_get_next_sibling (child))
    displayed++;
  g_print ("PA-LOGINS: returned=%u rows=%u has_data=%d\n",
           g_list_length (*records), displayed,
           ephy_data_view_get_has_data (passwords_view->data_view));
}

static void
pa_view_recovery_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr (EphyPasswordsView) self = user_data;
  g_autoptr (GError) error = NULL;

  if (!pa_password_manager_rekey_finish (EPHY_PASSWORD_MANAGER (source), result, &error)) {
    /* Hide the normal empty-list page before stopping its loading spinner.
     * A recovery refusal says nothing about whether the vault is empty. */
    gtk_widget_set_visible (GTK_WIDGET (self->data_view), FALSE);
    ephy_data_view_set_is_loading (EPHY_DATA_VIEW (self->data_view), FALSE);
    gtk_label_set_text (GTK_LABEL (self->listing_status),
                        _("Login recovery required.\n\nSaved logins have not been loaded. Access is temporarily blocked because recovery could not be confirmed. Close and reopen Passwords to retry. Do not delete the vault or recovery files."));
    gtk_widget_set_vexpand (self->listing_status, TRUE);
    gtk_widget_set_visible (self->listing_status, TRUE);
    g_print ("PA-LOGINS: recovery=refused\n");
    g_print ("PA-LOGINS: presentation=recovery-blocked data_visible=%d status_visible=%d workspace_sensitive=%d\n",
             gtk_widget_get_visible (GTK_WIDGET (self->data_view)),
             gtk_widget_get_visible (self->listing_status),
             gtk_widget_get_sensitive (adw_dialog_get_child (ADW_DIALOG (self))));
    /* Keep the workspace disabled; do not query or display uncertain records. */
    return;
  }
  g_print ("PA-LOGINS: recovery=acknowledged\n");
  ephy_password_manager_query (self->manager, NULL, NULL, NULL, NULL, NULL, NULL,
                               FALSE, pa_bulk_reload_cb, g_object_ref (self));
}

static void
populate_model (EphyPasswordsView *self)
{
  g_assert (EPHY_IS_PASSWORDS_VIEW (self));
  gtk_list_box_remove_all (GTK_LIST_BOX (self->listbox));
  g_clear_list (&self->records, g_object_unref);
  ephy_data_view_set_has_data (self->data_view, FALSE);
  gtk_widget_set_visible (self->listing_status, FALSE);
  gtk_widget_set_vexpand (self->listing_status, FALSE);
  g_print ("PA-LOGINS: refresh requested\n");

  gtk_widget_set_sensitive (adw_dialog_get_child (ADW_DIALOG (self)), FALSE);
  ephy_data_view_set_is_loading (EPHY_DATA_VIEW (self->data_view), TRUE);
  gtk_widget_set_visible (GTK_WIDGET (self->data_view), TRUE);
  /* Recover under the shared reservation before opening Logins or refreshing
   * after an edit. The backend may refuse; never clear a journal in the UI. */
  pa_password_manager_rekey_recover_async (self->manager, pa_view_recovery_done, g_object_ref (self));
}

static GActionGroup *
create_action_group (EphyPasswordsView *self)
{
  const GActionEntry entries[] = {
    { "forget-all", forget_all },
  };

  GSimpleActionGroup *group;

  group = g_simple_action_group_new ();
  g_action_map_add_action_entries (G_ACTION_MAP (group), entries, G_N_ELEMENTS (entries), self);

  return G_ACTION_GROUP (group);
}

static gboolean
password_filter (GtkListBoxRow *row,
                 gpointer       user_data)
{
  EphyPasswordsView *passwords_view = EPHY_PASSWORDS_VIEW (user_data);
  EphyPasswordRecord *record = g_object_get_data (G_OBJECT (row), "record");
  const char *username;
  const char *origin;
  gboolean visible = FALSE;
  const char *search_text = ephy_data_view_get_search_text (EPHY_DATA_VIEW (passwords_view->data_view));

  if (!search_text)
    return TRUE;

  origin = ephy_password_record_get_origin (record);
  username = ephy_password_record_get_username (record);

  if (origin && g_strrstr (origin, search_text))
    visible = TRUE;
  else if (username && g_strrstr (username, search_text))
    visible = TRUE;

  if (visible)
    ephy_data_view_set_has_search_results (EPHY_DATA_VIEW (passwords_view->data_view), TRUE);

  return visible;
}

#include "pa-password-generator.h"

/* PA P3c workspace */
static void
pa_workspace_label (GtkWidget *box,
                    const char *text,
                    const char *style)
{
  GtkWidget *label = gtk_label_new (text);

  gtk_label_set_wrap (GTK_LABEL (label), TRUE);
  gtk_label_set_xalign (GTK_LABEL (label), 0.0);
  gtk_label_set_max_width_chars (GTK_LABEL (label), 55);
  if (style)
    gtk_widget_add_css_class (label, style);
  gtk_box_append (GTK_BOX (box), label);
}

static GtkWidget *
pa_workspace_page (const char *title,
                   GtkWidget **body)
{
  GtkWidget *page = adw_toolbar_view_new ();
  GtkWidget *header = adw_header_bar_new ();
  GtkWidget *heading = gtk_label_new (title);
  GtkWidget *scroll = gtk_scrolled_window_new ();
  GtkWidget *clamp = adw_clamp_new ();
  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 12);

  gtk_widget_add_css_class (heading, "title");
  adw_header_bar_set_title_widget (ADW_HEADER_BAR (header), heading);
  adw_toolbar_view_add_top_bar (ADW_TOOLBAR_VIEW (page), header);
  gtk_scrolled_window_set_policy (GTK_SCROLLED_WINDOW (scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
  gtk_widget_set_margin_top (box, 18);
  gtk_widget_set_margin_bottom (box, 18);
  gtk_widget_set_margin_start (box, 18);
  gtk_widget_set_margin_end (box, 18);
  adw_clamp_set_child (ADW_CLAMP (clamp), box);
  gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (scroll), clamp);
  adw_toolbar_view_set_content (ADW_TOOLBAR_VIEW (page), scroll);
  *body = box;
  return page;
}

static GtkWidget *
pa_workspace_action (GtkWidget *box,
                     const char *label,
                     const char *action,
                     const char *style)
{
  GtkWidget *button = gtk_button_new_with_label (label);

  gtk_actionable_set_action_name (GTK_ACTIONABLE (button), action);
  if (style)
    gtk_widget_add_css_class (button, style);
  gtk_box_append (GTK_BOX (box), button);
  return button;
}

/* PA P3d generator UI. */
typedef struct {
  GtkWidget *length;
  GtkWidget *classes[4];
  GtkWidget *exclude;
  GtkWidget *reveal;
  GtkWidget *output;
  GtkWidget *copy;
  GtkWidget *status;
  char value[PA_PASSWORD_MAX + 1];
} PaGenerator;

static void
pa_generator_refresh (PaGenerator *gen)
{
  gboolean has_value = gen->value[0] != '\0';
  GString *masked;
  gsize i;

  if (!has_value) {
    gtk_label_set_text (GTK_LABEL (gen->output), _("No password generated"));
  } else if (gtk_check_button_get_active (GTK_CHECK_BUTTON (gen->reveal))) {
    gtk_label_set_text (GTK_LABEL (gen->output), gen->value);
  } else {
    masked = g_string_new (NULL);
    for (i = 0; i < strlen (gen->value); i++)
      g_string_append (masked, "•");
    gtk_label_set_text (GTK_LABEL (gen->output), masked->str);
    g_string_free (masked, TRUE);
  }
  gtk_widget_set_sensitive (gen->copy, has_value);
  gtk_widget_set_sensitive (gen->reveal, has_value);
}

static void
pa_generator_reveal (GtkCheckButton *button, gpointer data)
{
  (void)button;
  pa_generator_refresh (data);
}

static void
pa_generator_reset (PaGenerator *gen)
{
  pa_password_wipe (gen->value, sizeof gen->value);
  gtk_check_button_set_active (GTK_CHECK_BUTTON (gen->reveal), FALSE);
  pa_generator_refresh (gen);
}

static void
pa_generator_generate (GtkButton *button, gpointer data)
{
  PaGenerator *gen = data;
  unsigned int mask = 0;
  unsigned int i;
  unsigned int length;

  (void)button;
  pa_generator_reset (gen);
  for (i = 0; i < 4; i++)
    if (gtk_check_button_get_active (GTK_CHECK_BUTTON (gen->classes[i])))
      mask |= 1u << i;
  if (!mask) {
    gtk_label_set_text (GTK_LABEL (gen->status), _("Choose at least one character class."));
    return;
  }
  length = (unsigned int)gtk_spin_button_get_value_as_int (GTK_SPIN_BUTTON (gen->length));
  if (!pa_password_generate (gen->value, length, mask,
                            gtk_check_button_get_active (GTK_CHECK_BUTTON (gen->exclude)))) {
    gtk_label_set_text (GTK_LABEL (gen->status), _("Generation failed. No password was produced."));
    return;
  }
  pa_generator_refresh (gen);
  gtk_label_set_text (GTK_LABEL (gen->status), _("Generated locally. Not saved to your logins."));
}

static void
pa_generator_copy (GtkButton *button, gpointer data)
{
  PaGenerator *gen = data;

  if (!gen->value[0])
    return;
  if (!pa_copy_password_with_expiry (GTK_WIDGET (button), gen->value)) {
    gtk_label_set_text (GTK_LABEL (gen->status), _("Clipboard copy failed."));
    return;
  }
  gtk_label_set_text (GTK_LABEL (gen->status), _("Copied. Clearing is attempted after 30 seconds if this copy is still current. Clipboard history may retain it."));
}

static void
pa_generator_unmap (GtkWidget *widget, gpointer data)
{
  PaGenerator *gen = data;

  (void)widget;
  pa_generator_reset (gen);
  gtk_label_set_text (GTK_LABEL (gen->status), _("Generate a new password when needed."));
}

static void
pa_generator_free (gpointer data)
{
  PaGenerator *gen = data;

  pa_password_wipe (gen->value, sizeof gen->value);
  g_free (gen);
}

static void
pa_install_generator (GtkWidget *body)
{
  PaGenerator *gen = g_new0 (PaGenerator, 1);
  GtkWidget *row = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
  GtkWidget *label = gtk_label_new (_("Length"));
  GtkWidget *generate = gtk_button_new_with_label (_("Generate password"));
  const char *names[] = { _("Uppercase letters"), _("Lowercase letters"), _("Numbers"), _("Special characters") };
  unsigned int i;

  g_object_set_data_full (G_OBJECT (body), "pa-generator-state", gen, pa_generator_free);
  pa_workspace_label (body, _("Password generator"), "title-2");
  gen->output = gtk_label_new (NULL);
  gtk_label_set_selectable (GTK_LABEL (gen->output), FALSE);
  gtk_label_set_wrap (GTK_LABEL (gen->output), TRUE);
  gtk_label_set_wrap_mode (GTK_LABEL (gen->output), PANGO_WRAP_CHAR);
  gtk_label_set_max_width_chars (GTK_LABEL (gen->output), 40);
  gtk_widget_add_css_class (gen->output, "monospace");
  gtk_widget_add_css_class (gen->output, "pa-generated-password");
  gtk_box_append (GTK_BOX (body), gen->output);
  gen->reveal = gtk_check_button_new_with_label (_("Reveal password"));
  gen->copy = gtk_button_new_with_label (_("Copy password"));
  gtk_box_append (GTK_BOX (body), gen->reveal);
  gtk_box_append (GTK_BOX (body), gen->copy);
  gtk_widget_set_hexpand (label, TRUE);
  gtk_label_set_xalign (GTK_LABEL (label), 0.0);
  gen->length = gtk_spin_button_new_with_range (PA_PASSWORD_MIN, PA_PASSWORD_MAX, 1);
  gtk_spin_button_set_value (GTK_SPIN_BUTTON (gen->length), 24);
  gtk_box_append (GTK_BOX (row), label);
  gtk_box_append (GTK_BOX (row), gen->length);
  gtk_box_append (GTK_BOX (body), row);
  for (i = 0; i < 4; i++) {
    gen->classes[i] = gtk_check_button_new_with_label (names[i]);
    gtk_check_button_set_active (GTK_CHECK_BUTTON (gen->classes[i]), TRUE);
    gtk_box_append (GTK_BOX (body), gen->classes[i]);
  }
  gen->exclude = gtk_check_button_new_with_label (_("Exclude ambiguous characters (0 O 1 I l |)"));
  gtk_check_button_set_active (GTK_CHECK_BUTTON (gen->exclude), TRUE);
  gtk_box_append (GTK_BOX (body), gen->exclude);
  gtk_widget_add_css_class (generate, "suggested-action");
  gtk_box_append (GTK_BOX (body), generate);
  gen->status = gtk_label_new (_("Choose options and generate. Changes apply on the next generation."));
  gtk_label_set_wrap (GTK_LABEL (gen->status), TRUE);
  gtk_label_set_xalign (GTK_LABEL (gen->status), 0.0);
  gtk_box_append (GTK_BOX (body), gen->status);
  g_signal_connect (generate, "clicked", G_CALLBACK (pa_generator_generate), gen);
  g_signal_connect (gen->copy, "clicked", G_CALLBACK (pa_generator_copy), gen);
  g_signal_connect (gen->reveal, "toggled", G_CALLBACK (pa_generator_reveal), gen);
  g_signal_connect (body, "unmap", G_CALLBACK (pa_generator_unmap), gen);
  pa_generator_refresh (gen);
}

/* PA P3e manual login form. */
typedef struct {
  EphyPasswordsView *view;
  GtkWidget *expander;
  GtkWidget *website;
  GtkWidget *username;
  GtkWidget *password;
  GtkWidget *status;
  gboolean busy;
} PaManualLogin;

static void
pa_manual_saved (GObject *source, GAsyncResult *result, gpointer data)
{
  EphyPasswordsView *self = data;
  PaManualLogin *form = g_object_get_data (G_OBJECT (self), "pa-manual-login-state");
  g_autoptr (GError) error = NULL;
  gboolean saved = pa_password_manager_create_finish (EPHY_PASSWORD_MANAGER (source), result, &error);

  form->busy = FALSE;
  gtk_widget_set_sensitive (adw_dialog_get_child (ADW_DIALOG (self)), TRUE);
  if (saved) {
    gtk_editable_set_text (GTK_EDITABLE (form->website), "");
    gtk_editable_set_text (GTK_EDITABLE (form->username), "");
    gtk_expander_set_expanded (GTK_EXPANDER (form->expander), FALSE);
    if (gtk_widget_get_mapped (GTK_WIDGET (self))) {
      gtk_list_box_remove_all (GTK_LIST_BOX (self->listbox));
      g_clear_list (&self->records, g_object_unref);
      ephy_data_view_set_has_data (self->data_view, FALSE);
      populate_model (self);
      adw_toast_overlay_add_toast (ephy_data_view_get_toast_overlay (self->data_view),
                                   adw_toast_new (_("Login saved")));
    }
    gtk_label_set_text (GTK_LABEL (form->status), _("Login saved."));
  } else if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_EXISTS)) {
    gtk_label_set_text (GTK_LABEL (form->status), _("This website and username already have a login. Edit it in Logins instead."));
  } else if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT)) {
    gtk_label_set_text (GTK_LABEL (form->status), _("Enter a valid HTTPS website origin, username and password. Re-enter the password to retry."));
  } else {
    gtk_label_set_text (GTK_LABEL (form->status), _("Storage did not confirm the save. Check Logins before retrying."));
  }
  g_object_unref (self);
}

static void
pa_manual_submit (GtkButton *button, gpointer data)
{
  PaManualLogin *form = data;
  EphyPasswordsView *self = form->view;
  const char *website;
  const char *username;
  const char *password;

  if (form->busy || ephy_data_view_get_is_loading (self->data_view))
    return;
  website = gtk_editable_get_text (GTK_EDITABLE (form->website));
  username = gtk_editable_get_text (GTK_EDITABLE (form->username));
  password = gtk_editable_get_text (GTK_EDITABLE (form->password));
  if (!*website || !*username || !*password) {
    gtk_label_set_text (GTK_LABEL (form->status), _("All three fields are required."));
    return;
  }
  form->busy = TRUE;
  gtk_widget_set_sensitive (adw_dialog_get_child (ADW_DIALOG (self)), FALSE);
  gtk_label_set_text (GTK_LABEL (form->status), _("Checking and saving login…"));
  pa_password_manager_create (self->manager, website, username, password,
                              pa_manual_saved, g_object_ref (self));
  /* The asynchronous operation owns a record copy, not the widget buffer. */
  gtk_editable_set_text (GTK_EDITABLE (form->password), "");
}

static void
pa_manual_unmap (GtkWidget *widget, gpointer data)
{
  PaManualLogin *form = data;

  gtk_editable_set_text (GTK_EDITABLE (form->password), "");
}

static void
pa_manual_expanded (GObject *object, GParamSpec *pspec, gpointer data)
{
  PaManualLogin *form = data;

  if (!gtk_expander_get_expanded (GTK_EXPANDER (object)))
    gtk_editable_set_text (GTK_EDITABLE (form->password), "");
}

static GtkWidget *
pa_install_manual_login (EphyPasswordsView *self, GtkWidget *logins)
{
  PaManualLogin *form = g_new0 (PaManualLogin, 1);
  GtkWidget *wrapper = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
  GtkWidget *body = gtk_box_new (GTK_ORIENTATION_VERTICAL, 6);
  GtkWidget *save = gtk_button_new_with_label (_("Save login"));

  form->view = self;
  form->expander = gtk_expander_new (_("Add login"));
  form->website = gtk_entry_new ();
  form->username = gtk_entry_new ();
  form->password = gtk_password_entry_new ();
  form->status = gtk_label_new (_("Use the HTTPS origin only, for example https://example.invalid. Existing logins will not be overwritten."));
  gtk_entry_set_placeholder_text (GTK_ENTRY (form->website), _("https://example.invalid"));
  gtk_entry_set_max_length (GTK_ENTRY (form->website), 2048);
  gtk_entry_set_placeholder_text (GTK_ENTRY (form->username), _("Username"));
  gtk_entry_set_max_length (GTK_ENTRY (form->username), 1024);
  gtk_password_entry_set_show_peek_icon (GTK_PASSWORD_ENTRY (form->password), TRUE);
  gtk_label_set_wrap (GTK_LABEL (form->status), TRUE);
  gtk_label_set_xalign (GTK_LABEL (form->status), 0.0);
  gtk_widget_set_margin_start (form->expander, 12);
  gtk_widget_set_margin_end (form->expander, 12);
  gtk_widget_set_margin_top (form->expander, 6);
  gtk_widget_set_margin_bottom (form->expander, 6);
  pa_workspace_label (body, _("Website origin"), NULL);
  gtk_box_append (GTK_BOX (body), form->website);
  pa_workspace_label (body, _("Username"), NULL);
  gtk_box_append (GTK_BOX (body), form->username);
  pa_workspace_label (body, _("Password"), NULL);
  gtk_box_append (GTK_BOX (body), form->password);
  gtk_widget_add_css_class (save, "suggested-action");
  gtk_box_append (GTK_BOX (body), save);
  gtk_box_append (GTK_BOX (body), form->status);
  gtk_expander_set_child (GTK_EXPANDER (form->expander), body);
  gtk_widget_set_vexpand (logins, TRUE);
  gtk_box_append (GTK_BOX (wrapper), logins);
  self->listing_status = gtk_label_new (NULL);
  gtk_label_set_wrap (GTK_LABEL (self->listing_status), TRUE);
  gtk_label_set_justify (GTK_LABEL (self->listing_status), GTK_JUSTIFY_CENTER);
  gtk_widget_set_margin_start (self->listing_status, 24);
  gtk_widget_set_margin_end (self->listing_status, 24);
  gtk_widget_set_margin_top (self->listing_status, 12);
  gtk_widget_set_margin_bottom (self->listing_status, 12);
  gtk_widget_set_visible (self->listing_status, FALSE);
  gtk_box_append (GTK_BOX (wrapper), self->listing_status);
  gtk_box_append (GTK_BOX (wrapper), gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
  gtk_box_append (GTK_BOX (wrapper), form->expander);
  gtk_widget_add_css_class (form->expander, "pa-manual-login");
  g_object_set_data_full (G_OBJECT (self), "pa-manual-login-state", form, g_free);
  g_object_bind_property (self->data_view, "is-loading", form->expander, "sensitive",
                          G_BINDING_SYNC_CREATE | G_BINDING_INVERT_BOOLEAN);
  g_signal_connect (save, "clicked", G_CALLBACK (pa_manual_submit), form);
  g_signal_connect (form->expander, "notify::expanded", G_CALLBACK (pa_manual_expanded), form);
  g_signal_connect (wrapper, "unmap", G_CALLBACK (pa_manual_unmap), form);
  return wrapper;
}

static void
pa_logins_refresh_if_visible (EphyPasswordsView *self)
{
  if (gtk_widget_get_mapped (GTK_WIDGET (self)) &&
      !g_strcmp0 (gtk_stack_get_visible_child_name (GTK_STACK (self->workspace_stack)), "logins") &&
      !ephy_data_view_get_is_loading (self->data_view) &&
      gtk_widget_get_sensitive (adw_dialog_get_child (ADW_DIALOG (self))))
    populate_model (self);
}

static void
pa_logins_page_changed (GObject *object, GParamSpec *pspec, gpointer data)
{
  (void)object;
  (void)pspec;
  pa_logins_refresh_if_visible (EPHY_PASSWORDS_VIEW (data));
}

static void
pa_logins_mapped (GtkWidget *widget, gpointer data)
{
  (void)data;
  pa_logins_refresh_if_visible (EPHY_PASSWORDS_VIEW (widget));
}

static void
pa_install_workspace (EphyPasswordsView *self)
{
  GtkWidget *outer = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
  GtkWidget *stack = gtk_stack_new ();
  GtkWidget *switcher = gtk_stack_switcher_new ();
  GtkWidget *logins = GTK_WIDGET (self->data_view);
  GtkWidget *page;
  GtkWidget *body;
  GtkWidget *remove;
  GObject *clear_button;
  GtkWidget *clear_bar;

  /* Do not change the shared EphyDataView class or other data dialogs. */
  clear_button = gtk_widget_get_template_child (logins, EPHY_TYPE_DATA_VIEW, "clear_button");
  if (GTK_IS_WIDGET (clear_button)) {
    clear_bar = gtk_widget_get_ancestor (GTK_WIDGET (clear_button), GTK_TYPE_ACTION_BAR);
    gtk_widget_set_visible (clear_bar ? clear_bar : GTK_WIDGET (clear_button), FALSE);
  }

  /* Preserve the exact existing login list, search, editor and model. */
  g_object_ref (logins);
  adw_dialog_set_child (ADW_DIALOG (self), NULL);
  gtk_stack_add_titled (GTK_STACK (stack), pa_install_manual_login (self, logins), "logins", _("Logins"));
  g_object_unref (logins);

  page = pa_workspace_page (_("Generator"), &body);
  gtk_widget_add_css_class (page, "pa-credential-generator");
  pa_install_generator (body);
  gtk_stack_add_titled (GTK_STACK (stack), page, "generator", _("Generator"));

  page = pa_workspace_page (_("Transfer"), &body);
  gtk_widget_add_css_class (page, "pa-credential-transfer");
  pa_workspace_label (body, _("Import existing logins"), "title-2");
  pa_workspace_label (body, _("Use the existing browser importer. Dedicated Bitwarden migration is not yet available."), NULL);
  pa_workspace_action (body, _("Import passwords…"), "app.import-passwords", NULL);
  pa_bw_install_preview_button (body, self->manager);
  gtk_box_append (GTK_BOX (body), gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
  pa_workspace_label (body, _("Export logins"), "title-2");
  pa_workspace_label (body, _("Warning: the existing CSV export is not encrypted. Anyone with access to the exported file can read its passwords."), NULL);
  pa_workspace_action (body, _("Export unencrypted CSV…"), "app.export-passwords", NULL);
  gtk_stack_add_titled (GTK_STACK (stack), page, "transfer", _("Transfer"));

  page = pa_workspace_page (_("Security"), &body);
  gtk_widget_add_css_class (page, "pa-credential-security");
  pa_workspace_label (body, _("Credential storage"), "title-2");
  pa_workspace_label (body, _("The browser uses libsecret for credential storage. Bitwarden migration requires a restricted Flatpak Secret portal environment. Independent vault locking is not available in this build."), NULL);
  pa_workspace_label (body, _("Copied passwords may remain in clipboard history. Avoid copying sensitive credentials on untrusted systems."), NULL);
  gtk_box_append (GTK_BOX (body), gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
  pa_workspace_label (body, _("Destructive operations"), "title-2");
  pa_workspace_label (body, _("Deleting all saved passwords cannot be undone. This opens the existing confirmation dialog."), NULL);
  remove = pa_workspace_action (body, _("Delete all passwords…"), "passwords.forget-all", "destructive-action");
  g_object_bind_property (self->data_view, "has-data", remove, "sensitive", G_BINDING_SYNC_CREATE);
  gtk_stack_add_titled (GTK_STACK (stack), page, "security", _("Security"));

  gtk_widget_add_css_class (outer, "pa-credential-workspace");
  gtk_widget_add_css_class (switcher, "pa-credential-navigation");
  gtk_stack_switcher_set_stack (GTK_STACK_SWITCHER (switcher), GTK_STACK (stack));
  gtk_widget_set_halign (switcher, GTK_ALIGN_CENTER);
  gtk_widget_set_margin_top (switcher, 6);
  gtk_widget_set_margin_bottom (switcher, 6);
  gtk_widget_set_vexpand (stack, TRUE);
  gtk_box_append (GTK_BOX (outer), stack);
  gtk_box_append (GTK_BOX (outer), gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
  gtk_box_append (GTK_BOX (outer), switcher);
  gtk_stack_set_visible_child_name (GTK_STACK (stack), "logins");
  adw_dialog_set_child (ADW_DIALOG (self), outer);
  self->workspace_stack = stack;
  g_signal_connect (stack, "notify::visible-child-name", G_CALLBACK (pa_logins_page_changed), self);
  g_signal_connect (self, "map", G_CALLBACK (pa_logins_mapped), NULL);
}

static void
ephy_passwords_view_init (EphyPasswordsView *self)
{
  self->manager = ephy_embed_shell_get_password_manager (EPHY_EMBED_SHELL (ephy_shell_get_default ()));

  gtk_widget_init_template (GTK_WIDGET (self));

  self->action_group = create_action_group (self);
  gtk_widget_insert_action_group (GTK_WIDGET (self), "passwords", self->action_group);

  self->cancellable = g_cancellable_new ();

  gtk_list_box_set_filter_func (GTK_LIST_BOX (self->listbox), password_filter, self, NULL);
  gtk_list_box_set_selection_mode (GTK_LIST_BOX (self->listbox), GTK_SELECTION_NONE);

  ephy_data_view_set_options_menu (EPHY_DATA_VIEW (self->data_view), NULL);
  pa_install_workspace (self);
  populate_model (self);
}

void
ephy_passwords_show (EphyWindow *window)
{
  GtkWidget *dialog = g_object_new (EPHY_TYPE_PASSWORDS_VIEW, NULL);

  adw_dialog_present (ADW_DIALOG (dialog), GTK_WIDGET (window));
}
