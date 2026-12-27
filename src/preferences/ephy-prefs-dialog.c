/* -*- Mode: C; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/*
 *  Copyright © 2000-2003 Marco Pesenti Gritti
 *  Copyright © 2003, 2004, 2005 Christian Persch
 *  Copyright © 2010, 2017 Igalia S.L.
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

#include "ephy-prefs-dialog.h"

#include "autofill-view.h"
#include "clear-data-view.h"
#include "ephy-data-view.h"
#include "ephy-embed-shell.h"
#include "ephy-embed-utils.h"
#include "ephy-prefs.h"
#include "ephy-search-engine-manager.h"
#include "ephy-settings.h"
#include "ephy-web-extension.h"
#include "extension-view.h"
#include "prefs-extensions-page.h"
#include "prefs-features-page.h"
#include "prefs-general-page.h"
#include "prefs-search-engine-page.h"
#include "webapp-additional-urls-dialog.h"

struct _EphyPrefsDialog {
  AdwPreferencesDialog parent_instance;

  PrefsGeneralPage *general_page;
  GtkWidget *extensions_page;

  EphyWindow *parent_window;

#if !TECH_PREVIEW && !CANARY
  GtkWidget *features_page;
#endif
};

G_DEFINE_FINAL_TYPE (EphyPrefsDialog, ephy_prefs_dialog, ADW_TYPE_PREFERENCES_DIALOG)

static gboolean
on_closed (EphyPrefsDialog *prefs_dialog)
{
  prefs_general_page_on_pd_close_request (prefs_dialog->general_page);
  return GDK_EVENT_PROPAGATE;
}

EphyWindow *
ephy_prefs_dialog_get_parent_window (EphyPrefsDialog *prefs_dialog)
{
  return prefs_dialog->parent_window;
}

void
ephy_prefs_dialog_set_parent_window (EphyPrefsDialog *prefs_dialog,
                                     EphyWindow      *window)
{
  prefs_dialog->parent_window = window;
}

void
ephy_prefs_dialog_show_clear_data_view (EphyPrefsDialog *prefs_dialog)
{
  AdwNavigationPage *clear_data_view;

  adw_preferences_dialog_set_visible_page_name (ADW_PREFERENCES_DIALOG (prefs_dialog),
                                                "privacy-page");

  clear_data_view = g_object_new (EPHY_TYPE_CLEAR_DATA_VIEW, NULL);
  adw_preferences_dialog_push_subpage (ADW_PREFERENCES_DIALOG (prefs_dialog), clear_data_view);
}

static void
on_add_search_engine_row_activated (GtkWidget       *add_search_engine_list_box,
                                    EphyPrefsDialog *prefs_dialog)
{
  AdwNavigationPage *page;
  EphySearchEngine *empty_engine;
  EphyEmbedShell *embed_shell = ephy_embed_shell_get_default ();
  EphySearchEngineManager *manager = ephy_embed_shell_get_search_engine_manager (embed_shell);

  empty_engine = g_object_new (EPHY_TYPE_SEARCH_ENGINE,
                               "name", _("New search engine"),
                               "url", "https://www.example.com/search?q=%s",
                               NULL);

  page = ADW_NAVIGATION_PAGE (prefs_search_engine_page_new (empty_engine, manager, TRUE));
  adw_preferences_dialog_push_subpage (ADW_PREFERENCES_DIALOG (prefs_dialog), page);
}

static void
on_autofill_row_activated (GtkWidget       *privacy_page,
                           EphyPrefsDialog *prefs_dialog)
{
  AdwNavigationPage *page = g_object_new (EPHY_TYPE_AUTOFILL_VIEW, NULL);

  adw_preferences_dialog_push_subpage (ADW_PREFERENCES_DIALOG (prefs_dialog), page);
}

static void
on_manage_webapp_additional_urls_row_activated (GtkWidget       *privacy_page,
                                                EphyPrefsDialog *prefs_dialog)
{
  AdwNavigationPage *page = ADW_NAVIGATION_PAGE (ephy_webapp_additional_urls_dialog_new ());

  adw_preferences_dialog_push_subpage (ADW_PREFERENCES_DIALOG (prefs_dialog), page);
}

static void
on_clear_data_row_activated (GtkWidget       *privacy_page,
                             EphyPrefsDialog *prefs_dialog)
{
  ephy_prefs_dialog_show_clear_data_view (prefs_dialog);
}

static void
on_extension_row_activated (GtkWidget        *extensions_page,
                            EphyWebExtension *extension,
                            EphyPrefsDialog  *prefs_dialog)
{
  AdwNavigationPage *page = ADW_NAVIGATION_PAGE (ephy_extension_view_new (extension));

  adw_preferences_dialog_push_subpage (ADW_PREFERENCES_DIALOG (prefs_dialog), page);
}

static void
sync_extensions (EphyPrefsDialog *self)
{
  gboolean enable_extensions;

  enable_extensions = g_settings_get_boolean (EPHY_SETTINGS_WEB, EPHY_PREFS_WEB_ENABLE_WEBEXTENSIONS);

  if (enable_extensions && !self->extensions_page) {
    self->extensions_page = g_object_new (EPHY_TYPE_PREFS_EXTENSIONS_PAGE, NULL);
    g_signal_connect (self->extensions_page, "extension-row-activated", G_CALLBACK (on_extension_row_activated), self);
    adw_preferences_dialog_add (ADW_PREFERENCES_DIALOG (self),
                                ADW_PREFERENCES_PAGE (self->extensions_page));
  } else if (self->extensions_page) {
    adw_preferences_dialog_remove (ADW_PREFERENCES_DIALOG (self),
                                   ADW_PREFERENCES_PAGE (self->extensions_page));
    g_clear_weak_pointer (&self->extensions_page);
  }
}

#if !TECH_PREVIEW && !CANARY
static void
sync_features (EphyPrefsDialog *self)
{
  gboolean enable_features = g_settings_get_boolean (EPHY_SETTINGS_UI, EPHY_PREFS_UI_WEBKIT_FEATURES_PANEL);

  if (enable_features && !self->features_page) {
    self->features_page = g_object_new (EPHY_TYPE_PREFS_FEATURES_PAGE, "dialog", self, NULL);
    adw_preferences_dialog_add (ADW_PREFERENCES_DIALOG (self),
                                ADW_PREFERENCES_PAGE (self->features_page));
  } else if (self->features_page) {
    adw_preferences_dialog_remove (ADW_PREFERENCES_DIALOG (self),
                                   ADW_PREFERENCES_PAGE (self->features_page));
    self->features_page = NULL;
  }
}
#endif

static void
ephy_prefs_dialog_class_init (EphyPrefsDialogClass *klass)
{
  GtkWidgetClass *widget_class = GTK_WIDGET_CLASS (klass);

  gtk_widget_class_set_template_from_resource (widget_class,
                                               "/org/gnome/epiphany/gtk/prefs-dialog.ui");

  gtk_widget_class_bind_template_child (widget_class, EphyPrefsDialog, general_page);

  /* Template file callbacks */
  gtk_widget_class_bind_template_callback (widget_class, on_closed);
  gtk_widget_class_bind_template_callback (widget_class, on_autofill_row_activated);
  gtk_widget_class_bind_template_callback (widget_class, on_clear_data_row_activated);
  gtk_widget_class_bind_template_callback (widget_class, on_manage_webapp_additional_urls_row_activated);
}



/* BEGIN PA PREF LABEL COLORS */

static gboolean
pa_pref_is_pencil (const char *name)
{
  return g_strcmp0 (name, "document-edit-symbolic") == 0 ||
         g_strcmp0 (name, "edit-symbolic") == 0 ||
         g_strcmp0 (name, "pencil-symbolic") == 0 ||
         g_strcmp0 (name, "text-editor-symbolic") == 0;
}

static void
pa_color_preference_item (GtkWidget *widget)
{
  if (GTK_IS_LABEL (widget)) {
    const char *title = gtk_label_get_text (GTK_LABEL (widget));
    const char *style = NULL;

    if (g_ascii_strcasecmp (title, "Default Zoom Level") == 0)
      style = "pa-text-yellow";

    else if (g_ascii_strcasecmp (title, "Intelligent Tracking Prevention") == 0 ||
             g_ascii_strcasecmp (title, "Web Tracking") == 0)
      style = "pa-text-red";

    else if (g_ascii_strcasecmp (title, "Personal Data") == 0 ||
             g_ascii_strcasecmp (title, "Custom Page") == 0)
      style = "pa-text-magenta";

    else if (g_ascii_strcasecmp (title, "Home Page") == 0 ||
             g_ascii_strcasecmp (title, "Homepage") == 0 ||
             g_ascii_strcasecmp (title, "Most Visited Pages") == 0)
      style = "pa-text-orange";

    else if (g_ascii_strcasecmp (title, "Blank Page") == 0 ||
             g_ascii_strcasecmp (title, "Browsing") == 0 ||
             g_ascii_strcasecmp (title, "Web Content") == 0)
      style = "pa-text-cyan";

    if (g_ascii_strcasecmp (title, "Custom Page") == 0 ||
        g_ascii_strcasecmp (title, "Custom") == 0 ||
        g_ascii_strcasecmp (title, "Custom:") == 0 ||
        g_ascii_strcasecmp (title, "Custom Homepage") == 0 ||
        g_ascii_strcasecmp (title, "Custom Home Page") == 0 ||
        g_ascii_strcasecmp (title, "Search") == 0 ||
        g_ascii_strcasecmp (title, "Search Engine") == 0 ||
        g_ascii_strcasecmp (title, "Search Engines") == 0 ||
        g_ascii_strcasecmp (title, "Default Search Engine") == 0 ||
        g_ascii_strcasecmp (title, "Search Suggestions") == 0 ||
        g_ascii_strcasecmp (title, "Enable Search Suggestions") == 0 ||
        g_ascii_strcasecmp (title, "Style") == 0)
      style = "pa-text-magenta";

    if (g_ascii_strcasecmp (title, "Add Search Engine") == 0 ||
        g_ascii_strcasecmp (title, "Add Language") == 0 ||
        g_ascii_strcasecmp (title, "System Language") == 0 ||
        g_ascii_strcasecmp (title, "Languages") == 0 ||
        g_ascii_strcasecmp (title, "Spell Checking") == 0 ||
        g_ascii_strcasecmp (title, "Enable Spell Checking") == 0)
      style = "pa-text-green";

    if (g_ascii_strcasecmp (title, "Mouse Gestures") == 0 ||
        g_ascii_strcasecmp (title, "Enable Mouse Gestures") == 0 ||
        g_ascii_strcasecmp (title, "Touch Navigation Gestures") == 0 ||
        g_ascii_strcasecmp (title, "Enable Touch Navigation Gestures") == 0)
      style = "pa-text-yellow";

    if (g_ascii_strcasecmp (title, "Developer") == 0 ||
        g_ascii_strcasecmp (title, "Reader Mode") == 0)
      style = "pa-text-orange";

    if (g_ascii_strcasecmp (title, "Forms and Autofill") == 0 ||
        g_ascii_strcasecmp (title, "Forms & Autofill") == 0 ||
        g_ascii_strcasecmp (title, "Autofill Forms") == 0)
      style = "pa-text-blue";

    if (g_ascii_strcasecmp (title, "Font") == 0 ||
        g_ascii_strcasecmp (title, "Fonts") == 0)
      style = "pa-text-cyan";

    if (style)
      gtk_widget_add_css_class (widget, style);
  }

  if (GTK_IS_BUTTON (widget)) {
    if (pa_pref_is_pencil (
            gtk_button_get_icon_name (GTK_BUTTON (widget))))
      gtk_widget_add_css_class (widget, "pa-pencil-yellow");
  }

  if (GTK_IS_IMAGE (widget)) {
    GtkWidget *button;
    const char *icon = gtk_image_get_icon_name (GTK_IMAGE (widget));

    if (icon &&
        (g_str_has_prefix (icon, "go-up") ||
         g_str_has_prefix (icon, "go-down") ||
         g_str_has_prefix (icon, "go-next") ||
         g_str_has_prefix (icon, "go-previous") ||
         g_str_has_prefix (icon, "go-back") ||
         g_str_has_prefix (icon, "go-forward"))) {
      button = gtk_widget_get_ancestor (widget, GTK_TYPE_BUTTON);

      if (button)
        gtk_widget_add_css_class (button, "pa-arrow-yellow");
    }


    if (pa_pref_is_pencil (
            gtk_image_get_icon_name (GTK_IMAGE (widget)))) {
      button = gtk_widget_get_ancestor (widget, GTK_TYPE_BUTTON);

      if (button)
        gtk_widget_add_css_class (button, "pa-pencil-yellow");
    }
  }
}

/* END PA PREF LABEL COLORS */


/* BEGIN PA PREF FINAL COLORS */

static void
pa_pref_zoom_value (GtkLabel *label,
                    GParamSpec *pspec,
                    gpointer data)
{
  const char *value = gtk_label_get_text (label);
  const char *p = value;
  PangoAttrList *attrs;
  PangoAttribute *attr;

  (void) pspec;
  (void) data;

  while (g_ascii_isdigit (*p))
    p++;

  if (p == value || g_strcmp0 (p, "%") != 0)
    return;

  attrs = pango_attr_list_new ();

  attr = pango_attr_foreground_new (
      0xF2F2, 0xBEBE, 0x4E4E);
  attr->start_index = 0;
  attr->end_index = p - value;
  pango_attr_list_insert (attrs, attr);

  attr = pango_attr_foreground_new (
      0xDCDC, 0xF3F3, 0xFAFA);
  attr->start_index = p - value;
  attr->end_index = G_MAXUINT;
  pango_attr_list_insert (attrs, attr);

  gtk_label_set_attributes (label, attrs);
  pango_attr_list_unref (attrs);
}

static void
pa_pref_final_colors (GtkWidget *widget)
{
  if (GTK_IS_LABEL (widget)) {
    const char *title = gtk_label_get_text (GTK_LABEL (widget));
    char *lower = g_utf8_strdown (title, -1);
    GtkWidget *parent;

    if (g_str_has_prefix (lower, "add search engine") ||
        g_str_has_prefix (lower, "system language"))
      gtk_widget_add_css_class (widget, "pa-final-green");

    g_free (lower);

    for (parent = gtk_widget_get_parent (widget);
         parent;
         parent = gtk_widget_get_parent (parent)) {
      if (gtk_widget_has_css_class (parent, "pa-zoom-output")) {
        pa_pref_zoom_value (GTK_LABEL (widget), NULL, NULL);

        if (!g_object_get_data (G_OBJECT (widget),
                                "pa-zoom-connected")) {
          g_signal_connect (widget, "notify::label",
                            G_CALLBACK (pa_pref_zoom_value), NULL);
          g_object_set_data (G_OBJECT (widget),
                             "pa-zoom-connected",
                             GINT_TO_POINTER (1));
        }
        break;
      }
    }
  }

  if (ADW_IS_PREFERENCES_ROW (widget)) {
    const char *title = adw_preferences_row_get_title (
        ADW_PREFERENCES_ROW (widget));

    char *lower = g_utf8_strdown (title ? title : "", -1);

    if (g_str_has_prefix (lower, "add search engine") ||
        g_str_has_prefix (lower, "system language"))
      gtk_widget_add_css_class (widget, "pa-final-green-row");

    if (g_strcmp0 (title, "Default Zoom Level") == 0)
      gtk_widget_add_css_class (widget, "pa-zoom-output");

    g_free (lower);
  }

  if (GTK_IS_IMAGE (widget)) {
    const char *icon = gtk_image_get_icon_name (GTK_IMAGE (widget));

    if (icon &&
        (g_str_has_prefix (icon, "go-") ||
         g_str_has_prefix (icon, "pan-") ||
         g_str_has_prefix (icon, "arrow-")))
      gtk_widget_add_css_class (widget, "pa-final-arrow");
  }
}

/* END PA PREF FINAL COLORS */

static void
pa_color_preferences_navigation (GtkWidget *widget)
{
  GtkWidget *child;

  pa_color_preference_item (widget);
  pa_pref_final_colors (widget);

  if (g_strcmp0 (G_OBJECT_TYPE_NAME (widget),
                 "EphySearchEngineListBox") == 0)
    gtk_widget_add_css_class (widget, "pa-search-engines");



  if (GTK_IS_LABEL (widget)) {
    const char *title = gtk_label_get_text (GTK_LABEL (widget));
    const char *style = NULL;
    GtkWidget *parent;

    if (g_strcmp0 (title, "General") == 0)
      style = "pa-nav-general";
    else if (g_strcmp0 (title, "Privacy") == 0)
      style = "pa-nav-privacy";
    else if (g_strcmp0 (title, "Appearance") == 0)
      style = "pa-nav-appearance";

    if (style) {
      for (parent = gtk_widget_get_parent (widget);
           parent;
           parent = gtk_widget_get_parent (parent)) {
        if (GTK_IS_BUTTON (parent)) {
          if (gtk_widget_get_ancestor (
                  parent, ADW_TYPE_HEADER_BAR))
            gtk_widget_add_css_class (parent, style);

          break;
        }
      }
    }
  }

  for (child = gtk_widget_get_first_child (widget);
       child;
       child = gtk_widget_get_next_sibling (child))
    pa_color_preferences_navigation (child);
}

static void
pa_preferences_mapped (GtkWidget *widget,
                       gpointer data)
{
  (void) data;
  pa_color_preferences_navigation (widget);
}

static void
ephy_prefs_dialog_init (EphyPrefsDialog *dialog)
{
  EphySearchEngineListBox *search_engine_list_box;

  gtk_widget_init_template (GTK_WIDGET (dialog));

  g_signal_connect (dialog, "map",
                    G_CALLBACK (pa_preferences_mapped), NULL);


  gtk_widget_set_size_request (GTK_WIDGET (dialog), 360, 200);
  sync_extensions (dialog);
  g_signal_connect_object (EPHY_SETTINGS_WEB,
                           "changed::" EPHY_PREFS_WEB_ENABLE_WEBEXTENSIONS,
                           G_CALLBACK (sync_extensions),
                           dialog,
                           G_CONNECT_SWAPPED);

  search_engine_list_box = prefs_general_page_get_search_engine_list_box (dialog->general_page);
  g_signal_connect_object (search_engine_list_box,
                           "add-search-engine-row-activated",
                           G_CALLBACK (on_add_search_engine_row_activated),
                           dialog,
                           G_CONNECT_DEFAULT);

#if TECH_PREVIEW || CANARY
  adw_preferences_dialog_add (ADW_PREFERENCES_DIALOG (dialog),
                              g_object_new (EPHY_TYPE_PREFS_FEATURES_PAGE, "dialog", dialog, NULL));
#else
  sync_features (dialog);
  g_signal_connect_object (EPHY_SETTINGS_UI,
                           "changed::" EPHY_PREFS_UI_WEBKIT_FEATURES_PANEL,
                           G_CALLBACK (sync_features),
                           dialog,
                           G_CONNECT_SWAPPED);
#endif
}
