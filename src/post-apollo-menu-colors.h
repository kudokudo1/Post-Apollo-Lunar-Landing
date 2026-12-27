
#pragma once

#include <gtk/gtk.h>

static const struct {
  const char *word;
  const char *color;
} pa_menu_words[] = {
  { "Password", "#C74EC7" },
  { "Close All Tabs", "#D16041" },
  { "Privacy Report", "#D16041" },
  { "Passwords", "#C74EC7" },
  { "About Web", "#ED981A" },
  { "Full Screen", "#9ECE6A" },
  { "Fullscreen", "#9ECE6A" },
  { "New Window", "#9ECE6A" },
  { "New Incognito Window", "#D16041" },
  { "New Tab", "#9ECE6A" },
  { "Reopen Closed Tab", "#D16041" },
  { "Close Tab", "#D16041" },
  { "Close Window", "#D16041" },
  { "Close", "#D16041" },
  { "History", "#F2BE4E" },
  { "Help", "#ED981A" },
  { "Keyboard Shortcuts", "#ED981A" },
  { "Shortcuts", "#ED981A" },
  { "Preferences", "#F2BE4E" },
  { "Print", "#F2BE4E" },
  { "Add Bookmark", "#C74EC7" },
  { "Edit Bookmark", "#C74EC7" },
  { "Add Search Engine", "#C74EC7" },
  { "Security", "#D16041" },
  { "Permissions", "#D16041" },
};

static void
pa_color_menu_label (GtkLabel *label)
{
  const char *text = gtk_label_get_text (label);
  PangoAttrList *attrs;
  PangoAttribute *attr;
  GdkRGBA rgba;
  const char *match;
  gsize length;
  guint i;

  attrs = gtk_label_get_attributes (label);
  attrs = attrs ? pango_attr_list_copy (attrs)
                : pango_attr_list_new ();

  for (i = 0; i < G_N_ELEMENTS (pa_menu_words); i++) {
    length = strlen (pa_menu_words[i].word);
    match = text;

    while ((match = strstr (match, pa_menu_words[i].word))) {
      if ((match == text ||
           !g_ascii_isalnum (match[-1])) &&
          !g_ascii_isalnum (match[length])) {

        gdk_rgba_parse (&rgba, pa_menu_words[i].color);

        attr = pango_attr_foreground_new (
            rgba.red * 65535,
            rgba.green * 65535,
            rgba.blue * 65535);

        attr->start_index = match - text;
        attr->end_index = match - text + length;

        pango_attr_list_change (attrs, attr);
      }

      match += length;
    }
  }


  /* Post Apollo punctuation */
  {
    const char *p;
    const char *next;
    gunichar ch;

    gdk_rgba_parse (&rgba, "#DCF3FA");

    for (p = text; *p; p = next) {
      next = g_utf8_next_char (p);
      ch = g_utf8_get_char (p);

      if (g_unichar_ispunct (ch) ||
          ch == '+' ||
          ch == '&' ||
          ch == '=' ||
          ch == 0x2212) {

        attr = pango_attr_foreground_new (
            rgba.red * 65535,
            rgba.green * 65535,
            rgba.blue * 65535);

        attr->start_index = p - text;
        attr->end_index = next - text;

        pango_attr_list_change (attrs, attr);
      }
    }
  }

  gtk_label_set_attributes (label, attrs);
  pango_attr_list_unref (attrs);
}

static void
pa_color_menu_tree (GtkWidget *widget)
{
  GtkWidget *child;

  if (GTK_IS_LABEL (widget))
    pa_color_menu_label (GTK_LABEL (widget));

  for (child = gtk_widget_get_first_child (widget);
       child;
       child = gtk_widget_get_next_sibling (child))
    pa_color_menu_tree (child);
}

static void
pa_menu_mapped (GtkWidget *widget,
                gpointer   user_data)
{
  (void) user_data;
  pa_color_menu_tree (widget);
}
