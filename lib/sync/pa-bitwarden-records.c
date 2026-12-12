/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _DEFAULT_SOURCE
#include "pa-bitwarden-records.h"
#include <json-glib/json-glib.h>
#include <string.h>

#define MAX_BYTES (16u * 1024u * 1024u)
#define MAX_ITEMS 10000u
#define MAX_DEPTH 48u
#define MAX_TOKENS 250000u

/* Preflight only: the strict JSON library validates grammar. Bound nesting
 * and token count before allocation and reject escaped or literal NUL. */
static gboolean
bounded (const guint8 *p, gsize n)
{
  guint depth = 0, tokens = 0;
  gboolean quoted = FALSE;
  if (!p || !n || n > MAX_BYTES || memchr (p, 0, n) || !g_utf8_validate ((const char *)p, n, NULL))
    return FALSE;
  for (gsize i = 0; i < n; i++) {
    guint8 c = p[i];
    if (quoted) {
      if (c == '\\') {
        if (++i >= n) return FALSE;
        if (p[i] == 'u' && n - i >= 5 && !memcmp (p + i + 1, "0000", 4)) return FALSE;
      } else if (c == '"') quoted = FALSE;
    } else if (c == '"') {
      quoted = TRUE;
      if (++tokens > MAX_TOKENS) return FALSE;
    } else if (c == '{' || c == '[') {
      if (++depth > MAX_DEPTH || ++tokens > MAX_TOKENS) return FALSE;
    } else if (c == '}' || c == ']') {
      if (!depth) return FALSE;
      depth--;
    } else if (c == ',') {
      if (++tokens > MAX_TOKENS) return FALSE;
    }
  }
  return !quoted && !depth;
}

typedef struct { GHashTable *objects; gboolean duplicate; } KeyCheck;

static void
member_seen (JsonParser *parser, JsonObject *object, const char *name, gpointer user_data)
{
  KeyCheck *check = user_data;
  GHashTable *keys = g_hash_table_lookup (check->objects, object);
  (void)parser;
  if (!keys) {
    keys = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
    g_hash_table_insert (check->objects, object, keys);
  }
  if (!g_hash_table_add (keys, g_strdup (name))) check->duplicate = TRUE;
}

static void
object_done (JsonParser *parser, JsonObject *object, gpointer user_data)
{
  KeyCheck *check = user_data;
  (void)parser;
  g_hash_table_remove (check->objects, object);
}

static JsonNode *member (JsonObject *o, const char *key)
{
  return json_object_get_member (o, key);
}
static gboolean absent (JsonNode *n) { return !n || JSON_NODE_HOLDS_NULL (n); }
static gboolean typed (JsonNode *n, GType t) { return n && JSON_NODE_HOLDS_VALUE (n) && json_node_get_value_type (n) == t; }
static const char *string (JsonObject *o, const char *key)
{
  JsonNode *n = member (o, key);
  return typed (n, G_TYPE_STRING) ? json_node_get_string (n) : NULL;
}
static gboolean present (JsonObject *o, const char *key)
{
  JsonNode *n = member (o, key);
  if (absent (n)) return FALSE;
  if (typed (n, G_TYPE_STRING)) return *json_node_get_string (n) != '\0';
  if (JSON_NODE_HOLDS_ARRAY (n)) return json_array_get_length (json_node_get_array (n)) != 0;
  return TRUE;
}
static char *
pa_record_origin (const char *input)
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

/* Validate the full URI and reduce to a canonical HTTPS origin accepted by
 * P3e. Only ordinary domain/host/default matching may become candidates;
 * the preview must show that the original matching policy is not retained. */
static char *canonical (const char *url)
{
  g_autoptr (GUri) parsed = NULL;
  g_autofree char *prefix = NULL;
  const char *authority, *end;
  if (!url || strlen (url) > 2048 || !g_str_has_prefix (url, "https://")) return NULL;
  for (const char *p = url; *p; p++)
    if ((guchar)*p < 33 || (guchar)*p > 126 || *p == '\\') return NULL;
  parsed = g_uri_parse (url, G_URI_FLAGS_ENCODED, NULL);
  if (!parsed || g_uri_get_userinfo (parsed) || !g_uri_get_host (parsed)) return NULL;
  authority = url + 8;
  end = authority + strcspn (authority, "/?#");
  prefix = g_strndup (url, end - url);
  return pa_record_origin (prefix);
}

static void row_free (gpointer data)
{
  PaBwRow *r = data;
  if (r->password) explicit_bzero (r->password, strlen (r->password));
  if (r->username) explicit_bzero (r->username, strlen (r->username));
  g_free (r->password); g_free (r->username); g_free (r->origin); g_free (r);
}

static void classify (PaBwRow *r, JsonNode *node)
{
  JsonObject *item, *login, *entry;
  JsonNode *n;
  JsonArray *uris;
  const char *username, *password;
  gint64 match;
  GList *keys;
  r->status = PA_BW_ROW_MALFORMED;
  if (!node || !JSON_NODE_HOLDS_OBJECT (node)) return;
  item = json_node_get_object (node);
  n = member (item, "type");
  if (!typed (n, G_TYPE_INT64)) return;
  if (json_node_get_int (n) != 1) { r->status = PA_BW_ROW_NOT_LOGIN; return; }
  if (!absent (member (item, "organizationId")) || !absent (member (item, "deletedDate"))) {
    r->status = PA_BW_ROW_SHARED_OR_DELETED; return;
  }
  n = member (item, "reprompt");
  if (!absent (n) && (!typed (n, G_TYPE_INT64) || json_node_get_int (n) != 0)) {
    r->status = PA_BW_ROW_REPROMPT; return;
  }
  n = member (item, "login");
  if (!n || !JSON_NODE_HOLDS_OBJECT (n)) return;
  login = json_node_get_object (n);
  username = string (login, "username"); password = string (login, "password");
  if (!username || !*username || strlen (username) > 1024 ||
      !password || !*password || strlen (password) > 16384 ||
      !g_utf8_validate (username, -1, NULL) || !g_utf8_validate (password, -1, NULL)) return;
  n = member (login, "uris");
  if (!n || !JSON_NODE_HOLDS_ARRAY (n)) return;
  uris = json_node_get_array (n);
  if (json_array_get_length (uris) > 1) { r->status = PA_BW_ROW_MULTIPLE_URIS; return; }
  if (!json_array_get_length (uris)) { r->status = PA_BW_ROW_UNSUPPORTED_URI; return; }
  n = json_array_get_element (uris, 0);
  if (!n || !JSON_NODE_HOLDS_OBJECT (n)) return;
  entry = json_node_get_object (n);
  n = member (entry, "match");
  r->default_match = absent (n);
  if (!r->default_match) {
    if (!typed (n, G_TYPE_INT64)) return;
    match = json_node_get_int (n);
    if (match != 0 && match != 1) { r->status = PA_BW_ROW_MATCH_POLICY; return; }
  }
  r->origin = canonical (string (entry, "uri"));
  if (!r->origin) { r->status = PA_BW_ROW_UNSUPPORTED_URI; return; }
  /* All other item/login fields are outside the password-only format.
   * Count unknown future fields conservatively too. */
  keys = json_object_get_members (item);
  for (GList *l = keys; l; l = l->next) {
    const char *k = l->data;
    if (strcmp (k, "type") && strcmp (k, "login") && strcmp (k, "reprompt") && present (item, k)) r->extra_data = TRUE;
  }
  g_list_free (keys);
  keys = json_object_get_members (login);
  for (GList *l = keys; l; l = l->next) {
    const char *k = l->data;
    if (strcmp (k, "username") && strcmp (k, "password") && strcmp (k, "uris") && present (login, k)) r->extra_data = TRUE;
  }
  g_list_free (keys);
  r->username = g_strdup (username); r->password = g_strdup (password);
  r->status = PA_BW_ROW_CANDIDATE;
}

GPtrArray *pa_bw_parse_records (const guint8 *data, gsize length)
{
  g_autoptr (JsonParser) parser = NULL;
  KeyCheck check = {0};
  gboolean loaded;
  JsonNode *root, *n;
  JsonObject *obj;
  JsonArray *items;
  GPtrArray *rows;
  if (!bounded (data, length)) return NULL;
  parser = json_parser_new ();
  json_parser_set_strict (parser, TRUE);
  check.objects = g_hash_table_new_full (g_direct_hash, g_direct_equal, NULL, (GDestroyNotify)g_hash_table_unref);
  g_signal_connect (parser, "object-member", G_CALLBACK (member_seen), &check);
  g_signal_connect (parser, "object-end", G_CALLBACK (object_done), &check);
  loaded = json_parser_load_from_data (parser, (const char *)data, length, NULL);
  g_signal_handlers_disconnect_by_data (parser, &check);
  g_hash_table_unref (check.objects);
  if (!loaded || check.duplicate) return NULL;
  root = json_parser_get_root (parser);
  if (!root || !JSON_NODE_HOLDS_OBJECT (root)) return NULL;
  obj = json_node_get_object (root);
  n = member (obj, "encrypted");
  if (!typed (n, G_TYPE_BOOLEAN) || json_node_get_boolean (n)) return NULL;
  /* Reject shared export root indicators. */
  if (present (obj, "collections")) return NULL;
  n = member (obj, "items");
  if (!n || !JSON_NODE_HOLDS_ARRAY (n)) return NULL;
  items = json_node_get_array (n);
  if (json_array_get_length (items) > MAX_ITEMS) return NULL;
  rows = g_ptr_array_new_with_free_func (row_free);
  for (guint i = 0; i < json_array_get_length (items); i++) {
    PaBwRow *r = g_new0 (PaBwRow, 1);
    r->index = i;
    classify (r, json_array_get_element (items, i));
    g_ptr_array_add (rows, r);
  }
  return rows;
}
