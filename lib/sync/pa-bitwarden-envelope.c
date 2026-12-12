/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-envelope.h"
#include "pa-bitwarden-crypto.h"
#include <json-glib/json-glib.h>
#include <string.h>

#define MAX_ENVELOPE (24u * 1024u * 1024u)

typedef struct { GHashTable *seen; gboolean duplicate; } Keys;

/* Export envelope is a flat JSON object. Bound tokens and nesting before
 * parsing, and reject literal/escaped NUL and oversized numeric tokens. */
static gboolean preflight (const guint8 *p, gsize n)
{
  gboolean quoted = FALSE;
  guint braces = 0, strings = 0, digits = 0;
  if (!n || n > MAX_ENVELOPE || memchr (p, 0, n) ||
      !g_utf8_validate ((const char *)p, n, NULL)) return FALSE;
  for (gsize i = 0; i < n; i++) {
    guint8 c = p[i];
    if (quoted) {
      if (c == '\\') {
        if (++i >= n) return FALSE;
        if (p[i] == 'u' && n-i >= 5 && !memcmp (p+i+1, "0000", 4)) return FALSE;
      } else if (c == '"') quoted = FALSE;
      continue;
    }
    if (c >= '0' && c <= '9') { if (++digits > 10) return FALSE; }
    else digits = 0;
    if (c == '"') { quoted = TRUE; if (++strings > 32) return FALSE; }
    else if (c == '{') { if (++braces != 1) return FALSE; }
    else if (c == '}') { if (braces != 1) return FALSE; braces++; }
    else if (c == '[' || c == ']') return FALSE;
  }
  return !quoted && braces == 2;
}

static void on_member (JsonParser *parser, JsonObject *object, const char *name, gpointer data)
{
  Keys *k = data;
  (void)parser; (void)object;
  if (!g_hash_table_add (k->seen, g_strdup (name))) k->duplicate = TRUE;
}
static gboolean typed (JsonNode *n, GType t)
{ return n && JSON_NODE_HOLDS_VALUE (n) && json_node_get_value_type (n) == t; }
static gboolean is_true (JsonObject *o, const char *name)
{
  JsonNode *n = json_object_get_member (o, name);
  return typed (n, G_TYPE_BOOLEAN) && json_node_get_boolean (n);
}
static const char *get_string (JsonObject *o, const char *name)
{
  JsonNode *n = json_object_get_member (o, name);
  return typed (n, G_TYPE_STRING) ? json_node_get_string (n) : NULL;
}
static gboolean get_uint (JsonObject *o, const char *name, gboolean optional, unsigned *out)
{
  JsonNode *n = json_object_get_member (o, name);
  gint64 v;
  if (optional && (!n || JSON_NODE_HOLDS_NULL (n))) { *out=0; return TRUE; }
  if (!typed (n, G_TYPE_INT64)) return FALSE;
  v = json_node_get_int (n);
  if (v < 0 || (guint64)v > G_MAXUINT) return FALSE;
  *out = (unsigned)v;
  return TRUE;
}
static gboolean known_members (JsonObject *o)
{
  const char *allowed[] = {"encrypted", "passwordProtected", "salt", "kdfType", "kdfIterations", "kdfMemory", "kdfParallelism", "encKeyValidation_DO_NOT_EDIT", "data", NULL};
  GList *members = json_object_get_members (o);
  gboolean ok = TRUE;
  for (GList *l=members; l; l=l->next)
    if (!g_strv_contains (allowed, l->data)) { ok=FALSE; break; }
  g_list_free (members);
  return ok;
}

static PaBwOpenResult open_bytes (const guint8 *data, gsize length,
                                  const guint8 *password, gsize password_len,
                                  GCancellable *cancel, GPtrArray **rows)
{
  g_autoptr(JsonParser) parser = NULL;
  Keys keys = {0};
  gboolean loaded;
  JsonNode *root;
  JsonObject *obj;
  unsigned kdf, rounds, mem, lanes;
  const char *salt, *validation, *cipher;
  PaBwPlaintext plain = {0};
  PaBwResult result;
  GPtrArray *parsed;
  if (!preflight (data,length)) return PA_BW_OPEN_FORMAT;
  parser=json_parser_new ();
  json_parser_set_strict (parser, TRUE);
  keys.seen=g_hash_table_new_full (g_str_hash,g_str_equal,g_free,NULL);
  g_signal_connect (parser,"object-member",G_CALLBACK(on_member),&keys);
  loaded=json_parser_load_from_data (parser,(const char *)data,length,NULL);
  g_signal_handlers_disconnect_by_data (parser,&keys);
  g_hash_table_unref (keys.seen);
  if (!loaded || keys.duplicate) return PA_BW_OPEN_FORMAT;
  root=json_parser_get_root (parser);
  if (!root || !JSON_NODE_HOLDS_OBJECT(root)) return PA_BW_OPEN_FORMAT;
  obj=json_node_get_object (root);
  if (!is_true(obj,"encrypted") || !is_true(obj,"passwordProtected") || !known_members(obj))
    return PA_BW_OPEN_FORMAT;
  if (!get_uint(obj,"kdfType",FALSE,&kdf) || !get_uint(obj,"kdfIterations",FALSE,&rounds))
    return PA_BW_OPEN_FORMAT;
  if (kdf > 1) return PA_BW_OPEN_UNSUPPORTED;
  if (!get_uint(obj,"kdfMemory",kdf==0,&mem) || !get_uint(obj,"kdfParallelism",kdf==0,&lanes))
    return PA_BW_OPEN_FORMAT;
  salt=get_string(obj,"salt"); validation=get_string(obj,"encKeyValidation_DO_NOT_EDIT"); cipher=get_string(obj,"data");
  if (!salt || !validation || !cipher) return PA_BW_OPEN_FORMAT;
  if (g_cancellable_is_cancelled(cancel)) return PA_BW_OPEN_CANCELLED;
  result=pa_bw_decrypt_with_kdf(kdf,rounds,mem,lanes,salt,password,password_len,validation,cipher,&plain);
  if (g_cancellable_is_cancelled(cancel)) { pa_bw_plaintext_clear(&plain); return PA_BW_OPEN_CANCELLED; }
  if (result != PA_BW_OK) {
    pa_bw_plaintext_clear(&plain);
    if (result==PA_BW_AUTH_FAILED) return PA_BW_OPEN_AUTH;
    if (result==PA_BW_UNSUPPORTED_KDF) return PA_BW_OPEN_UNSUPPORTED;
    if (result==PA_BW_INVALID) return PA_BW_OPEN_FORMAT;
    return PA_BW_OPEN_CRYPTO;
  }
  parsed=pa_bw_parse_records(plain.bytes,plain.length);
  pa_bw_plaintext_clear(&plain);
  if (!parsed) return PA_BW_OPEN_PAYLOAD;
  if (g_cancellable_is_cancelled(cancel)) { g_ptr_array_unref(parsed); return PA_BW_OPEN_CANCELLED; }
  *rows=parsed;
  return PA_BW_OPEN_OK;
}
PaBwOpenResult pa_bw_open_stream(GInputStream *stream,const guint8 *password,gsize password_len,GCancellable *cancel,GPtrArray **rows)
{
  g_autoptr(GByteArray) bytes=NULL;
  guint8 chunk[16384];
  gssize got;
  PaBwOpenResult result;
  if (!G_IS_INPUT_STREAM(stream) || !password || !password_len || password_len>4096 || !rows || *rows)
    return PA_BW_OPEN_FORMAT;
  if (g_cancellable_is_cancelled(cancel)) return PA_BW_OPEN_CANCELLED;
  bytes=g_byte_array_new();
  while ((got=g_input_stream_read(stream,chunk,sizeof chunk,cancel,NULL))>0) {
    if ((gsize)got>MAX_ENVELOPE-bytes->len) { result=PA_BW_OPEN_LIMIT; goto done; }
    g_byte_array_append(bytes,chunk,(guint)got);
  }
  if (g_cancellable_is_cancelled(cancel)) result=PA_BW_OPEN_CANCELLED;
  else if (got<0) result=PA_BW_OPEN_IO;
  else result=open_bytes(bytes->data,bytes->len,password,password_len,cancel,rows);
done:
  /* Best effort for rejected plaintext inputs as well as encrypted files. */
  for (gsize i=0; i<bytes->len; i++) ((volatile guint8 *)bytes->data)[i]=0;
  for (gsize i=0; i<sizeof chunk; i++) ((volatile guint8 *)chunk)[i]=0;
  return result;
}
