/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-snapshot.h"
#include <string.h>
#define SERVICE "org.freedesktop.secrets"
#define ROOT "/org/freedesktop/secrets"
#define MAX_ITEMS 10000u
#define MAX_METADATA (16u * 1024u * 1024u)
#define DEADLINE (30 * G_TIME_SPAN_SECOND)

static void invalid(GError **error)
{
  g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                      "Credential metadata snapshot incomplete");
}

static GVariant *call(GDBusConnection *bus, const char *owner, const char *path,
                      const char *iface, const char *method, GVariant *args,
                      const GVariantType *type, gint64 deadline,
                      GCancellable *cancel, GError **error)
{
  gint64 remain = deadline - g_get_monotonic_time();
  if (remain <= 0) {
    if (args) g_variant_unref(g_variant_ref_sink(args));
    g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                        "Credential metadata snapshot timed out");
    return NULL;
  }
  return g_dbus_connection_call_sync(bus, owner, path, iface, method, args, type,
       G_DBUS_CALL_FLAGS_NO_AUTO_START, (gint)CLAMP(remain/1000, 1, 5000), cancel, error);
}

static char *owner_name(GDBusConnection *bus, gint64 deadline,
                        GCancellable *cancel, GError **error)
{
  g_autoptr(GVariant) reply = call(bus,"org.freedesktop.DBus","/org/freedesktop/DBus",
      "org.freedesktop.DBus","GetNameOwner",g_variant_new("(s)",SERVICE),
      G_VARIANT_TYPE("(s)"),deadline,cancel,error);
  char *name = NULL;
  if (reply) g_variant_get(reply,"(s)",&name);
  return name;
}

static GHashTable *search(GDBusConnection *bus, const char *owner, const char *schema,
                          gint64 deadline, GCancellable *cancel, GError **error)
{
  GVariantBuilder attrs;
  g_autoptr(GVariant) reply = NULL;
  g_autoptr(GHashTable) paths = g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
  g_variant_builder_init(&attrs,G_VARIANT_TYPE("a{ss}"));
  g_variant_builder_add(&attrs,"{ss}","xdg:schema",schema);
  reply = call(bus,owner,ROOT,"org.freedesktop.Secret.Service","SearchItems",
        g_variant_new("(a{ss})",&attrs),G_VARIANT_TYPE("(aoao)"),deadline,cancel,error);
  if (!reply) return NULL;
  for (guint i=0;i<2;i++) {
    g_autoptr(GVariant) array = g_variant_get_child_value(reply,i);
    GVariantIter iter;
    const char *path;
    if (g_variant_n_children(array)>MAX_ITEMS-g_hash_table_size(paths)) { invalid(error); return NULL; }
    g_variant_iter_init(&iter,array);
    while(g_variant_iter_next(&iter,"&o",&path)) {
      if (!strcmp(path,"/") || strlen(path)>2048 || g_hash_table_contains(paths,path)) {
        invalid(error); return NULL;
      }
      g_hash_table_add(paths,g_strdup(path));
    }
  }
  return g_steal_pointer(&paths);
}

/* Canonicalize web origins conservatively. Paths and queries on old records
 * are ignored for conflict checking, never used to broaden actual autofill. */
static char *normalize(const char *origin)
{
  g_autoptr(GUri) uri = NULL;
  g_autofree char *host = NULL;
  const char *scheme;
  gint port;
  if (!origin || !*origin || strlen(origin)>2048) return NULL;
  uri = g_uri_parse(origin,G_URI_FLAGS_NONE,NULL);
  if (!uri || !(scheme=g_uri_get_scheme(uri))) return NULL;
  if (g_ascii_strcasecmp(scheme,"https") && g_ascii_strcasecmp(scheme,"http"))
    return g_strdup(origin); /* non-web schemes cannot match HTTPS candidates */
  if (!g_uri_get_host(uri) || !*g_uri_get_host(uri) || g_uri_get_userinfo(uri)) return NULL;
  host = g_ascii_strdown(g_uri_get_host(uri),-1);
  port = g_uri_get_port(uri);
  if (port==0 || port>65535) return NULL;
  if ((!g_ascii_strcasecmp(scheme,"https") && port==443) ||
      (!g_ascii_strcasecmp(scheme,"http") && port==80)) port=-1;
  return g_uri_join(G_URI_FLAGS_NONE,!g_ascii_strcasecmp(scheme,"https")?"https":"http",
                    NULL,host,port,"",NULL,NULL);
}

void pa_bw_snapshot_free(PaBwSnapshot *s)
{
  if (!s) return;
  for (gsize i=0;i<s->count;i++) {
    g_free((char*)s->logins[i].origin);
    g_free((char*)s->logins[i].username);
  }
  g_free(s->logins);
  g_free(s);
}

PaBwSnapshot *pa_bw_snapshot_read(GDBusConnection *bus, const char *schema,
                                  GCancellable *cancel, GError **error)
{
  gint64 deadline = g_get_monotonic_time()+DEADLINE;
  g_autofree char *owner = NULL;
  g_autofree char *final_owner = NULL;
  g_autoptr(GHashTable) paths = NULL;
  g_autoptr(GHashTable) final_paths = NULL;
  g_autoptr(PaBwSnapshot) out = NULL;
  GHashTableIter iter;
  gpointer path;
  gsize total=0;
  if (!bus || !schema || !*schema || strlen(schema)>256) { invalid(error); return NULL; }
  if (g_cancellable_set_error_if_cancelled(cancel,error)) return NULL;
  owner=owner_name(bus,deadline,cancel,error);
  if (!owner) return NULL;
  paths=search(bus,owner,schema,deadline,cancel,error);
  if (!paths) return NULL;
  out=g_new0(PaBwSnapshot,1);
  out->logins=g_new0(PaBwExistingLogin,g_hash_table_size(paths));
  g_hash_table_iter_init(&iter,paths);
  while(g_hash_table_iter_next(&iter,&path,NULL)) {
    g_autoptr(GVariant) reply = call(bus,owner,path,"org.freedesktop.DBus.Properties","Get",
        g_variant_new("(ss)","org.freedesktop.Secret.Item","Attributes"),
        G_VARIANT_TYPE("(v)"),deadline,cancel,error);
    g_autoptr(GVariant) wrapper=NULL;
    g_autoptr(GVariant) attrs=NULL;
    g_autoptr(GHashTable) seen=g_hash_table_new(g_str_hash,g_str_equal);
    GVariantIter ai;
    const char *key,*value,*stored_schema=NULL,*origin=NULL,*user=NULL;
    g_autofree char *canonical=NULL;
    if (!reply) return NULL;
    wrapper=g_variant_get_child_value(reply,0);
    attrs=g_variant_get_variant(wrapper);
    if (!g_variant_is_of_type(attrs,G_VARIANT_TYPE("a{ss}")) ||
        g_variant_get_size(attrs)>MAX_METADATA-total || g_variant_n_children(attrs)>128) {
      invalid(error); return NULL;
    }
    total+=g_variant_get_size(attrs);
    g_variant_iter_init(&ai,attrs);
    while(g_variant_iter_next(&ai,"{&s&s}",&key,&value)) {
      if (!g_hash_table_add(seen,(gpointer)key)) { invalid(error); return NULL; }
      if (!strcmp(key,"xdg:schema")) stored_schema=value;
      else if (!strcmp(key,"uri")) origin=value;
      else if (!strcmp(key,"username")) user=value;
    }
    if (g_strcmp0(stored_schema,schema) || (user && strlen(user)>1024) ||
        !(canonical=normalize(origin))) { invalid(error); return NULL; }
    out->logins[out->count].origin=g_steal_pointer(&canonical);
    out->logins[out->count].username=g_strdup(user);
    out->count++;
  }
  final_paths=search(bus,owner,schema,deadline,cancel,error);
  if (!final_paths) return NULL;
  if (g_hash_table_size(final_paths)!=g_hash_table_size(paths)) { invalid(error); return NULL; }
  g_hash_table_iter_init(&iter,paths);
  while(g_hash_table_iter_next(&iter,&path,NULL))
    if (!g_hash_table_contains(final_paths,path)) { invalid(error); return NULL; }
  final_owner=owner_name(bus,deadline,cancel,error);
  if (!final_owner) return NULL;
  if (strcmp(owner,final_owner)) { invalid(error); return NULL; }
  if (g_cancellable_set_error_if_cancelled(cancel,error)) return NULL;
  return g_steal_pointer(&out);
}
