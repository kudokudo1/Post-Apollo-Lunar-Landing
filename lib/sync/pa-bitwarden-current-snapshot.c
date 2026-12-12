/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-current-snapshot.h"
#include <libsecret/secret.h>
#include <string.h>
static char *canonical(const char *origin) {
  g_autoptr(GUri) u=NULL;
  g_autofree char *host=NULL;
  const char *scheme;
  gboolean https;
  int port;
  if (!origin || !*origin || strlen(origin)>2048) return NULL;
  u=g_uri_parse(origin,G_URI_FLAGS_NONE,NULL);
  if (!u || !g_uri_get_scheme(u) || !g_uri_get_host(u) || !*g_uri_get_host(u) || g_uri_get_userinfo(u)) return NULL;
  scheme=g_uri_get_scheme(u);
  if (g_ascii_strcasecmp(scheme,"http") && g_ascii_strcasecmp(scheme,"https")) return NULL;
  https=!g_ascii_strcasecmp(scheme,"https");
  host=g_ascii_strdown(g_uri_get_host(u),-1);
  port=g_uri_get_port(u);
  if (port==0 || port>65535) return NULL;
  if (port==(https?443:80)) port=-1;
  return g_uri_join(G_URI_FLAGS_NONE,https?"https":"http",NULL,host,port,"",NULL,NULL);
}
static PaBwSnapshot *public_snapshot(GCancellable *cancel,GError **error) {
  g_autoptr(GHashTable) empty=g_hash_table_new(g_str_hash,g_str_equal);
  g_autoptr(GError) local=NULL;
  g_autoptr(PaBwSnapshot) snapshot=NULL;
  GList *rows=NULL;
  gsize bytes=0;
  guint n;
  if (g_cancellable_set_error_if_cancelled(cancel,error)) return NULL;
  rows=secret_password_searchv_sync(NULL,empty,SECRET_SEARCH_ALL,cancel,&local);
  if (local) {g_list_free_full(rows,g_object_unref);g_propagate_error(error,g_steal_pointer(&local));return NULL;}
  n=g_list_length(rows);
  if(n>10000) goto invalid;
  snapshot=g_new0(PaBwSnapshot,1);
  snapshot->logins=g_new0(PaBwExistingLogin,n);
  for (GList *p=rows;p;p=p->next) {
    g_autoptr(GHashTable) attrs=NULL;
    g_autofree char *have=NULL;
    GHashTableIter iter; gpointer k,v;
    const char *stored_user;
    if (g_cancellable_set_error_if_cancelled(cancel,error)) {g_list_free_full(rows,g_object_unref);return NULL;}
    if (!SECRET_IS_RETRIEVABLE(p->data) || SECRET_IS_ITEM(p->data)) goto invalid;
    attrs=secret_retrievable_get_attributes(SECRET_RETRIEVABLE(p->data));
    if (!attrs || g_hash_table_size(attrs)>128) goto invalid;
    g_hash_table_iter_init(&iter,attrs);
    while(g_hash_table_iter_next(&iter,&k,&v)) {
      gsize len;
      if (!k || !v) goto invalid;
      len=strlen(k)+strlen(v);
      if (len>16u*1024u*1024u-bytes) goto invalid;
      bytes+=len;
    }
    have=canonical(g_hash_table_lookup(attrs,"uri"));
    stored_user=g_hash_table_lookup(attrs,"username");
    if (!have || !stored_user || !*stored_user || strlen(stored_user)>1024 || !g_utf8_validate(stored_user,-1,NULL)) goto invalid;
    snapshot->logins[snapshot->count].origin=g_steal_pointer(&have);
    snapshot->logins[snapshot->count].username=g_strdup(stored_user);
    snapshot->count++;
  }
  g_list_free_full(rows,g_object_unref);
  if (g_cancellable_set_error_if_cancelled(cancel,error)) return NULL;
  return g_steal_pointer(&snapshot);
invalid:
  g_list_free_full(rows,g_object_unref);
  g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"Credential metadata unavailable or incomplete");return NULL;
}

/* Restricted portal policy: never enumerate a shared keyring. The policy
 * is intentionally narrower than libsecret's backend selection. No fallback. */
static gboolean context_allowed(GKeyFile *info,const char *key,const char * const *allowed) {
  g_autofree char *raw=NULL;
  g_auto(GStrv) parts=NULL;
  g_autoptr(GError) local=NULL;
  if (!g_key_file_has_key(info,"Context",key,NULL)) return TRUE;
  raw=g_key_file_get_string(info,"Context",key,&local);
  if (!raw || local) return FALSE;
  parts=g_strsplit(raw,";",-1);
  for (guint i=0;parts[i];i++) {
    gboolean ok=FALSE;
    if (!*parts[i]) continue;
    for (guint j=0;allowed[j];j++) if (!strcmp(parts[i],allowed[j])) ok=TRUE;
    if (!ok) return FALSE;
  }
  return TRUE;
}
static gboolean metadata_allowed(GKeyFile *info) {
  const char *none[]={NULL};
  const char *shared[]={"ipc",NULL};
  const char *sockets[]={"wayland","fallback-x11","x11","pulseaudio",NULL};
  const char *devices[]={"dri",NULL};
  return !g_key_file_has_group(info,"Session Bus Policy") &&
         !g_key_file_has_group(info,"System Bus Policy") &&
         context_allowed(info,"filesystems",none) && context_allowed(info,"persistent",none) &&
         context_allowed(info,"features",none) && context_allowed(info,"shared",shared) &&
         context_allowed(info,"sockets",sockets) && context_allowed(info,"devices",devices);
}
static gboolean portal_allowed(GCancellable *cancel,GError **error) {
  g_autoptr(GKeyFile) info=g_key_file_new();
  g_autofree char *name=NULL,*expected=NULL;
  g_autoptr(GDBusConnection) bus=NULL;
  g_autoptr(GVariant) active=NULL,props=NULL,boxed=NULL,version=NULL;
  g_autoptr(GVariant) names=NULL,list=NULL;
  GVariantIter iter;
  const char *entry;
  gboolean owner=FALSE;
  if (g_cancellable_set_error_if_cancelled(cancel,error)) return FALSE;
  if (g_getenv("SECRET_BACKEND") || g_getenv("SECRET_FILE_TEST_PATH") ||
      g_getenv("SECRET_FILE_TEST_PASSWORD") || g_getenv("SNAP_NAME")) goto denied;
  if (!g_key_file_load_from_file(info,"/.flatpak-info",G_KEY_FILE_NONE,NULL) || !metadata_allowed(info)) goto denied;
  name=g_key_file_get_string(info,"Application","name",NULL);
  if (!name || !g_application_id_is_valid(name)) goto denied;
  expected=g_build_filename(g_get_home_dir(),".var","app",name,"data",NULL);
  if (g_strcmp0(g_getenv("XDG_DATA_HOME"),expected) || g_strcmp0(g_get_user_data_dir(),expected)) goto denied;
  bus=g_bus_get_sync(G_BUS_TYPE_SESSION,cancel,error);
  if (!bus) return FALSE;
  active=g_dbus_connection_call_sync(bus,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","NameHasOwner",g_variant_new("(s)","org.freedesktop.secrets"),G_VARIANT_TYPE("(b)"),G_DBUS_CALL_FLAGS_NONE,5000,cancel,error);
  if (!active) return FALSE;
  g_variant_get(active,"(b)",&owner);
  if (owner) goto denied;
  names=g_dbus_connection_call_sync(bus,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","ListActivatableNames",NULL,G_VARIANT_TYPE("(as)"),G_DBUS_CALL_FLAGS_NONE,5000,cancel,error);
  if (!names) return FALSE;
  list=g_variant_get_child_value(names,0);
  g_variant_iter_init(&iter,list);
  while (g_variant_iter_next(&iter,"&s",&entry)) if (!strcmp(entry,"org.freedesktop.secrets")) goto denied;
  props=g_dbus_connection_call_sync(bus,"org.freedesktop.portal.Desktop","/org/freedesktop/portal/desktop","org.freedesktop.DBus.Properties","Get",g_variant_new("(ss)","org.freedesktop.portal.Secret","version"),G_VARIANT_TYPE("(v)"),G_DBUS_CALL_FLAGS_NONE,5000,cancel,error);
  if (!props) return FALSE;
  boxed=g_variant_get_child_value(props,0);
  version=g_variant_get_variant(boxed);
  if (!g_variant_is_of_type(version,G_VARIANT_TYPE_UINT32) || g_variant_get_uint32(version)<1) goto denied;
  if (g_cancellable_set_error_if_cancelled(cancel,error)) return FALSE;
  return TRUE;
 denied:
  g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_PERMISSION_DENIED,"Credential migration requires a restricted Flatpak Secret portal environment");
  return FALSE;
}
PaBwSnapshot *pa_bw_snapshot_current(const char *schema, GCancellable *cancel, GError **error)
{
  if (!schema || !*schema || strlen(schema)>256) {
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"Invalid credential schema");
    return NULL;
  }
  if (!portal_allowed(cancel,error)) return NULL;
  return public_snapshot(cancel,error);
}
#ifdef PA_POLICY_TEST
void pa_test_policy_metadata(void) {
  const char *cases[]={
    "[Context]\nshared=ipc;\nsockets=wayland;fallback-x11;pulseaudio;\ndevices=dri;\n",
    "[Context]\nfilesystems=home;\n",
    "[Context]\nsockets=session-bus;\n",
    "[Context]\nshared=network;\n",
    "[Session Bus Policy]\norg.freedesktop.secrets=talk\n",
    "[System Bus Policy]\norg.example.Service=talk\n",
    "[Context]\npersistent=.local/share;\n",
    "[Context]\nfeatures=devel;\n",
    "[Context]\ndevices=all;\n"
  };
  for (guint i=0;i<G_N_ELEMENTS(cases);i++) {
    g_autoptr(GKeyFile) f=g_key_file_new();
    if (!g_key_file_load_from_data(f,cases[i],-1,G_KEY_FILE_NONE,NULL) || metadata_allowed(f)!=(i==0))
      g_error("Policy metadata case %u failed",i);
  }
  g_print("PASS: allowed lab metadata and eight unsafe policy fixtures\n");
}
#endif
