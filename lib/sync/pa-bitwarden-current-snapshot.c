/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-current-snapshot.h"
#include <libsecret/secret.h>
/* P5c.7a compatibility probe only: the installed 0.21.8.2 backend
 * header is not included by secret.h, even with the unstable opt-in.
 * Scope the upstream inclusion guard to this one header; do not alter
 * SDK headers, invent declarations, or set SECRET_COMPILATION globally.
 * This is not a supported public-header integration contract. */
#ifndef SECRET_TYPE_BACKEND
# ifdef SECRET_COMPILATION
#  error Unexpected global libsecret compilation mode
# endif
# define SECRET_COMPILATION
# include <libsecret/secret-backend.h>
# undef SECRET_COMPILATION
#endif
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
static PaBwSnapshot *file_snapshot(GCancellable *cancel,GError **error) {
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
    if (!SECRET_IS_RETRIEVABLE(p->data) || strcmp(G_OBJECT_TYPE_NAME(p->data),"SecretFileItem")) goto invalid;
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

/* Inspect the backend selected by libsecret, including for an empty store.
 * Never infer it from service visibility or fall back after a failed read. */
typedef struct {
  gboolean done;
  SecretBackend *backend;
  GError *error;
} BackendResult;

static void backend_ready(GObject *source, GAsyncResult *result, gpointer data)
{
  BackendResult *r = data;
  (void)source;
  r->backend = secret_backend_get_finish(result, &r->error);
  r->done = TRUE;
}

PaBwSnapshot *pa_bw_snapshot_current(const char *schema, GCancellable *cancel, GError **error)
{
  g_autoptr(GMainContext) context = NULL;
  g_autoptr(GDBusConnection) bus = NULL;
  BackendResult r = {0};
  PaBwSnapshot *out = NULL;
  const char *override = g_getenv("SECRET_BACKEND");
  if (!schema || !*schema || strlen(schema)>256 ||
      (override && *override && strcmp(override,"file") && strcmp(override,"service"))) {
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"Unsupported credential backend configuration");
    return NULL;
  }
  if (g_file_test("/.flatpak-info",G_FILE_TEST_EXISTS) &&
      ((override && *override) || g_getenv("SECRET_FILE_TEST_PATH") || g_getenv("SECRET_FILE_TEST_PASSWORD"))) {
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_PERMISSION_DENIED,"Credential backend overrides are not supported in Flatpak");
    return NULL;
  }
  if (g_cancellable_set_error_if_cancelled(cancel,error)) return NULL;
  /* P5c.7c diagnostic: initialize through libsecret's normal password API
   * before borrowing an additional reference with the backend getter.
   * Upstream caches the first returned backend pointer without a separate
   * ref; directly releasing that first result can leave a dangling cache.
   * This randomized, metadata-only query is NOT the conflict snapshot.
   * Never unlock items or load secret values here. Never fall back on error. */
  {
    g_autoptr(GHashTable) probe = g_hash_table_new(g_str_hash,g_str_equal);
    g_autofree char *nonce = g_uuid_string_random();
    g_autoptr(GError) local = NULL;
    GList *matches;
    g_hash_table_insert(probe,(gpointer)"pa-backend-init-probe",nonce);
    matches=secret_password_searchv_sync(NULL,probe,SECRET_SEARCH_ALL,cancel,&local);
    if (local || matches) {
      g_list_free_full(matches,g_object_unref);
      if (local) g_propagate_error(error,g_steal_pointer(&local));
      else g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"Unexpected backend initialization match");
      return NULL;
    }
  }
  if (g_cancellable_set_error_if_cancelled(cancel,error)) return NULL;
  context = g_main_context_new();
  g_main_context_push_thread_default(context);
  secret_backend_get(SECRET_BACKEND_NONE,cancel,backend_ready,&r);
  while (!r.done) g_main_context_iteration(context,TRUE);
  g_main_context_pop_thread_default(context);
  if (!r.backend || r.error) {
    if (r.backend) g_object_unref(r.backend);
    if (r.error) g_propagate_error(error,r.error);
    else g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_FAILED,"Credential backend unavailable");
    return NULL;
  }
  if (!strcmp(G_OBJECT_TYPE_NAME(r.backend),"SecretFileBackend")) {
    out = file_snapshot(cancel,error);
  } else if (SECRET_IS_SERVICE(r.backend)) {
    bus = g_bus_get_sync(G_BUS_TYPE_SESSION,cancel,error);
    if (bus) out = pa_bw_snapshot_read(bus,schema,cancel,error);
  } else {
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_NOT_SUPPORTED,"Unknown credential backend");
  }
  g_object_unref(r.backend);
  return out;
}
