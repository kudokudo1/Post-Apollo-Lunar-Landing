/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-snapshot.h"
#include <libsecret/secret.h>
#include <stdlib.h>
#include <string.h>
#define SERVICE "org.freedesktop.secrets"
#define ROOT "/org/freedesktop/secrets"
#define SCHEMA "io.github.kudokudo1.PostApolloBrowser.Security.FormPassword"
#define OTHER "io.github.kudokudo1.PostApolloBrowser.Security.FixtureOther"
static guint passed;
static void check(gboolean condition,const char *label) {
  if (!condition) { g_printerr("FAIL: %s\n",label); exit(1); }
  g_print("PASS: %s\n",label); passed++;
}
static void seed(const char *name,const char *origin,const char *user) {
  const SecretSchema schema = { .name=name, .flags=SECRET_SCHEMA_NONE,
    .attributes={{"uri",SECRET_SCHEMA_ATTRIBUTE_STRING},{"username",SECRET_SCHEMA_ATTRIBUTE_STRING},{NULL,0}} };
  g_autoptr(GError) error=NULL;
  gboolean ok;
  if(user) ok=secret_password_store_sync(&schema,SECRET_COLLECTION_DEFAULT,"Synthetic fixture", "fixture-only",NULL,&error,"uri",origin,"username",user,NULL);
  else ok=secret_password_store_sync(&schema,SECRET_COLLECTION_DEFAULT,"Synthetic fixture", "fixture-only",NULL,&error,"uri",origin,NULL);
  if(!ok || error) {g_printerr("FAIL: disposable fixture store: %s\n",error?error->message:"no acknowledgment");exit(1);}
}
static gboolean contains(PaBwSnapshot *s,const char *origin,const char *user) {
  for(gsize i=0;i<s->count;i++) if(!g_strcmp0(s->logins[i].origin,origin)&&!g_strcmp0(s->logins[i].username,user))return TRUE;
  return FALSE;
}
static GVariant *call(GDBusConnection *bus,const char *method,GVariant *args,const char *type) {
  g_autoptr(GError) error=NULL;
  GVariant *v=g_dbus_connection_call_sync(bus,SERVICE,ROOT,"org.freedesktop.Secret.Service",method,args,G_VARIANT_TYPE(type),G_DBUS_CALL_FLAGS_NO_AUTO_START,5000,NULL,&error);
  if(!v) {g_printerr("FAIL: fixture %s: %s\n",method,error?error->message:"no response");exit(1);}
  return v;
}
static void assert_locked(GDBusConnection *bus,gsize expected) {
  GVariantBuilder attrs;
  g_variant_builder_init(&attrs,G_VARIANT_TYPE("a{ss}"));
  g_variant_builder_add(&attrs,"{ss}","xdg:schema",SCHEMA);
  g_autoptr(GVariant) result=call(bus,"SearchItems",g_variant_new("(a{ss})",&attrs),"(aoao)");
  g_autoptr(GVariant) unlocked=g_variant_get_child_value(result,0);
  g_autoptr(GVariant) locked=g_variant_get_child_value(result,1);
  check(g_variant_n_children(unlocked)==0 && g_variant_n_children(locked)==expected,"real provider reports fixture items locked");
}
int main(void) {
  g_autoptr(GError) error=NULL;
  g_autoptr(GDBusConnection) bus=g_bus_get_sync(G_BUS_TYPE_SESSION,NULL,&error);
  check(bus && !error,"private session bus connected");
  g_autoptr(PaBwSnapshot) s=pa_bw_snapshot_read(bus,SCHEMA,NULL,&error);
  check(s && !error && s->count==0,"fresh disposable keyring empty");
  g_clear_pointer(&s,pa_bw_snapshot_free);
  seed(SCHEMA,"https://EXAMPLE.invalid:443/path","Alice");
  seed(SCHEMA,"https://example.invalid:8443","bob");
  seed(SCHEMA,"http://example.invalid:80",NULL);
  seed(OTHER,"https://other.invalid","Alice");
  check(TRUE,"synthetic fixture writes acknowledged by libsecret");
  s=pa_bw_snapshot_read(bus,SCHEMA,NULL,&error);
  check(s && !error && s->count==3,"actual xdg:schema isolation and three records");
  check(contains(s,"https://example.invalid","Alice"),"real attributes normalize origin and preserve username case");
  check(contains(s,"https://example.invalid:8443","bob"),"nondefault port retained");
  check(contains(s,"http://example.invalid",NULL),"missing username retained");
  g_clear_pointer(&s,pa_bw_snapshot_free);
  s=pa_bw_snapshot_read(bus,OTHER,NULL,&error);
  check(s && !error && s->count==1 && contains(s,"https://other.invalid","Alice"),"foreign schema independent");
  g_clear_pointer(&s,pa_bw_snapshot_free);
  g_autoptr(GVariant) alias=call(bus,"ReadAlias",g_variant_new("(s)","default"),"(o)");
  const char *collection;
  g_variant_get(alias,"(&o)",&collection);
  check(strcmp(collection,"/")!=0,"disposable default collection found");
  GVariantBuilder paths;
  g_variant_builder_init(&paths,G_VARIANT_TYPE("ao"));
  g_variant_builder_add(&paths,"o",collection);
  g_autoptr(GVariant) lock=call(bus,"Lock",g_variant_new("(ao)",&paths),"(aoo)");
  g_autoptr(GVariant) locked_paths=g_variant_get_child_value(lock,0);
  const char *prompt;
  g_variant_get_child(lock,1,"&o",&prompt);
  check(!strcmp(prompt,"/") && g_variant_n_children(locked_paths)>0,"disposable collection locked without prompt");
  assert_locked(bus,3);
  s=pa_bw_snapshot_read(bus,SCHEMA,NULL,&error);
  check(s && !error && s->count==3,"real locked metadata read without unlock");
  PaBwPreviewSource candidates[]={{true,"https://example.invalid","Alice",false,false},{true,"https://example.invalid","alice",false,false},{true,"https://example.invalid:8443","bob",false,false},{true,"https://new.invalid","new",false,false}};
  PaBwPreviewEntry *plan=pa_bw_preview_build(candidates,G_N_ELEMENTS(candidates),s->logins,s->count,true);
  check(plan && plan[0].existing_conflict && !plan[1].existing_conflict && plan[2].existing_conflict && !plan[3].existing_conflict,"real locked credentials block matching import candidates");
  free(plan);
  assert_locked(bus,3);
  g_print("PASS: %u disposable keyring checks; no host credential service accessed\n",passed);
  return 0;
}
