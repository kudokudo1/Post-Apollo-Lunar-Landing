/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-snapshot.h"
#include <stdlib.h>
#include <string.h>
#define ROOT "/org/freedesktop/secrets"
#define SERVICE "org.freedesktop.secrets"
#define SCHEMA "io.github.kudokudo1.PostApolloBrowser.Security.FormPassword"
#define ITEM(n) ROOT "/collection/fixture/" n
static const char service_xml[] = "<node><interface name='org.freedesktop.Secret.Service'>"
  "<method name='SearchItems'><arg type='a{ss}' direction='in'/><arg type='ao' direction='out'/>"
  "<arg type='ao' direction='out'/></method></interface></node>";
static const char item_xml[] = "<node><interface name='org.freedesktop.Secret.Item'>"
  "<property name='Attributes' type='a{ss}' access='read'/></interface></node>";
static guint changed, passed;
static void check(gboolean condition,const char *label)
{
  if (!condition) { g_printerr("FAIL: %s\n",label); exit(1); }
  g_print("PASS: %s\n",label); passed++;
}
static void method(GDBusConnection *bus,const gchar *sender,const gchar *path,
    const gchar *iface,const gchar *name,GVariant *parameters,GDBusMethodInvocation *inv,gpointer data)
{
  GVariantBuilder u,l;
  g_autoptr(GVariant) dict=NULL;
  const char *schema=NULL;
  (void)bus;(void)sender;(void)path;(void)iface;(void)data;
  g_variant_get(parameters,"(@a{ss})",&dict);
  if (strcmp(name,"SearchItems") || !g_variant_lookup(dict,"xdg:schema","&s",&schema) ||
      g_variant_n_children(dict)!=1) {
    g_dbus_method_invocation_return_error_literal(inv,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"invalid fixture query");return;
  }
  if (!strcmp(schema,"fail")) {
    g_dbus_method_invocation_return_error_literal(inv,G_IO_ERROR,G_IO_ERROR_FAILED,"synthetic search failure");return;
  }
  g_variant_builder_init(&u,G_VARIANT_TYPE("ao"));g_variant_builder_init(&l,G_VARIANT_TYPE("ao"));
  if (!strcmp(schema,SCHEMA)) {
    g_variant_builder_add(&u,"o",ITEM("one"));g_variant_builder_add(&l,"o",ITEM("two"));
    g_variant_builder_add(&u,"o",ITEM("missing_user"));
  } else if (!strcmp(schema,"duplicate")) {
    g_variant_builder_add(&u,"o",ITEM("one"));g_variant_builder_add(&l,"o",ITEM("one"));
  } else if (!strcmp(schema,"bad")) g_variant_builder_add(&u,"o",ITEM("bad"));
  else if (!strcmp(schema,"wrong_schema")) g_variant_builder_add(&u,"o",ITEM("one"));
  else if (!strcmp(schema,"vanished")) g_variant_builder_add(&u,"o",ITEM("vanished"));
  else if (!strcmp(schema,"changed") && changed++==0) g_variant_builder_add(&u,"o",ITEM("changed"));
  else if (!strcmp(schema,"other")) g_variant_builder_add(&u,"o",ITEM("other"));
  else if (!strcmp(schema,"too_many")) {
    for(guint i=0;i<10001;i++) { g_autofree char *p=g_strdup_printf(ROOT "/collection/fixture/i%u",i);g_variant_builder_add(&u,"o",p); }
  }
  g_dbus_method_invocation_return_value(inv,g_variant_new("(aoao)",&u,&l));
}
static GVariant *property(GDBusConnection *bus,const gchar *sender,const gchar *path,const gchar *iface,const gchar *name,GError **error,gpointer data)
{
  GVariantBuilder a;
  const char *schema=SCHEMA,*uri="https://EXAMPLE.invalid:443/old",*user="Alice";
  (void)bus;(void)sender;(void)iface;(void)data;
  if (strcmp(name,"Attributes")) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_FAILED,"unexpected property"); return NULL; }
  if (!strcmp(path,ITEM("two"))) { uri="https://example.invalid:8443";user="bob"; }
  else if (!strcmp(path,ITEM("missing_user"))) { uri="http://example.invalid:80";user=NULL; }
  else if (!strcmp(path,ITEM("bad"))) { schema="bad";uri=NULL; }
  else if (!strcmp(path,ITEM("changed"))) schema="changed";
  else if (!strcmp(path,ITEM("other"))) schema="other";
  g_variant_builder_init(&a,G_VARIANT_TYPE("a{ss}"));
  g_variant_builder_add(&a,"{ss}","xdg:schema",schema);
  if(uri)g_variant_builder_add(&a,"{ss}","uri",uri);
  if(user)g_variant_builder_add(&a,"{ss}","username",user);
  return g_variant_builder_end(&a);
}
static const GDBusInterfaceVTable service_vtable={.method_call=method};
static const GDBusInterfaceVTable item_vtable={.get_property=property};
static int serve(GDBusConnection *bus)
{
  g_autoptr(GError) error=NULL;
  g_autoptr(GDBusNodeInfo) service=g_dbus_node_info_new_for_xml(service_xml,&error);
  g_autoptr(GDBusNodeInfo) item=NULL;
  g_autoptr(GVariant) reply=NULL;
  g_autoptr(GMainLoop) loop=g_main_loop_new(NULL,FALSE);
  const char *paths[]={ITEM("one"),ITEM("two"),ITEM("missing_user"),ITEM("bad"),ITEM("changed"),ITEM("other")};
  guint32 result=0;
  if (!service) return 1;
  item=g_dbus_node_info_new_for_xml(item_xml,&error);
  if(!item || !g_dbus_connection_register_object(bus,ROOT,service->interfaces[0],&service_vtable,NULL,NULL,&error))return 1;
  for(guint i=0;i<G_N_ELEMENTS(paths);i++)
    if(!g_dbus_connection_register_object(bus,paths[i],item->interfaces[0],&item_vtable,NULL,NULL,&error))return 1;
  reply=g_dbus_connection_call_sync(bus,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","RequestName",
    g_variant_new("(su)",SERVICE,4u),G_VARIANT_TYPE("(u)"),G_DBUS_CALL_FLAGS_NONE,5000,NULL,&error);
  if(reply)g_variant_get(reply,"(u)",&result);
  if(result!=1 || !g_file_set_contents("mock-ready","ready",-1,&error))return 1;
  g_main_loop_run(loop);return 0;
}
static void reject(GDBusConnection *bus,const char *schema,const char *label)
{
  g_autoptr(GError) error=NULL;
  g_autoptr(PaBwSnapshot) s=pa_bw_snapshot_read(bus,schema,NULL,&error);
  check(!s && error,label);
}
int main(int argc,char **argv)
{
  g_autoptr(GError) error=NULL;
  g_autoptr(GDBusConnection) bus=g_bus_get_sync(G_BUS_TYPE_SESSION,NULL,&error);
  g_autoptr(PaBwSnapshot) s=NULL;
  g_autoptr(GCancellable) cancel=g_cancellable_new();
  PaBwPreviewEntry *plan=NULL;
  PaBwPreviewSource src[]={{true,"https://example.invalid","Alice",false,false},
    {true,"https://example.invalid:8443","bob",false,false},
    {true,"https://example.invalid","alice",false,false}};
  gboolean missing_user=FALSE;
  if(!bus || argc!=2)return 1;
  if(!strcmp(argv[1],"--serve"))return serve(bus);
  if(!strcmp(argv[1],"--absent")){reject(bus,SCHEMA,"missing provider refused without activation");return 0;}
  s=pa_bw_snapshot_read(bus,SCHEMA,NULL,&error);
  check(s && !error && s->count==3,"locked and unlocked metadata both included");
  for(gsize i=0;i<s->count;i++)if(!s->logins[i].username && !strcmp(s->logins[i].origin,"http://example.invalid"))missing_user=TRUE;
  check(missing_user,"missing username retained and HTTP default port normalized");
  plan=pa_bw_preview_build(src,G_N_ELEMENTS(src),s->logins,s->count,true);
  check(plan && plan[0].existing_conflict && plan[1].existing_conflict && !plan[2].existing_conflict,"normalized origin, locked conflict, exact username case");free(plan);
  g_clear_pointer(&s,pa_bw_snapshot_free);
  s=pa_bw_snapshot_read(bus,"other",NULL,&error);check(s && !error && s->count==1,"explicit schema isolation");
  g_clear_pointer(&s,pa_bw_snapshot_free);
  s=pa_bw_snapshot_read(bus,"empty",NULL,&error);check(s && !error && s->count==0,"complete empty snapshot accepted");
  g_clear_pointer(&s,pa_bw_snapshot_free);
  reject(bus,"fail","search failure refuses entire snapshot");reject(bus,"duplicate","duplicate path across lock states refused");
  reject(bus,"bad","missing origin refuses entire snapshot");reject(bus,"wrong_schema","mismatched schema refused");
  reject(bus,"vanished","disappeared item refuses entire snapshot");reject(bus,"changed","changed item set refuses snapshot");
  reject(bus,"too_many","item count limit enforced");reject(bus,"","empty schema refused");
  g_cancellable_cancel(cancel);s=pa_bw_snapshot_read(bus,SCHEMA,cancel,&error);
  check(!s && g_error_matches(error,G_IO_ERROR,G_IO_ERROR_CANCELLED),"cancelled query refused");
  g_print("PASS: %u mock Secret Service checks; no real credential storage accessed\n",passed);return 0;
}
