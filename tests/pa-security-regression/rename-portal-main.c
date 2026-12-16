#define main original_write_suite_main
#include "test-pa-bitwarden-current-write.c"
#undef main
#include <libsecret/secret.h>
static void gate_portal(void) {
  g_autoptr(GKeyFile) info=g_key_file_new();
  g_autoptr(GError) err=NULL;
  g_autofree char *name=NULL, *want=NULL;
  g_autoptr(GDBusConnection) bus=NULL;
  const char *id=g_getenv("PA_PORTAL_PROBE_ID");
  check(id && !strcmp(id,"io.github.kudokudo1.PostApolloBrowser.Security"),"compiled Security test identity");
  check(g_key_file_load_from_file(info,"/.flatpak-info",G_KEY_FILE_NONE,&err),"actual Flatpak sandbox");
  name=g_key_file_get_string(info,"Application","name",NULL);
  check(name && !strcmp(name,id),"exact isolated Flatpak identity");
  check(!g_getenv("SECRET_BACKEND") && !g_getenv("SECRET_FILE_TEST_PATH") && !g_getenv("SECRET_FILE_TEST_PASSWORD"),"no backend or key override");
  want=g_build_filename(g_get_home_dir(),".var","app",id,"data",NULL);
  check(!g_strcmp0(g_getenv("XDG_DATA_HOME"),want),"app-private data directory");
  const char *keys[]={"filesystems","shared","sockets","devices","features","persistent"};
  for (guint i=0;i<G_N_ELEMENTS(keys);i++) {
    g_autofree char *v=g_key_file_get_string(info,"Context",keys[i],NULL);
    check(!strcmp(keys[i],"sockets") ? (v && !strcmp(v,"wayland;")) : (!v || !*v || !strcmp(v,";")),keys[i]);
  }
  check(!g_key_file_has_group(info,"Session Bus Policy") && !g_key_file_has_group(info,"System Bus Policy"),"no explicit bus permissions");
  bus=g_bus_get_sync(G_BUS_TYPE_SESSION,NULL,&err);
  check(bus!=NULL,"session bus available");
  const char *names[]={"org.freedesktop.secrets","org.freedesktop.portal.Desktop"};
  for (guint i=0;i<2;i++) {
    g_autoptr(GVariant) out=g_dbus_connection_call_sync(bus,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","NameHasOwner",g_variant_new("(s)",names[i]),G_VARIANT_TYPE("(b)"),G_DBUS_CALL_FLAGS_NONE,5000,NULL,&err);
    gboolean visible=FALSE;
    check(out!=NULL,"bus visibility query completed");
    g_variant_get(out,"(b)",&visible);
    check(visible==(i==1),i==0?"direct Secret Service not visible":"desktop portal visible");
  }
  {
    g_autoptr(GVariant) out=g_dbus_connection_call_sync(bus,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","ListActivatableNames",NULL,G_VARIANT_TYPE("(as)"),G_DBUS_CALL_FLAGS_NONE,5000,NULL,&err);
    check(out!=NULL,"activatable bus names query completed");
    g_autoptr(GVariant) list=g_variant_get_child_value(out,0);
    GVariantIter it;
    const char *entry;
    gboolean direct=FALSE;
    g_variant_iter_init(&it,list);
    while(g_variant_iter_next(&it,"&s",&entry)) if(!strcmp(entry,"org.freedesktop.secrets")) direct=TRUE;
    check(!direct,"direct Secret Service not activatable");
  }
}
static void recovery_done(GObject *source,GAsyncResult *result,gpointer data) {
  (void)data;
  saved=pa_password_manager_rekey_finish(EPHY_PASSWORD_MANAGER(source),result,&error);
  finished=TRUE;
  g_main_loop_quit(loop);
}
static gboolean report_query(EphyPasswordManager *manager,const char *origin,const char *user,const char *label) {
  query(manager,origin,user);
  guint n=g_list_length(found);
  gboolean exact=n==1 && !g_strcmp0(ephy_password_record_get_origin(found->data),"https://example.invalid") &&
    !g_strcmp0(ephy_password_record_get_username(found->data),"fixture") &&
    !g_strcmp0(ephy_password_record_get_password(found->data),"fictional-only");
  g_print("OBSERVE: %s: records=%u exact_fixture=%s\n",label,n,exact?"yes":"no");
  return exact;
}
int main(int argc,char **argv) {
  gboolean seed=argc==2 && !strcmp(argv[1],"seed");
  gboolean read=argc==2 && !strcmp(argv[1],"read");
  check(argc==2 && (seed || read || !strcmp(argv[1],"fresh")),"known listing diagnostic mode");
  gate_portal();
  check(!g_strcmp0(ephy_password_manager_get_password_schema()->name,SCHEMA),"compiled Security namespace");
  check(count()==(seed?0:1),seed?"initial disposable vault empty":"one fixture stored before fresh process query");
  loop=g_main_loop_new(NULL,FALSE);
  g_autoptr(EphyPasswordManager) manager=ephy_password_manager_new();
  check(manager!=NULL,"native manager constructed");
  if (read) {
    query(manager,NULL,NULL);
    gboolean renamed=g_list_length(found)==1 && !g_strcmp0(ephy_password_record_get_origin(found->data),"https://example.invalid") && !g_strcmp0(ephy_password_record_get_username(found->data),"fixture-renamed") && !g_strcmp0(ephy_password_record_get_password(found->data),"fictional-only");
    gboolean original=g_list_length(found)==1 && !g_strcmp0(ephy_password_record_get_origin(found->data),"https://example.invalid") && !g_strcmp0(ephy_password_record_get_username(found->data),"fixture") && !g_strcmp0(ephy_password_record_get_password(found->data),"fictional-only");
    g_print("RESULT: final records=%u original_exact=%d renamed_exact=%d\n",g_list_length(found),original,renamed);
    g_clear_list(&found,g_object_unref); g_clear_object(&manager); g_main_loop_unref(loop);
    return renamed?0:1;
  }
  if (seed) {
    g_autoptr(GInputStream) stream=g_memory_input_stream_new_from_data(synthetic_envelope,sizeof synthetic_envelope-1,NULL);
    g_autoptr(GPtrArray) rows=NULL;
    const char *pw="fixture-export-passphrase";
    check(pa_bw_open_stream(stream,(const guint8*)pw,strlen(pw),NULL,&rows)==PA_BW_OPEN_OK && rows && rows->len==1,"synthetic export authenticated automatically");
    g_autoptr(PaBwSnapshot) snapshot=pa_bw_snapshot_current(SCHEMA,NULL,NULL);
    check(snapshot && snapshot->count==0,"empty migration snapshot");
    PaBwPreviewEntry *plan=pa_bw_preview_from_rows(rows,snapshot->logins,snapshot->count,true);
    check(plan && pa_bw_preview_can_import(&plan[0],true,true,true),"one eligible synthetic row");
    write_case(manager,rows,&plan[0],TRUE,TRUE,TRUE,NULL,-1,"synthetic import acknowledged");
    free(plan);
  }
  g_print("OBSERVE: migration snapshot count=%u\n",count());
  gboolean targeted=report_query(manager,"https://example.invalid","fixture","targeted query before recovery");
  gboolean all_before=report_query(manager,NULL,NULL,"all-record query before recovery");
  g_clear_error(&error); finished=FALSE; saved=FALSE;
  pa_password_manager_rekey_recover_async(manager,recovery_done,NULL);
  if (!finished) g_main_loop_run(loop);
  gboolean recovered=saved && !error;
  g_print("OBSERVE: recovery acknowledgement=%s error_domain=%s error_code=%d\n",recovered?"yes":"no",error?g_quark_to_string(error->domain):"none",error?error->code:0);
  gboolean all_after=report_query(manager,NULL,NULL,"all-record query after recovery");
  gboolean target_after=report_query(manager,"https://example.invalid","fixture","targeted query after recovery");
  check(count()==1,"fixture count unchanged");
  g_print("RESULT: %s targeted=%d all_before=%d recovery=%d all_after=%d target_after=%d\n",seed?"same-process":"fresh-process",targeted,all_before,recovered,all_after,target_after);
  g_clear_list(&found,g_object_unref); g_clear_error(&error); g_clear_object(&manager); g_main_loop_unref(loop);
  return targeted && all_before && recovered && all_after && target_after ? 0 : 1;
}
