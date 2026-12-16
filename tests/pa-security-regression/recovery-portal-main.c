#define main original_write_suite_main
#include "test-pa-bitwarden-current-write.c"
#undef main
#include <libsecret/secret.h>
#include <glib/gstdio.h>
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
/* Use the real manager callback and verify the physical key independently. */
static const char *const key_names[]={ID_KEY,ORIGIN_KEY,TARGET_ORIGIN_KEY,USERNAME_KEY,USERNAME_FIELD_KEY,PASSWORD_FIELD_KEY,SERVER_TIME_MODIFIED_KEY};
static const char *import_origin="https://example.invalid";
static const char *complete_origin="https://complete.invalid";
static const char *mixed_origin="https://mixed.invalid";
static GHashTable *raw_key(EphyPasswordRecord *record) {
  g_autoptr(GHashTable) filter=g_hash_table_new(g_str_hash,g_str_equal);
  g_autoptr(GError) err=NULL;
  GList *rows;
  GHashTable *attrs;
  g_hash_table_insert(filter,(gpointer)ID_KEY,(gpointer)ephy_password_record_get_id(record));
  g_hash_table_insert(filter,(gpointer)USERNAME_KEY,(gpointer)ephy_password_record_get_username(record));
  rows=secret_password_searchv_sync(EPHY_FORM_PASSWORD_SCHEMA,filter,SECRET_SEARCH_ALL,NULL,&err);
  check(!err && g_list_length(rows)==1,"one exact native storage item for reviewed ID and username");
  attrs=secret_retrievable_get_attributes(SECRET_RETRIEVABLE(rows->data));
  check(attrs!=NULL,"native attributes readable");
  if(g_hash_table_contains(attrs,"xdg:schema"))
    check(!g_strcmp0(g_hash_table_lookup(attrs,"xdg:schema"),SCHEMA),"exact storage schema");
  g_hash_table_remove(attrs,"xdg:schema");
  g_list_free_full(rows,g_object_unref);
  return attrs;
}
static EphyPasswordRecord *verify_login(EphyPasswordManager *m,const char *origin,const char *user,const char *uf,const char *pf) {
  EphyPasswordRecord *record=NULL;
  g_autoptr(GHashTable) key=NULL;
  g_autoptr(GError) err=NULL;
  char *secret;
  query(m,NULL,NULL);
  for(GList *l=found;l;l=l->next) {
    EphyPasswordRecord *r=l->data;
    if(!g_strcmp0(ephy_password_record_get_origin(r),origin) && !g_strcmp0(ephy_password_record_get_username(r),user)) {
      check(record==NULL,"unique origin and username in native query");
      record=r;
    }
  }
  check(record && !g_strcmp0(ephy_password_record_get_target_origin(record),origin) &&
        !g_strcmp0(ephy_password_record_get_password(record),"fictional-only") &&
        !g_strcmp0(ephy_password_record_get_username_field(record),uf) &&
        !g_strcmp0(ephy_password_record_get_password_field(record),pf),"reviewed native login and optional fields exact");
  key=raw_key(record);
  check(g_hash_table_size(key)==5u+(uf!=NULL)+(pf!=NULL) &&
        !g_strcmp0(g_hash_table_lookup(key,ORIGIN_KEY),origin) &&
        !g_strcmp0(g_hash_table_lookup(key,TARGET_ORIGIN_KEY),origin) &&
        !g_strcmp0(g_hash_table_lookup(key,USERNAME_KEY),user) &&
        g_hash_table_contains(key,ID_KEY) && g_hash_table_contains(key,SERVER_TIME_MODIFIED_KEY) &&
        g_hash_table_contains(key,USERNAME_FIELD_KEY)==(uf!=NULL) &&
        g_hash_table_contains(key,PASSWORD_FIELD_KEY)==(pf!=NULL) &&
        !g_strcmp0(g_hash_table_lookup(key,USERNAME_FIELD_KEY),uf) &&
        !g_strcmp0(g_hash_table_lookup(key,PASSWORD_FIELD_KEY),pf),"physical key preserves missing versus empty attributes");
  secret=secret_password_lookupv_sync(EPHY_FORM_PASSWORD_SCHEMA,key,NULL,&err);
  check(!err && secret && !strcmp(secret,"fictional-only"),"independent physical secret exact");
  secret_password_free(secret);
  return g_object_ref(record);
}
static void recover_expect(EphyPasswordManager *m,int expected) {
  g_clear_error(&error);finished=FALSE;saved=FALSE;
  pa_password_manager_rekey_recover_async(m,recovery_done,NULL);
  if(!finished)g_main_loop_run(loop);
  g_print("OBSERVE: recover acknowledgement=%d domain=%s code=%d\n",saved,error?g_quark_to_string(error->domain):"none",error?error->code:0);
  check(expected<0 ? saved && !error : !saved && g_error_matches(error,G_IO_ERROR,expected),"expected recovery acknowledgement");
}
static void rename_expect(EphyPasswordManager *m,EphyPasswordRecord *old,const char *user,const char *uf,const char *pf) {
  g_autoptr(EphyPasswordRecord) replacement=ephy_password_record_copy(old);
  g_autoptr(EphyPasswordRecord) readback=NULL;
  g_autoptr(GHashTable) old_key=raw_key(old),new_key=NULL;
  g_autofree char *id=g_strdup(ephy_password_record_get_id(old));
  g_autofree char *stamp=g_strdup(g_hash_table_lookup(old_key,SERVER_TIME_MODIFIED_KEY));
  g_autofree char *origin=g_strdup(ephy_password_record_get_origin(old));
  ephy_password_record_set_username(replacement,user);
  g_clear_error(&error);finished=FALSE;saved=FALSE;
  pa_password_manager_rekey_async(m,old,replacement,recovery_done,NULL);
  if(!finished)g_main_loop_run(loop);
  g_print("OBSERVE: rename acknowledgement=%d domain=%s code=%d\n",saved,error?g_quark_to_string(error->domain):"none",error?error->code:0);
  check(saved && !error,"native username replacement acknowledged");
  readback=verify_login(m,origin,user,uf,pf);new_key=raw_key(readback);
  check(!g_strcmp0(id,ephy_password_record_get_id(readback)) && !g_strcmp0(stamp,g_hash_table_lookup(new_key,SERVER_TIME_MODIFIED_KEY)),"credential ID and server timestamp preserved");
}
static void journal_write(const char *path,const char *state,const char **ov,const char **nv) {
  g_autoptr(GVariant) v=g_variant_ref_sink(g_variant_new("(s^as^as)",state,ov,nv));
  g_autofree char *text=g_variant_print(v,TRUE);
  g_autoptr(GError) err=NULL;
  check(g_file_set_contents_full(path,text,-1,G_FILE_SET_CONTENTS_CONSISTENT|G_FILE_SET_CONTENTS_DURABLE,0600,&err) && !err,"synthetic durable journal staged");
}
/* Build restart fixtures from real stored attributes. Only fictional data. */
static void stage_fixture(EphyPasswordRecord *old,const char *new_user,const char *path,gboolean commit,gboolean malformed) {
  g_autoptr(GHashTable) key=raw_key(old);
  g_autofree char *old_user=g_strdup(g_hash_table_lookup(key,USERNAME_KEY));
  g_autoptr(GTask) owner=g_task_new(NULL,NULL,NULL,NULL);
  g_autoptr(GError) err=NULL;
  const char *ov[9]={NULL},*nv[9]={NULL};
  char mask[3]="11";
  check(!g_file_test(path,G_FILE_TEST_EXISTS),"no prior journal before fixture setup");
  check(pa_password_manager_reserve_creation(owner,&err) && !err,"fixture reservation acquired");
  for(guint i=0;i<7;i++) {
    const char *v=g_hash_table_lookup(key,key_names[i]);
    ov[i]=nv[i]=v?v:"";
    if(i==4 || i==5)mask[i-4]=v?'1':'0';
  }
  if(strcmp(mask,"11"))ov[7]=nv[7]=mask;
  ov[3]=old_user;nv[3]=new_user;
  if(malformed) {
    check(!strcmp(mask,"00"),"malformed fixture uses missing-field record");
    nv[4]="nonempty-absent-placeholder";
    journal_write(path,"PREPARED",ov,nv);
  } else {
    journal_write(path,"PREPARED",ov,nv);
    g_hash_table_replace(key,g_strdup(USERNAME_KEY),g_strdup(new_user));
    check(secret_password_storev_sync(EPHY_FORM_PASSWORD_SCHEMA,key,NULL,"Synthetic restart fixture","fictional-only",NULL,&err) && !err,"synthetic replacement stored under held reservation");
    if(commit)journal_write(path,"COMMIT",ov,nv);
  }
  pa_password_manager_release_creation(owner);
}
static void insert_test_login(const char *id,const char *origin,const char *uf,const char *pf) {
  g_autoptr(GHashTable) a=g_hash_table_new(g_str_hash,g_str_equal);
  g_autoptr(GTask) owner=g_task_new(NULL,NULL,NULL,NULL);
  g_autoptr(GError) err=NULL;
  const char *values[]={id,origin,origin,"fixture","", "", "123456"};
  values[4]=uf;values[5]=pf;
  for(guint i=0;i<7;i++)if(values[i])g_hash_table_insert(a,(gpointer)key_names[i],(gpointer)values[i]);
  check(pa_password_manager_reserve_creation(owner,&err) && !err,"held reservation for fictional complete/mixed seed");
  check(secret_password_storev_sync(EPHY_FORM_PASSWORD_SCHEMA,a,NULL,"Synthetic field test","fictional-only",NULL,&err) && !err,"fictional field test seeded");
  pa_password_manager_release_creation(owner);
}
static int transition_phase(EphyPasswordManager *m,const char *mode) {
  g_autofree char *marker=g_build_filename(g_get_user_data_dir(),".pa-credential-rekey-v1.journal",NULL);
  g_autoptr(EphyPasswordRecord) old=NULL,other=NULL,mixed=NULL;
  if(!strcmp(mode,"gui-prepared")) {
    check(count()==1,"one imported fixture before graphical recovery staging");
    insert_test_login("complete-fixture-id",complete_origin,"login_name","login_password");
    old=verify_login(m,import_origin,"fixture",NULL,NULL);
    stage_fixture(old,"fixture-renamed",marker,FALSE,FALSE);
    check(count()==3 && g_file_test(marker,G_FILE_TEST_IS_REGULAR),"graphical PREPARED staged with unrelated credential");
  } else if(!strcmp(mode,"gui-read-prepared") || !strcmp(mode,"gui-read-commit") || !strcmp(mode,"gui-read-malformed")) {
    gboolean malformed=!strcmp(mode,"gui-read-malformed");
    const char *user=!strcmp(mode,"gui-read-prepared")?"fixture":"fixture-renamed";
    check(count()==2,"exactly two credentials after graphical recovery attempt");
    old=verify_login(m,import_origin,user,NULL,NULL);
    other=verify_login(m,complete_origin,"fixture","login_name","login_password");
    check(malformed?g_file_test(marker,G_FILE_TEST_IS_REGULAR):!g_file_test(marker,G_FILE_TEST_EXISTS),"expected journal disposition without verifier recovery");
    if(malformed) {
      g_autofree char *contents=NULL;
      g_autofree char *digest=NULL;
      g_autofree char *receipt=g_build_filename(g_get_user_data_dir(),"pa-lab-malformed.sha256",NULL);
      g_autofree char *expected=NULL;
      check(g_file_get_contents(marker,&contents,NULL,NULL) && g_file_get_contents(receipt,&expected,NULL,NULL),"malformed journal and receipt readable");
      digest=g_compute_checksum_for_string(G_CHECKSUM_SHA256,contents,-1);
      check(!g_strcmp0(digest,expected),"malformed journal byte digest unchanged");
    }
    g_print("PASS: %s verified without native recovery call\n",mode);
  } else if(!strcmp(mode,"gui-commit")) {
    check(count()==2 && !g_file_test(marker,G_FILE_TEST_EXISTS),"PREPARED recovery finished before COMMIT staging");
    old=verify_login(m,import_origin,"fixture",NULL,NULL);
    other=verify_login(m,complete_origin,"fixture","login_name","login_password");
    stage_fixture(old,"fixture-renamed",marker,TRUE,FALSE);
    check(count()==3 && g_file_test(marker,G_FILE_TEST_IS_REGULAR),"graphical COMMIT staged with unrelated credential");
  } else if(!strcmp(mode,"gui-malformed")) {
    g_autofree char *contents=NULL;
    g_autofree char *digest=NULL;
    g_autofree char *receipt=g_build_filename(g_get_user_data_dir(),"pa-lab-malformed.sha256",NULL);
    check(count()==2 && !g_file_test(marker,G_FILE_TEST_EXISTS),"COMMIT recovery finished before malformed staging");
    old=verify_login(m,import_origin,"fixture-renamed",NULL,NULL);
    other=verify_login(m,complete_origin,"fixture","login_name","login_password");
    stage_fixture(old,"fixture-bad",marker,FALSE,TRUE);
    check(count()==2 && g_file_get_contents(marker,&contents,NULL,NULL),"graphical malformed journal staged without replacement");
    digest=g_compute_checksum_for_string(G_CHECKSUM_SHA256,contents,-1);
    check(g_file_set_contents_full(receipt,digest,-1,G_FILE_SET_CONTENTS_CONSISTENT|G_FILE_SET_CONTENTS_DURABLE,0600,NULL),"malformed journal digest receipt saved");
  } else if(!strcmp(mode,"rename")) {
    check(count()==1,"one imported fixture before replacement");
    old=verify_login(m,import_origin,"fixture",NULL,NULL);
    stage_fixture(old,"fixture-bad",marker,FALSE,TRUE);
    recover_expect(m,G_IO_ERROR_INVALID_DATA);
    check(g_file_test(marker,G_FILE_TEST_IS_REGULAR) && count()==1,"malformed optional-field journal retained and vault unchanged");
    check(g_unlink(marker)==0,"harness removed only malformed synthetic journal");
    rename_expect(m,old,"fixture-renamed",NULL,NULL);
    check(count()==1 && !g_file_test(marker,G_FILE_TEST_EXISTS),"rename leaves one record and no pending journal");
    g_print("PASS: imported origin-only username replacement qualified\n");
  } else if(!strcmp(mode,"prepared")) {
    check(count()==1,"fresh process sees one renamed credential");
    old=verify_login(m,import_origin,"fixture-renamed",NULL,NULL);
    stage_fixture(old,"fixture-final",marker,FALSE,FALSE);
    check(count()==2,"PREPARED contains both synthetic keys");
    g_print("PASS: optional-field PREPARED boundary staged\n");
  } else if(!strcmp(mode,"rollback")) {
    check(count()==2,"fresh PREPARED process sees both keys");
    recover_expect(m,-1);
    check(count()==1 && !g_file_test(marker,G_FILE_TEST_EXISTS),"rollback retains original only");
    old=verify_login(m,import_origin,"fixture-renamed",NULL,NULL);
    stage_fixture(old,"fixture-final",marker,TRUE,FALSE);
    check(count()==2,"COMMIT contains both synthetic keys");
    g_print("PASS: optional-field rollback qualified; COMMIT staged\n");
  } else if(!strcmp(mode,"commit")) {
    check(count()==2,"fresh COMMIT process sees both keys");
    recover_expect(m,-1);
    check(count()==1 && !g_file_test(marker,G_FILE_TEST_EXISTS),"commit retains replacement only");
    old=verify_login(m,import_origin,"fixture-final",NULL,NULL);
    recover_expect(m,-1);
    insert_test_login("complete-fixture-id",complete_origin,"login_name","login_password");
    insert_test_login("mixed-fixture-id",mixed_origin,"",NULL);
    other=verify_login(m,complete_origin,"fixture","login_name","login_password");
    rename_expect(m,other,"fixture-renamed","login_name","login_password");
    mixed=verify_login(m,mixed_origin,"fixture","",NULL);
    rename_expect(m,mixed,"fixture-renamed","",NULL);
    check(count()==3 && !g_file_test(marker,G_FILE_TEST_EXISTS),"complete and mixed-key replacements preserve all three records");
    g_clear_object(&other);other=verify_login(m,complete_origin,"fixture-renamed","login_name","login_password");
    stage_fixture(other,"fixture-final",marker,TRUE,FALSE);
    check(count()==4,"legacy seven-field COMMIT fixture staged");
    g_print("PASS: optional-field commit and complete/mixed replacements qualified; legacy journal staged\n");
  } else {
    check(!strcmp(mode,"final"),"known final regression phase");
    check(count()==4,"fresh process sees legacy staged key and unrelated records");
    recover_expect(m,-1);recover_expect(m,-1);
    old=verify_login(m,import_origin,"fixture-final",NULL,NULL);
    other=verify_login(m,complete_origin,"fixture-final","login_name","login_password");
    mixed=verify_login(m,mixed_origin,"fixture-renamed","",NULL);
    check(count()==3 && !g_file_test(marker,G_FILE_TEST_EXISTS),"legacy recovery idempotent; all three exact records remain");
    check(!pa_password_manager_sync_is_available(),"live password sync still contained");
    g_print("PASS: fresh-process optional and legacy recovery persistence\n");
  }
  g_clear_list(&found,g_object_unref);g_clear_error(&error);
  return 0;
}
int main(int argc,char **argv) {
  gboolean seed=argc==2 && !strcmp(argv[1],"seed");
  gboolean fresh=argc==2 && !strcmp(argv[1],"fresh");
  gboolean transition=argc==2 && (!strcmp(argv[1],"rename") || !strcmp(argv[1],"prepared") || !strcmp(argv[1],"rollback") || !strcmp(argv[1],"commit") || !strcmp(argv[1],"final"));
  if(argc==2 && (!strcmp(argv[1],"gui-prepared") || !strcmp(argv[1],"gui-commit") || !strcmp(argv[1],"gui-malformed") || !strcmp(argv[1],"gui-read-prepared") || !strcmp(argv[1],"gui-read-commit") || !strcmp(argv[1],"gui-read-malformed"))) transition=TRUE;
  check(seed || fresh || transition,"known graphical recovery qualification mode");
  gate_portal();
  check(!g_strcmp0(ephy_password_manager_get_password_schema()->name,SCHEMA),"compiled Security namespace");
  loop=g_main_loop_new(NULL,FALSE);
  g_autoptr(EphyPasswordManager) manager=ephy_password_manager_new();
  check(manager!=NULL,"native manager constructed");
  if(transition) {
    int result=transition_phase(manager,argv[1]);
    g_clear_object(&manager);g_main_loop_unref(loop);return result;
  }
  check(count()==(seed?0:1),seed?"initial disposable vault empty":"one fixture stored before fresh process query");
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
