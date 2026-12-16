/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-write.h"
#include "pa-bitwarden-envelope.h"
#include "pa-bitwarden-current-snapshot.h"
#include <stdlib.h>
#include <string.h>
#define SCHEMA "io.github.kudokudo1.PostApolloBrowser.Security.FormPassword"
static guint passed;
static GMainLoop *loop;
static gboolean finished, saved;
static GError *error;
static GList *found;
static void check(gboolean ok,const char *label)
{
  if (!ok) { g_printerr("FAIL: %s\n",label); exit(1); }
  g_print("PASS: %s\n",label); passed++;
}
static void completed(GObject *source,GAsyncResult *result,gpointer data)
{
  (void)data;
  saved=pa_bw_write_one_finish(EPHY_PASSWORD_MANAGER(source),result,&error);
  finished=TRUE;
  g_main_loop_quit(loop);
}
static void write_case(EphyPasswordManager *m,GPtrArray *rows,const PaBwPreviewEntry *entry,
                       gboolean selected,gboolean match_ack,gboolean extra_ack,GCancellable *cancel,
                       int expected,const char *label)
{
  g_clear_error(&error); finished=FALSE; saved=FALSE;
  pa_bw_write_one_async(m,rows,entry,selected,match_ack,extra_ack,cancel,completed,NULL);
  if (!finished) g_main_loop_run(loop);
  check(expected<0 ? saved && !error : !saved && g_error_matches(error,G_IO_ERROR,expected),label);
}
static gpointer copy_record_ref(gconstpointer record,gpointer data)
{
  (void)data;
  return g_object_ref((gpointer)record);
}
static void queried(GList **records,gpointer data)
{
  (void)data;
  found=g_list_copy_deep(*records,copy_record_ref,NULL);
  finished=TRUE;
  g_main_loop_quit(loop);
}
static void query(EphyPasswordManager *m,const char *origin,const char *user)
{
  g_clear_list(&found,g_object_unref); finished=FALSE;
  ephy_password_manager_query(m,NULL,origin,origin,user,NULL,NULL,FALSE,queried,NULL);
  if (!finished) g_main_loop_run(loop);
}
static guint count(void)
{
  g_autoptr(PaBwSnapshot) s=pa_bw_snapshot_current(SCHEMA,NULL,NULL);
  if (!s) { g_printerr("FAIL: snapshot unavailable\n"); exit(1); }
  return s->count;
}
static GPtrArray *parse(const char *json)
{
  return pa_bw_parse_records((const guint8 *)json,strlen(json));
}
static const char synthetic_envelope[] = "{\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":0,\"kdfIterations\":600000,\"salt\":\"AAECAwQFBgcICQoLDA0ODw==\",\"encKeyValidation_DO_NOT_EDIT\":\"2.EBESExQVFhcYGRobHB0eHw==|GTCMpcrTHkb2uPkNEj4VomwqT/Z4Uf3B2g9PbhJ3A7i1PgWcBY9x4sc8voX0E8fF|CwgNP3exlXzOLUyuUXV2k2jfuqwMpcb6UDjw1gEhLHE=\",\"data\":\"2.ICEiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=\"}";
int main(int argc, char **argv)
{
  g_autoptr(EphyPasswordManager) m=NULL;
  g_autoptr(GInputStream) stream=g_memory_input_stream_new_from_data(synthetic_envelope,sizeof synthetic_envelope-1,NULL);
  g_autoptr(GPtrArray) rows=NULL;
  g_autoptr(GPtrArray) extra=NULL;
  g_autoptr(GPtrArray) duplicates=NULL;
  g_autoptr(GCancellable) cancel=g_cancellable_new();
  g_autoptr(PaBwSnapshot) snapshot=NULL;
  PaBwPreviewEntry *plan=NULL,*ep=NULL,*dp=NULL;
  PaBwPreviewEntry bad;
  const char *pw="fixture-export-passphrase";
  const char *extra_json="{\"encrypted\":false,\"items\":[{\"type\":1,\"login\":{\"username\":\"extra\",\"password\":\"synthetic\",\"totp\":\"fictional\",\"uris\":[{\"uri\":\"https://extra.invalid\"}]}}]}";
  const char *dupe_json="{\"encrypted\":false,\"items\":[{\"type\":1,\"login\":{\"username\":\"dup\",\"password\":\"one\",\"uris\":[{\"uri\":\"https://duplicate.invalid\"}]}},{\"type\":1,\"login\":{\"username\":\"dup\",\"password\":\"two\",\"uris\":[{\"uri\":\"https://duplicate.invalid\"}]}}]}";
  const SecretSchema fixture_schema={.name=SCHEMA,.flags=SECRET_SCHEMA_NONE,.attributes={{"uri",SECRET_SCHEMA_ATTRIBUTE_STRING},{"username",SECRET_SCHEMA_ATTRIBUTE_STRING},{NULL,0}}};
  check(!g_strcmp0(ephy_password_manager_get_password_schema()->name,SCHEMA),"compiled Security identity");
  const char *mode = argc==2 ? argv[1] : "full";
  check(argc==2 && (!strcmp(mode,"snapshot-only") || !strcmp(mode,"manager-only") ||
      !strcmp(mode,"decode-only") || !strcmp(mode,"snapshot-manager") || !strcmp(mode,"full")),"known diagnostic mode");
  if (strcmp(mode,"manager-only") && strcmp(mode,"decode-only")) {
    g_printerr("TRACE: before initial snapshot\n");
    check(count()==0,"fresh keyring empty");
    g_printerr("TRACE: initial snapshot returned and released\n");
    if (!strcmp(mode,"snapshot-manager")) {
      for (guint i=0; i<8; i++) check(count()==0,"repeated empty snapshot after release");
    }
  }
  if (!strcmp(mode,"snapshot-only")) return 0;
  if (strcmp(mode,"decode-only")) {
    g_printerr("TRACE: before main loop creation\n");
    loop=g_main_loop_new(NULL,FALSE);
    g_printerr("TRACE: before ephy_password_manager_new\n");
    m=ephy_password_manager_new();
    check(m!=NULL,"native password manager constructed");
    g_printerr("TRACE: after ephy_password_manager_new\n");
    if (!strcmp(mode,"manager-only") || !strcmp(mode,"snapshot-manager")) {
      /* Release in explicit order to distinguish construction from cleanup. */
      g_printerr("TRACE: before manager release\n");
      g_clear_object(&m);
      g_main_loop_unref(loop);
      g_printerr("TRACE: manager and loop released\n");
      return 0;
    }
  }
  g_printerr("TRACE: before pa_bw_open_stream\n");
  check(pa_bw_open_stream(stream,(const guint8*)pw,strlen(pw),NULL,&rows)==PA_BW_OPEN_OK && rows && rows->len==1,"authenticated encrypted fixture loaded");
  g_printerr("TRACE: after pa_bw_open_stream\n");
  if (!strcmp(mode,"decode-only")) return 0;
  snapshot=pa_bw_snapshot_current(SCHEMA,NULL,NULL);
  check(snapshot != NULL,"complete initial snapshot");
  plan=pa_bw_preview_from_rows(rows,snapshot->logins,snapshot->count,true);
  check(plan && pa_bw_preview_can_import(&plan[0],true,true,true),"reviewed eligible fixture");
  write_case(m,rows,&plan[0],FALSE,TRUE,TRUE,NULL,G_IO_ERROR_PERMISSION_DENIED,"unselected row refused");
  write_case(m,rows,&plan[0],TRUE,FALSE,TRUE,NULL,G_IO_ERROR_PERMISSION_DENIED,"matching acknowledgment required");
  bad=plan[0]; bad.index=999;
  write_case(m,rows,&bad,TRUE,TRUE,TRUE,NULL,G_IO_ERROR_PERMISSION_DENIED,"out-of-range selection refused");
  g_cancellable_cancel(cancel);
  write_case(m,rows,&plan[0],TRUE,TRUE,TRUE,cancel,G_IO_ERROR_CANCELLED,"pre-cancelled request refused");
  extra=parse(extra_json); check(extra && extra->len==1,"additional-data fixture parsed");
  ep=pa_bw_preview_from_rows(extra,NULL,0,true); check(ep && ep[0].extra_data,"additional-data warning retained");
  write_case(m,extra,&ep[0],TRUE,TRUE,FALSE,NULL,G_IO_ERROR_PERMISSION_DENIED,"omitted data acknowledgment required");
  duplicates=parse(dupe_json); check(duplicates && duplicates->len==2,"source duplicate fixture parsed");
  dp=pa_bw_preview_from_rows(duplicates,NULL,0,true); check(dp && dp[0].source_conflict && dp[1].source_conflict,"source conflicts preserved");
  write_case(m,duplicates,&dp[0],TRUE,TRUE,TRUE,NULL,G_IO_ERROR_PERMISSION_DENIED,"reviewed source conflict refused");
  bad=dp[0]; bad.source_conflict=FALSE;
  write_case(m,duplicates,&bad,TRUE,TRUE,TRUE,NULL,G_IO_ERROR_EXISTS,"fresh plan catches source conflict even with stale eligibility");
  check(count()==0,"all refused operations left storage empty");
  write_case(m,rows,&plan[0],TRUE,TRUE,TRUE,NULL,-1,"authenticated fixture acknowledged by native backend");
  query(m,"https://example.invalid","fixture");
  check(g_list_length(found)==1 && !g_strcmp0(ephy_password_record_get_password(found->data),"fictional-only"),"exact imported password roundtrip (synthetic)");
  check(!ephy_password_record_get_username_field(found->data) && !ephy_password_record_get_password_field(found->data),"origin-only form metadata");
  write_case(m,rows,&plan[0],TRUE,TRUE,TRUE,NULL,G_IO_ERROR_EXISTS,"stale preview refuses repeat import");
  query(m,"https://example.invalid","fixture");
  check(g_list_length(found)==1 && !g_strcmp0(ephy_password_record_get_password(found->data),"fictional-only"),"existing password remains unchanged");
  check(secret_password_store_sync(&fixture_schema,SECRET_COLLECTION_DEFAULT,"Synthetic fixture","original-extra",NULL,NULL,"uri","https://EXTRA.invalid:443/path","username","extra",NULL),"noncanonical late conflict seeded");
  write_case(m,extra,&ep[0],TRUE,TRUE,TRUE,NULL,G_IO_ERROR_EXISTS,"fresh normalized metadata blocks late conflict");
  check(count()==2,"no extra credential created");
  {
    g_autoptr(GPtrArray) batch=parse("{\"encrypted\":false,\"items\":[{\"type\":1,\"login\":{\"username\":\"batch-1\",\"password\":\"fictional-1\",\"uris\":[{\"uri\":\"https://batch-1.invalid\"}]}},{\"type\":1,\"login\":{\"username\":\"batch-2\",\"password\":\"fictional-2\",\"uris\":[{\"uri\":\"https://batch-2.invalid\"}]}},{\"type\":1,\"login\":{\"username\":\"batch-3\",\"password\":\"fictional-3\",\"uris\":[{\"uri\":\"https://batch-3.invalid\"}]}},{\"type\":1,\"login\":{\"username\":\"batch-4\",\"password\":\"fictional-4\",\"uris\":[{\"uri\":\"https://batch-4.invalid\"}]}}]}");
    g_autoptr(GCancellable) stop=g_cancellable_new();
    g_autoptr(PaBwSnapshot) fresh=pa_bw_snapshot_current(SCHEMA,NULL,NULL);
    PaBwPreviewEntry *bp=NULL;
    check(batch && batch->len==4 && fresh,"batch fixture and complete snapshot");
    bp=pa_bw_preview_from_rows(batch,fresh->logins,fresh->count,true);
    check(bp && pa_bw_preview_can_import(&bp[0],true,true,true) && pa_bw_preview_can_import(&bp[1],true,true,true) && pa_bw_preview_can_import(&bp[2],true,true,true) && pa_bw_preview_can_import(&bp[3],true,true,true),"all four batch records initially eligible");
    write_case(m,batch,&bp[0],TRUE,TRUE,TRUE,NULL,-1,"first selected batch row acknowledged");
    g_cancellable_cancel(stop);
    write_case(m,batch,&bp[1],TRUE,TRUE,TRUE,stop,G_IO_ERROR_CANCELLED,"cancelled next row refused before storage");
    check(count()==3,"cancellation preserves first save and leaves later rows absent");
    query(m,"https://batch-1.invalid","batch-1");
    check(g_list_length(found)==1 && !g_strcmp0(ephy_password_record_get_password(found->data),"fictional-1"),"first saved password unchanged after cancellation");
    query(m,"https://batch-2.invalid","batch-2");
    check(!found,"cancelled row absent");
    check(secret_password_store_sync(&fixture_schema,SECRET_COLLECTION_DEFAULT,"Synthetic late conflict","late-original",NULL,NULL,"uri","https://batch-3.invalid","username","batch-3",NULL),"late conflict inserted after review");
    write_case(m,batch,&bp[2],TRUE,TRUE,TRUE,NULL,G_IO_ERROR_EXISTS,"late conflict stops next write");
    query(m,"https://batch-4.invalid","batch-4");
    check(!found && count()==4,"unattempted trailing row absent; no extra credentials");
    free(bp);
  }
  free(plan);free(ep);free(dp);g_clear_list(&found,g_object_unref);g_clear_error(&error);g_main_loop_unref(loop);
  g_print("PASS: %u disposable write boundary checks; no host credential storage accessed\n",passed);
  return 0;
}
