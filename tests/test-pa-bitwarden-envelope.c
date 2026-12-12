/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-envelope.h"
#include "pa-bitwarden-preview-adapter.h"
#include <gcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static const char fixture_salt[] = "AAECAwQFBgcICQoLDA0ODw==";
static const char fixture_password[] = "fixture-export-passphrase";
static const char fixture_validation[] = "2.EBESExQVFhcYGRobHB0eHw==|GTCMpcrTHkb2uPkNEj4VomwqT/Z4Uf3B2g9PbhJ3A7i1PgWcBY9x4sc8voX0E8fF|CwgNP3exlXzOLUyuUXV2k2jfuqwMpcb6UDjw1gEhLHE=";
static const char fixture_data[] = "2.ICEiIyQlJicoKSorLC0uLw==|H63ibzfFAggdgTirhORIYgqGVAxVlC4kKjGBFstSq1q6S+5gaXM/r7pAgWZF5F8QE4bvWPSLH05Js+nYAEXNRTiA4x9xqvYPdvGBBMkZVaVmwvth+oCj87doNRTkd8vXS6xEGRBTyawYHklFecmRrhgj75Jryu1zOy3Xg4kx+zftkDWwU0mhEu1NKHR5QD+y2n9kfB2dTXeBV3oFkf2cBg==|GBxdy/2nryPHU7Ha8/UPoJOxXrcpCpFvZk5cs1AiTgw=";
static const char arg_validation[] = "2.EBESExQVFhcYGRobHB0eHw==|88ixzqHLNyBOPJ3YGHnhYVL/Zhp0GjLfFJcgL6qlsOmBZsUIj9U42ojeDHZcPrAP|Bhns4OqoByg6eR8MGxWyb0S8KPZDV3hmBtZNuPF0mxs=";
static const char arg_data[] = "2.ICEiIyQlJicoKSorLC0uLw==|lO/c1WfnNOW+ABC9UJeT9lVHZlsuph5SfqFH3J/R/rQeKlL61gpgKiYO6AolC9kO2HzNiwno6NmkWfTrI/mt0O0AkOBSqHrNJMzdhguAky/eIu9W6N7fzRtEQGh+RB+9K+lCWhS1PfzlE4e91vV4op0dn9vWfBd7oppwk5PREXAY26+HZrZvjZYKBoKj98dc/NPhYA14q324gk10esqOqA==|lh00LP6DjPmC1u7aeK8OVensQvQ8nc5AevqecqvfpcA=";
static const char arg_tampered[] = "2.ICEiIyQlJicoKSorLC0uLw==|lO/c1WfnNOW+ABC9UJeT9lVHZlsuph5SfqFH3J/R/rQeKlL61gpgKiYO6AolC9kO2HzNiwno6NmkWfTrI/mt0O0AkOBSqHrNJMzdhguAky/eIu9W6N7fzRtEQGh+RB+9K+lCWhS1PfzlE4e91vV4op0dn9vWfBd7oppwk5PREXAY26+HZrZvjZYKBoKj98dc/NPhYA14q324gk10esqOqA==|Ah00LP6DjPmC1u7aeK8OVensQvQ8nc5AevqecqvfpcA=";
static unsigned passed;
static void check(gboolean yes,const char *name)
{
  if (!yes) { fprintf(stderr,"FAIL: %s\n",name); exit(1); }
  passed++; printf("PASS: %s\n",name);
}
static char *envelope(const char *fields,const char *validation,const char *data,const char *suffix)
{
  return g_strdup_printf("{%s,\"salt\":\"%s\",\"encKeyValidation_DO_NOT_EDIT\":\"%s\",\"data\":\"%s\"%s}",fields,fixture_salt,validation,data,suffix);
}
static const char pb[]="\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":0,\"kdfIterations\":600000";
static const char arg[]="\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":1,\"kdfIterations\":3,\"kdfMemory\":64,\"kdfParallelism\":4";
static GPtrArray *read_case(const char *name,const char *json,const char *pw,PaBwOpenResult expected)
{
  g_autoptr(GInputStream) stream=g_memory_input_stream_new_from_data(json,strlen(json),NULL);
  GPtrArray *rows=NULL;
  PaBwOpenResult got=pa_bw_open_stream(stream,(const guint8 *)pw,strlen(pw),NULL,&rows);
  if (got!=expected) fprintf(stderr,"Expected %d, got %d\n",expected,got);
  check(got==expected && ((rows!=NULL)==(got==PA_BW_OPEN_OK)),name);
  return rows;
}
static void reject(const char *name,const char *fields,const char *suffix,PaBwOpenResult expected)
{
  g_autofree char *json=envelope(fields,fixture_validation,fixture_data,suffix);
  read_case(name,json,fixture_password,expected);
}
int main(void)
{
  g_autofree char *pb_json=envelope(pb,fixture_validation,fixture_data,"");
  g_autofree char *argon_json=envelope(arg,arg_validation,arg_data,"");
  g_autofree char *bad_mac=envelope(arg,arg_validation,arg_tampered,"");
  g_autofree char *trailing=g_strconcat(pb_json," {}",NULL);
  g_autofree char *comment=g_strconcat("/*bad*/",pb_json,NULL);
  g_autofree char *large=g_malloc0(24u*1024u*1024u+1);
  g_autoptr(GInputStream) oversized=g_memory_input_stream_new_from_data(large,24u*1024u*1024u+1,NULL);
  g_autoptr(GInputStream) closed=g_memory_input_stream_new_from_data(pb_json,strlen(pb_json),NULL);
  g_autoptr(GInputStream) cancelled=g_memory_input_stream_new_from_data(pb_json,strlen(pb_json),NULL);
  g_autoptr(GCancellable) cancel=g_cancellable_new();
  GPtrArray *rows=NULL;
  PaBwRow *r;
  PaBwPreviewEntry *plan;
  PaBwExistingLogin existing={"https://example.invalid","fixture"};
  const char *pw=fixture_password;
  if (!gcry_check_version("1.10.0")) return 1;
  rows=read_case("PBKDF2 envelope to authenticated records",pb_json,pw,PA_BW_OPEN_OK);
  check(rows->len==1,"one PBKDF2 record retained");
  r=g_ptr_array_index(rows,0);
  check(r->status==PA_BW_ROW_CANDIDATE && !strcmp(r->origin,"https://example.invalid") && !strcmp(r->username,"fixture") && !strcmp(r->password,"fictional-only"),"exact synthetic credential");
  plan=pa_bw_preview_from_rows(rows,NULL,0,true);
  check(plan && plan[0].candidate && !plan[0].existing_conflict && !pa_bw_preview_can_import(plan,true,false,true) && pa_bw_preview_can_import(plan,true,true,true),"complete empty snapshot and acknowledgment gate");
  free(plan);
  plan=pa_bw_preview_from_rows(rows,&existing,1,true);
  check(plan && plan[0].existing_conflict && !pa_bw_preview_can_import(plan,true,true,true),"existing login blocks write eligibility");
  free(plan);
  check(!pa_bw_preview_from_rows(rows,NULL,0,false),"incomplete snapshot refuses plan");
  g_ptr_array_unref(rows); rows=NULL;
  rows=read_case("Argon2id envelope to authenticated records",argon_json,pw,PA_BW_OPEN_OK);
  check(rows->len==1 && ((PaBwRow*)g_ptr_array_index(rows,0))->status==PA_BW_ROW_CANDIDATE,"Argon2id record retained");
  g_ptr_array_unref(rows); rows=NULL;
  read_case("wrong export password",pb_json,"wrong",PA_BW_OPEN_AUTH);
  read_case("tampered encrypted payload",bad_mac,pw,PA_BW_OPEN_AUTH);
  reject("duplicate envelope key",pb,",\"kdfType\":0",PA_BW_OPEN_FORMAT);
  reject("escaped duplicate key",pb,",\"kdf\\u0054ype\":0",PA_BW_OPEN_FORMAT);
  reject("unknown member",pb,",\"unknown\":true",PA_BW_OPEN_FORMAT);
  reject("nested object refused",pb,",\"unknown\":{}",PA_BW_OPEN_FORMAT);
  reject("conflicting PBKDF2 parameters",pb,",\"kdfMemory\":64",PA_BW_OPEN_FORMAT);
  reject("account-bound export refused","\"encrypted\":true,\"passwordProtected\":false,\"kdfType\":0,\"kdfIterations\":600000","",PA_BW_OPEN_FORMAT);
  reject("unknown KDF refused","\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":2,\"kdfIterations\":600000","",PA_BW_OPEN_UNSUPPORTED);
  reject("negative KDF iterations","\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":0,\"kdfIterations\":-1","",PA_BW_OPEN_FORMAT);
  reject("oversized integer refused","\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":0,\"kdfIterations\":18446744073710151616","",PA_BW_OPEN_FORMAT);
  reject("floating point KDF refused","\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":0,\"kdfIterations\":600000.5","",PA_BW_OPEN_FORMAT);
  reject("Argon2 missing parameters refused","\"encrypted\":true,\"passwordProtected\":true,\"kdfType\":1,\"kdfIterations\":3","",PA_BW_OPEN_FORMAT);
  read_case("plaintext export refused","{\"encrypted\":false,\"items\":[]}",pw,PA_BW_OPEN_FORMAT);
  read_case("trailing document refused",trailing,pw,PA_BW_OPEN_FORMAT);
  read_case("JSON comment refused",comment,pw,PA_BW_OPEN_FORMAT);
  read_case("escaped NUL refused","{\"data\":\"\\u0000\"}",pw,PA_BW_OPEN_FORMAT);
  check(pa_bw_open_stream(oversized,(const guint8*)pw,strlen(pw),NULL,&rows)==PA_BW_OPEN_LIMIT && !rows,"stream size cap");
  check(g_input_stream_close(closed,NULL,NULL),"closed-stream fixture ready");
  check(pa_bw_open_stream(closed,(const guint8*)pw,strlen(pw),NULL,&rows)==PA_BW_OPEN_IO && !rows,"read failure refuses output");
  g_cancellable_cancel(cancel);
  check(pa_bw_open_stream(cancelled,(const guint8*)pw,strlen(pw),cancel,&rows)==PA_BW_OPEN_CANCELLED && !rows,"cancelled import refuses output");
  printf("PASS: %u synthetic envelope and integration checks; no credential storage accessed\n",passed);
  return 0;
}
