/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-preview.h"
#include <stdio.h>
#include <stdlib.h>
#define N(a) (sizeof(a)/sizeof((a)[0]))
#define C(o,u,e,d) {true,o,u,e,d}
static unsigned passed;
static void check(bool ok, const char *name) {
  if (!ok) { fprintf(stderr,"FAIL: %s\n",name); exit(1); }
  printf("PASS: %s\n",name); passed++;
}
int main(void) {
  const PaBwPreviewSource s[] = {
    C("https://a.invalid","alice",false,true),
    C("https://a.invalid","alice",true,false),
    C("https://a.invalid","bob",false,false),
    C("https://a.invalid","Bob",false,false),
    C("https://b.invalid","alice",true,false),
    {false,NULL,NULL,false,false},
    C("https://c.invalid","charlie",false,false),
    C("https://c.invalid:8443","charlie",false,false),
    C("https://d.invalid","user|name",false,false),
    C("https://e.invalid","x",false,false),
    C("https://e.invalid","x",false,false),
  };
  const PaBwExistingLogin e[] = {
    {"https://a.invalid","alice"}, {"https://a.invalid","alice"},
    {"https://a.invalid","bob"}, {"https://c.invalid",NULL},
    {"https://c.invalid",""}, {"https://c.invalid:8443","charlie"},
    {"https://d.invalid","user"}, {"https://other.invalid","alice"}
  };
  const PaBwPreviewSource bad[] = { C(NULL,"alice",false,false) };
  const PaBwExistingLogin bad_existing[] = { {NULL,"alice"} };
  PaBwPreviewEntry *p;
  PaBwPreviewSource *large;
  char **names;
  size_t i;
  check(!pa_bw_preview_build(s,N(s),e,N(e),false),"incomplete snapshot blocks entire preview");
  check(!pa_bw_preview_build(NULL,1,e,N(e),true),"missing source rejected");
  check(!pa_bw_preview_build(s,N(s),NULL,1,true),"missing snapshot rejected");
  check(!pa_bw_preview_build(bad,N(bad),e,N(e),true),"invalid candidate rejected");
  check(!pa_bw_preview_build(s,N(s),bad_existing,N(bad_existing),true),"invalid stored metadata rejected");
  check(!pa_bw_preview_build(s,10001,e,N(e),true),"source limit enforced before access");
  check(!pa_bw_preview_build(s,N(s),e,100001,true),"snapshot limit enforced before access");
  p=pa_bw_preview_build(NULL,0,NULL,0,true); check(p!=NULL,"complete empty snapshot and vault accepted"); free(p);
  p=pa_bw_preview_build(s,N(s),e,N(e),true); check(p!=NULL,"mixed plan created");
  for(i=0;i<N(s);i++) if(p[i].index!=i) break;
  check(i==N(s),"source order preserved");
  check(p[0].source_conflict && p[1].source_conflict,"all repeated source keys blocked");
  check(p[0].existing_conflict && p[1].existing_conflict,"both conflict types preserved");
  check(!p[2].source_conflict && p[2].existing_conflict,"existing-only conflict");
  check(!p[3].source_conflict && !p[3].existing_conflict,"username case remains exact");
  check(!p[4].existing_conflict && p[4].extra_data,"same username on different origin is independent");
  check(!p[5].candidate && !pa_bw_preview_can_import(&p[5],true,true,true),"unsupported rows never eligible");
  check(!p[6].existing_conflict,"empty and missing stored usernames do not collide");
  check(p[7].existing_conflict,"nondefault port is part of origin");
  check(!p[8].existing_conflict,"delimiter-like username compared exactly");
  check(p[9].source_conflict && p[10].source_conflict && !p[9].existing_conflict,"source-only collision blocks every row");
  check(p[0].default_match && !p[1].default_match,"original default matching flag preserved");
  check(!pa_bw_preview_can_import(&p[3],false,true,true),"explicit selection required");
  check(!pa_bw_preview_can_import(&p[3],true,false,true),"matching acknowledgment required for every candidate");
  check(pa_bw_preview_can_import(&p[3],true,true,false),"eligible simple login after acknowledgment");
  check(!pa_bw_preview_can_import(&p[4],true,true,false),"omitted data acknowledgment required");
  check(pa_bw_preview_can_import(&p[4],true,true,true),"eligible extra-data login after both acknowledgments");
  check(!pa_bw_preview_can_import(&p[0],true,true,true) && !pa_bw_preview_can_import(&p[2],true,true,true) && !pa_bw_preview_can_import(&p[9],true,true,true),"acknowledgments cannot bypass conflicts");
  check(!pa_bw_preview_can_import(NULL,true,true,true),"missing row denied"); free(p);
  large=calloc(10000,sizeof *large); names=calloc(10000,sizeof *names);
  check(large && names,"large fixture allocation");
  for(i=0;i<10000;i++) {
    names[i]=malloc(24); if(!names[i]) return 1;
    snprintf(names[i],24,"synthetic-%zu",i);
    large[i]=(PaBwPreviewSource)C("https://large.invalid",names[i],false,false);
  }
  large[9999].username=large[0].username;
  p=pa_bw_preview_build(large,10000,NULL,0,true);
  check(p && p[0].source_conflict && p[9999].source_conflict && !p[5000].source_conflict,"10,000-row boundary with distant duplicate");
  free(p); for(i=0;i<10000;i++) free(names[i]); free(names); free(large);
  printf("PASS: %u synthetic preview checks; no credential storage accessed\n",passed);
  return 0;
}
