/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-preview-adapter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define LOGIN(url,user,extra) "{\"type\":1," extra "\"login\":{\"username\":\"" user "\",\"password\":\"fixture\",\"uris\":[{\"uri\":\"" url "\"}]}}"
static void check(bool ok, const char *label) {
  if (!ok) { fprintf(stderr,"FAIL: %s\n",label); exit(1); }
  printf("PASS: %s\n",label);
}
int main(void) {
  const char *fixture = "{\"encrypted\":false,\"items\":["
    LOGIN("https://Example.invalid:443/path","alice","") ","
    LOGIN("https://example.invalid","alice","") ","
    LOGIN("https://example.invalid","bob","") ","
    LOGIN("https://else.invalid","alice","\"notes\":\"fixture\",") ","
    "{\"type\":2}]}";
  const PaBwExistingLogin existing[] = {{"https://example.invalid","bob"}};
  GPtrArray *rows = pa_bw_parse_records((const guint8 *)fixture, strlen(fixture));
  PaBwPreviewEntry *p;
  check(rows && rows->len == 5,"verified parser produces one row per item");
  check(!pa_bw_preview_from_rows(rows,existing,1,false),"adapter refuses incomplete snapshot");
  p=pa_bw_preview_from_rows(rows,existing,1,true);
  check(p && p[0].source_conflict && p[1].source_conflict,"canonicalized origins collide in preview");
  check(p[2].existing_conflict && !p[2].source_conflict,"existing metadata collision detected");
  check(p[3].extra_data && p[3].default_match && !pa_bw_preview_can_import(&p[3],true,true,false) && pa_bw_preview_can_import(&p[3],true,true,true),"parser warning flags enforced");
  check(!p[4].candidate && ((PaBwRow *)g_ptr_array_index(rows,4))->status == PA_BW_ROW_NOT_LOGIN,"skip reason retained in original rows");
  free(p); g_ptr_array_unref(rows);
  puts("PASS: 6 parser-to-preview checks; no credential storage accessed");
  return 0;
}
