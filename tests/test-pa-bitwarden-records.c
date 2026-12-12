/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pa-bitwarden-records.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#define WRAP(s) "{\"encrypted\":false,\"items\":[" s "]}"
#define LOGIN(u,m) "{\"type\":1,\"login\":{\"username\":\"fixture\",\"password\":\" synthetic \",\"uris\":[{\"uri\":\"" u "\"" m "}]}}"
static guint passed;
static GPtrArray *parse (const char *s) { return pa_bw_parse_records ((const guint8 *)s, strlen (s)); }
static void check (gboolean ok, const char *label) {
  if (!ok) { fprintf (stderr, "FAIL: %s\n", label); exit (1); }
  passed++; printf ("PASS: %s\n", label);
}
static void rejected (const char *s, const char *label) {
  GPtrArray *a = parse (s);
  check (!a, label);
}
static void status (const char *s, PaBwRowStatus expected, const char *label) {
  GPtrArray *a = parse (s);
  PaBwRow *r = a && a->len == 1 ? g_ptr_array_index (a, 0) : NULL;
  check (r && r->status == expected && r->index == 0 &&
         (expected == PA_BW_ROW_CANDIDATE || (!r->password && !r->username && !r->origin)), label);
  g_ptr_array_unref (a);
}
int main (void) {
  GPtrArray *a;
  PaBwRow *r;
  char deep[200];
  a = parse (WRAP(LOGIN("https://Example.invalid:443/login?next=x", "")));
  r = a && a->len == 1 ? g_ptr_array_index (a,0) : NULL;
  check (r && r->status == PA_BW_ROW_CANDIDATE && r->default_match && !r->extra_data && !strcmp(r->origin,"https://example.invalid") && !strcmp(r->password," synthetic "), "canonical origin and unchanged password bytes");
  g_ptr_array_unref (a);
  a = parse (WRAP(LOGIN("https://example.invalid:8443/", ",\"match\":1")));
  r = a && a->len == 1 ? g_ptr_array_index (a,0) : NULL;
  check (r && r->status == PA_BW_ROW_CANDIDATE && !r->default_match && !strcmp(r->origin,"https://example.invalid:8443"), "explicit host match and nondefault port");
  g_ptr_array_unref (a);
  status (WRAP(LOGIN("https://example.invalid", ",\"match\":0")), PA_BW_ROW_CANDIDATE,"domain matching candidate");
  status (WRAP(LOGIN("https://example.invalid/a", ",\"match\":3")), PA_BW_ROW_MATCH_POLICY,"exact URL match deferred");
  status (WRAP(LOGIN("https://example.invalid", ",\"match\":5")), PA_BW_ROW_MATCH_POLICY,"never-match deferred");
  status (WRAP(LOGIN("https://example.invalid", ",\"match\":4")), PA_BW_ROW_MATCH_POLICY,"regex deferred");
  status (WRAP(LOGIN("http://example.invalid", "")), PA_BW_ROW_UNSUPPORTED_URI,"HTTP deferred");
  status (WRAP(LOGIN("https://user@example.invalid", "")), PA_BW_ROW_UNSUPPORTED_URI,"userinfo rejected");
  status (WRAP(LOGIN("https://127.0.0.1", "")), PA_BW_ROW_UNSUPPORTED_URI,"IP deferred");
  status (WRAP(LOGIN("https://xn--test.invalid", "")), PA_BW_ROW_UNSUPPORTED_URI,"IDN deferred");
  status (WRAP(LOGIN("https://example.invalid:0", "")), PA_BW_ROW_UNSUPPORTED_URI,"invalid port rejected");
  status (WRAP(LOGIN("https://%65xample.invalid", "")), PA_BW_ROW_UNSUPPORTED_URI,"encoded authority rejected");
  status (WRAP("{\"type\":2}"), PA_BW_ROW_NOT_LOGIN,"secure note retained as skipped row");
  status (WRAP("{\"type\":3}"), PA_BW_ROW_NOT_LOGIN,"card retained as skipped row");
  status (WRAP("{\"type\":1,\"organizationId\":\"fixture\"}"), PA_BW_ROW_SHARED_OR_DELETED,"shared item refused");
  status (WRAP("{\"type\":1,\"deletedDate\":\"fixture\"}"), PA_BW_ROW_SHARED_OR_DELETED,"deleted item refused");
  status (WRAP("{\"type\":1,\"reprompt\":1}"), PA_BW_ROW_REPROMPT,"reprompt protected item deferred");
  status (WRAP("{\"type\":1,\"login\":{\"username\":\"a\",\"password\":\"b\",\"uris\":[{},{}]}}"), PA_BW_ROW_MULTIPLE_URIS,"multiple URIs deferred");
  status (WRAP("{\"type\":1,\"login\":{\"username\":\"\",\"password\":\"b\",\"uris\":[]}}"), PA_BW_ROW_MALFORMED,"empty username deferred");
  status (WRAP("{\"type\":1,\"login\":{\"username\":\"a\",\"password\":3,\"uris\":[]}}"), PA_BW_ROW_MALFORMED,"typed password required");
  a = parse (WRAP("{\"type\":1,\"name\":\"test\",\"login\":{\"username\":\"a\",\"password\":\"b\",\"totp\":\"fixture\",\"fido2Credentials\":[{}],\"uris\":[{\"uri\":\"https://example.invalid\"}]}}"));
  r = a && a->len == 1 ? g_ptr_array_index (a,0) : NULL;
  check (r && r->status == PA_BW_ROW_CANDIDATE && r->extra_data,"additional data flagged for explicit preview"); g_ptr_array_unref (a);
  rejected ("{\"encrypted\":true,\"items\":[]}","encrypted envelope not treated as payload");
  rejected ("{\"encrypted\":0,\"items\":[]}","boolean marker required");
  rejected ("{\"encrypted\":false,\"items\":[],\"collections\":[{}]}","shared vault rejected");
  rejected ("{\"encrypted\":false,\"items\":[],\"items\":[]}","duplicate root keys rejected");
  rejected (WRAP("{\"type\":1,\"\\u0074ype\":2}"),"escaped duplicate member rejected");
  rejected (WRAP("{\"type\":1,\"login\":{\"password\":\"a\",\"password\":\"b\"}}"),"nested duplicate member rejected");
  rejected (WRAP("{\"type\":1,\"x\":\"\\u0000\"}"),"escaped NUL rejected");
  rejected (WRAP("{\"type\":1,}"),"trailing comma rejected");
  rejected ("/*comment*/" WRAP(""),"comment rejected");
  rejected (WRAP("") "{}","trailing document rejected");
  memset (deep,'[',60); memset (deep+60,']',60); deep[120]=0; rejected (deep,"excessive nesting rejected");
  check (!pa_bw_parse_records ((const guint8 *)"{}\0",3),"literal NUL rejected");
  a = parse (WRAP(LOGIN("https://example.invalid", "") "," LOGIN("https://example.invalid", "")));
  check (a && a->len==2 && ((PaBwRow *)g_ptr_array_index(a,1))->index==1,"duplicate records preserved for preview, not merged"); g_ptr_array_unref (a);
  a = parse (WRAP("")); check (a && a->len==0,"empty vault accepted"); g_ptr_array_unref(a);
  printf("PASS: %u synthetic record parsing checks; no credential storage accessed\n",passed);
  return 0;
}
