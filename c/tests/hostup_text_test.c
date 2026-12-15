/*
 * hostup_text_test.c -- fuzznet's hostup answers as `ncfg holds` says them
 * (project.md 10.1022), from the lines the ml350's node gave on 2026-12-15.
 */
#include "ncfg/cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures;
static int checks;

static void check(int condition, const char *what)
{
	checks++;
	printf("%-70s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* 2026-12-15 06:45:00 UTC: fuzznet's holds below began a little before. */
#define NOW ((time_t)1797317100)

int main(void)
{
	char          out[2048];
	unsigned long next = 99;

	(void)setenv("TZ", "UTC", 1);
	tzset();

	check(ncfg_cli_hostup_get_text("dl180g6-01", "ok held 1797316729 2 0\n", NOW, out,
	          sizeof(out)) &&
	        strcmp(out, "dl180g6-01: held until 06:38, by 2 holds; heard 0 s ago\n") == 0,
	    "a held machine says until when, by how many, and when it was heard");
	check(ncfg_cli_hostup_get_text("ml350g6-01", "ok idle - 0\n", NOW, out, sizeof(out)) &&
	        strcmp(out, "ml350g6-01: nothing holds it; heard 0 s ago\n") == 0,
	    "an idle one says nothing holds it");
	check(ncfg_cli_hostup_get_text("dl180g6-03", "ok idle 1797403500 -\n", NOW, out,
	          sizeof(out)) &&
	        strcmp(out, "dl180g6-03: nothing holds it until a hold starts at 2026-12-16 06:45; "
	                    "never heard\n") == 0,
	    "and a hold to come on another day is dated");
	check(ncfg_cli_hostup_get_text("x", "ok held 1797316729 1 7300\n", NOW, out, sizeof(out)) &&
	        strstr(out, "by 1 hold;") && strstr(out, "heard 2 h ago"),
	    "one hold is one, and long silences are said in hours");
	check(!ncfg_cli_hostup_get_text("x", "ok something else\n", NOW, out, sizeof(out)),
	    "an answer it does not know is left for the caller to print as it came");

	check(ncfg_cli_hostup_list_text("ok 0 2 0 "
	          "3d83d3269059f1ff,30a4b9a31cd2ce25,netcfgd_nfs,1797313832,900,0,1797314732 "
	          "3d83d3269059f1ff,3d83d3269059f1ff,netcfgd_nfs-server,1797313612,900,0,1797314512\n",
	          NOW, out, sizeof(out), &next) &&
	        strcmp(out,
	            "3d83d3269059f1ff  held by 30a4b9a31cd2ce25 as netcfgd_nfs until 06:05\n"
	            "3d83d3269059f1ff  held by 3d83d3269059f1ff as netcfgd_nfs-server until 06:01\n") == 0 &&
	        next == 0u,
	    "each hold is a line: whose machine, by whom, as what, until when");
	check(ncfg_cli_hostup_list_text("ok 0 1 1 "
	          "aaaaaaaaaaaaaaaa,bbbbbbbbbbbbbbbb,funk_backup,1797400000,3600,86400,1797403600\n",
	          NOW, out, sizeof(out), &next) &&
	        strstr(out, "from 2026-12-16") && strstr(out, "again each period") && next == 1u,
	    "a hold to come says when it starts and that it repeats, and more is paged");
	check(ncfg_cli_hostup_list_text("ok 0 0 0\n", NOW, out, sizeof(out), &next) &&
	        out[0] == '\0' && next == 0u,
	    "an empty list is empty");
	check(!ncfg_cli_hostup_list_text("denied no\n", NOW, out, sizeof(out), &next),
	    "and a refusal is not a list");

	printf("hostup_text_test: %d of %d checks failed\n", failures, checks);
	return failures ? 1 : 0;
}
