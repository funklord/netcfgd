/*
 * visited_find_test.c -- which machine a person means, of those that let them in
 * before (project.md 10.1049): the name they gave it, or the start of its key.
 * The rest of `ncfg/visit.h` is fuzznet's client, run live by node_visit.sh.
 */
#include "ncfg/visit.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what)
{
	printf("%-72s %s\n", what, ok ? "ok" : "FAILED");
	failures += !ok;
}

int main(void)
{
	static ncfg_visited_t rows[4];
	size_t                at = 99;

	memset(rows[0].host, 'a', 64);
	memset(rows[1].host, 'b', 64);
	memset(rows[2].host, 'b', 60);
	memset(rows[2].host + 60, 'c', 4);
	memset(rows[3].host, 'd', 64);
	(void)snprintf(rows[0].name, sizeof(rows[0].name), "Cabin");
	(void)snprintf(rows[1].name, sizeof(rows[1].name), "aaaa");
	(void)snprintf(rows[2].name, sizeof(rows[2].name), "shop");
	(void)snprintf(rows[3].name, sizeof(rows[3].name), "Shop");
	(void)snprintf(rows[0].principal, sizeof(rows[0].principal), "login:fuzznet:al");
	(void)snprintf(rows[1].principal, sizeof(rows[1].principal), "fuzznet:%s", "ab");

	check(ncfg_visited_find(rows, 4, "cabin", &at) == 1 && at == 0, "a name, in any case");
	check(ncfg_visited_find(rows, 4, "aaaa", &at) == 1 && at == 1,
	    "a name that reads as the start of another's key is the name");
	check(ncfg_visited_find(rows, 4, "aaaaa", &at) == 1 && at == 0, "the start of a key");
	check(ncfg_visited_find(rows, 4, rows[2].host, &at) == 1 && at == 2, "a key whole");
	check(ncfg_visited_find(rows, 4, "bbbbbb", &at) == -1, "a start two keys share is neither");
	check(ncfg_visited_find(rows, 4, "SHOP", &at) == -1, "nor is a name two have");
	check(ncfg_visited_find(rows, 4, "ddd", &at) == 0, "three digits are too few for a key");
	check(ncfg_visited_find(rows, 4, "", &at) == 0, "nothing is no machine's name");
	check(ncfg_visited_find(rows, 0, "cabin", &at) == 0, "and of none there is none");
	check(!ncfg_visited_by_key(&rows[0]) && ncfg_visited_by_key(&rows[1]),
	    "a key's visit is told from a login whatever the login's name");
	if (failures) {
		return 1;
	}
	printf("visited_find: every check passed\n");
	return 0;
}
