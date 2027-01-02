/*
 * The rules of a provider that shares an IPv4 address by its ports, from its DHCPv6 or
 * from paper (`ncfg_shared_address_of`, project.md 10.1210): text from a network this
 * machine has just joined, and every number in it is shifted by.
 *
 * Input: the rules, and after a newline the prefixes this machine holds, one to a line.
 * The invariants: what is taken has both ends as IPv6 addresses and an address as IPv4,
 * its runs are ports, each of them ours by the question a port forward is judged by, and
 * none of them overlaps the one before; what is refused says why.
 */
#include "fuzz.h"

#include "ncfg/base.h"
#include "ncfg/shared_address.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

static void holds(const ncfg_shared_address_t *shared)
{
	unsigned char bytes[16];
	size_t        at;
	unsigned      last = 0;

	if (inet_pton(AF_INET, shared->address, bytes) != 1 || inet_pton(AF_INET6, shared->local, bytes) != 1 ||
	    inet_pton(AF_INET6, shared->relay, bytes) != 1 ||
	    ncfg_shared_runs(shared) > NCFG_SHARED_RUNS_MAX) {
		abort();
	}
	for (at = 0; at < ncfg_shared_runs(shared); at++) {
		uint16_t from = 0;
		uint16_t to = 0;

		ncfg_shared_run(shared, at, &from, &to);
		if (from <= last || to < from || !ncfg_shared_port_is_ours(shared, from) ||
		    !ncfg_shared_port_is_ours(shared, to) ||
		    (shared->length > 0u && to < 65535u && ncfg_shared_port_is_ours(shared, to + 1u))) {
			abort();
		}
		last = to;
	}
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static const char *const types[] = { "map-e", "lw4o6" };
	char       *text = ncfg_fuzz_text(data, length);
	const char *held[8];
	size_t      count = 0;
	char       *line;
	size_t      at;

	if (!text) {
		return 0;
	}
	line = strchr(text, '\n');
	while (line && count < sizeof(held) / sizeof(held[0])) {
		*line++ = '\0';
		held[count++] = line;
		line = strchr(line, '\n');
	}
	for (at = 0; at < 2u; at++) {
		ncfg_shared_address_t shared;
		char                  why[NCFG_ERROR_MAX];

		why[0] = '\0';
		if (ncfg_shared_address_of(types[at], text, held, count, &shared, why, sizeof(why))) {
			holds(&shared);
			if (!ncfg_shared_rules_valid(types[at], text, NULL, 0)) {
				abort(); /* refused where it is written, and it works */
			}
		} else if (!why[0]) {
			abort();
		}
	}
	free(text);
	return 0;
}
