/*
 * own_address_test.c -- what is no end to be known by.
 *
 * What the kernel answers where there is one is `tests/live/ds_lite.sh`'s: a unit
 * test has no way to anywhere. Here is every refusal, and that each says why.
 */
#include "ncfg/own_address.h"

#include "ncfg/base.h"

#include <stdio.h>
#include <string.h>

static int checks;
static int failures;

static void check(int ok, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
	}
	printf("%-72s %s\n", what, ok ? "ok" : "FAILED");
}

static ncfg_wire_ip_t of(const char *text)
{
	ncfg_wire_ip_t address;

	memset(&address, 0, sizeof(address));
	(void)ncfg_wire_ip_parse(text, &address, NULL, 0);
	return address;
}

int main(void)
{
	const ncfg_wire_ip_t four = of("192.0.2.1");
	const ncfg_wire_ip_t nowhere = of("2001:db8::dead");
	const ncfg_wire_ip_t loopback = of("::1");
	ncfg_wire_ip_t       out;
	char                 why[NCFG_ERROR_MAX] = "";

	check(!ncfg_own_address_held(NULL) && !ncfg_own_address_held(&four),
	    "no address, and an IPv4 one, are not held");
	check(!ncfg_own_address_held(&nowhere), "nor is one of the documentation's");
	check(!ncfg_own_address_towards(&four, NULL, 0, &out, why, sizeof(why)) && why[0],
	    "there is no way over IPv6 to an IPv4 address");
	why[0] = '\0';
	check(!ncfg_own_address_towards(&nowhere, "no-such0", 0, &out, why, sizeof(why)) &&
	    strstr(why, "2001:db8::dead over no-such0"), "nor over an interface that is not there, said by name");
	why[0] = '\0';
	check(!ncfg_own_address_towards(&loopback, NULL, 0, &out, why, sizeof(why)) && why[0],
	    "nor is ::1 an end anybody else could answer to");
	printf("own_address_test: %d checks, %d failed\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
