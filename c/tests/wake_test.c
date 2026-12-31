/*
 * wake_test.c -- which device `ncfg wake` calls, and with what (project.md 10.1189).
 *
 * That the frame reaches the right wire is tests/live/wake.sh's.
 */
#include "ncfg/wake.h"

#include "ncfg/base.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAILED: %s\n", what);
		failures++;
	}
}

static char *text(const char *from)
{
	return (char *)(uintptr_t)from;
}

int main(void)
{
	ncfg_dhcp_host_t        hosts[] = { { text("nas"), text("02:00:00:00:00:AA"), text("10.1.0.10") },
		{ text("tv"), text("02:00:00:00:00:BB"), text("10.1.0.11") } };
	ncfg_dhcp_server_t      server;
	ncfg_interface_t        interface;
	ncfg_document_t         document;
	ncfg_observed_lease_t   leases[] = { { text("10.1.0.50"), text("02:00:00:00:00:cc"), text("Laptop"), 0 },
		{ text("10.1.0.51"), text("02:00:00:00:00:dd"), text("phone"), 0 },
		{ text("10.1.0.52"), text("02:00:00:00:00:ee"), text("phone"), 0 },
		{ text("10.1.0.53"), text("02:00:00:00:00:ff"), text("nas"), 0 },
		{ text("fd00::1"), text(""), text("six"), 0 } };
	ncfg_observed_backend_t backend;
	ncfg_observed_t         observed;
	uint8_t                 mac[6];
	uint8_t                 frame[NCFG_WAKE_FRAME];
	const char             *where;
	char                    err[NCFG_ERROR_MAX] = "";
	size_t                  at;
	int                     whole = 1;

	memset(&server, 0, sizeof(server));
	memset(&interface, 0, sizeof(interface));
	memset(&document, 0, sizeof(document));
	memset(&backend, 0, sizeof(backend));
	memset(&observed, 0, sizeof(observed));
	server.hosts = hosts;
	server.host_count = 2u;
	interface.name = text("br0");
	interface.dhcp_server = &server;
	document.interfaces = &interface;
	document.interface_count = 1u;
	backend.interface = text("br1");
	backend.leases = leases;
	backend.lease_count = sizeof(leases) / sizeof(leases[0]);
	observed.backends = &backend;
	observed.backend_count = 1u;

	check(ncfg_wake_find(&document, &observed, "NAS", mac, &where, err, sizeof(err)) &&
	    mac[5] == 0xaa && where && strcmp(where, "br0") == 0,
	    "a name given here wins over a device that calls itself the same");
	check(ncfg_wake_find(&document, &observed, "laptop", mac, &where, err, sizeof(err)) &&
	    mac[5] == 0xcc && where && strcmp(where, "br1") == 0, "a lease's own name does");
	check(ncfg_wake_find(&document, &observed, "10.1.0.11", mac, &where, err, sizeof(err)) &&
	    mac[5] == 0xbb, "so does an address");
	check(ncfg_wake_find(&document, &observed, "02:00:00:00:00:bb", mac, &where, err, sizeof(err)) &&
	    where && strcmp(where, "br0") == 0, "a hardware address known here is called where it is");
	check(ncfg_wake_find(NULL, NULL, "02:00:00:00:00:01", mac, &where, err, sizeof(err)) &&
	    mac[5] == 1u && !where, "and one that is not, anywhere");
	check(!ncfg_wake_find(&document, &observed, "phone", mac, &where, err, sizeof(err)) &&
	    strstr(err, "two devices"), "two of a name are refused");
	check(!ncfg_wake_find(&document, &observed, "six", mac, &where, err, sizeof(err)),
	    "one with no hardware address is not known");
	check(!ncfg_wake_find(&document, &observed, "ff:ff:ff:ff:ff:ff", mac, &where, err, sizeof(err)) &&
	    strstr(err, "a group's"), "everybody's address is nobody's");
	mac[0] = 2;
	ncfg_wake_frame(mac, frame);
	for (at = 0; at < NCFG_WAKE_FRAME; at++) {
		whole = whole && frame[at] == (at < 6u ? 0xffu : mac[at % 6u]);
	}
	check(whole, "the frame is six 0xff and the address sixteen times");
	if (failures) {
		return 1;
	}
	printf("wake_test: all checks passed\n");
	return 0;
}
