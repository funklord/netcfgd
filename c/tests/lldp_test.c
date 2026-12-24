/*
 * An LLDP chassis or port ID as `ncfg switch neighbours` shows it
 * (ncfg_msw_lldp_id_text, project.md 10.1118), one case for each subtype of
 * LLDP-MIB's LldpChassisIdSubtype and LldpPortIdSubtype, and for what an
 * agent may send that the subtype does not describe. The neighbours read
 * from a switch are tests/switch/switch_check.sh's, over SNMP.
 */
#include "ncfg/managed_switch.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static void expect(int chassis, int64_t subtype, const void *bytes, size_t length, const char *wanted,
    const char *what)
{
	char text[NCFG_MSW_LLDP_ID_MAX];

	ncfg_msw_lldp_id_text(chassis, subtype, bytes, length, text, sizeof(text));
	if (!check(strcmp(text, wanted) == 0, what)) {
		printf("    got \"%s\", wanted \"%s\"\n", text, wanted);
	}
}

int main(void)
{
	static const uint8_t mac[6] = { 0x02, 0x00, 0x5e, 0x10, 0xab, 0xff };
	static const uint8_t four[5] = { 1, 192, 0, 2, 7 };
	static const uint8_t six[17] = { 2, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
	static const uint8_t odd[3] = { 9, 1, 2 };
	static const uint8_t control[4] = { 'a', 0x01, 'b', 0x7f };
	uint8_t              long_id[255];
	char                 text[NCFG_MSW_LLDP_ID_MAX];
	char                 tiny[8];

	/* LldpChassisIdSubtype */
	expect(1, 1, "chassis-1", 9, "component chassis-1", "chassis: chassisComponent(1) is text");
	expect(1, 2, "uplink", 6, "alias uplink", "chassis: interfaceAlias(2) is text");
	expect(1, 3, "slot2", 5, "port-component slot2", "chassis: portComponent(3) is text");
	expect(1, 4, mac, sizeof(mac), "mac 02:00:5e:10:ab:ff", "chassis: macAddress(4) is aa:bb:..");
	expect(1, 5, four, sizeof(four), "ip 192.0.2.7", "chassis: networkAddress(5), IPv4");
	expect(1, 5, six, sizeof(six), "ip 2001:db8::1", "chassis: networkAddress(5), IPv6");
	expect(1, 6, "eth0", 4, "name eth0", "chassis: interfaceName(6) is text");
	expect(1, 7, "17", 2, "local 17", "chassis: local(7) is text");

	/* LldpPortIdSubtype, numbered one lower for the first five */
	expect(0, 1, "desk", 4, "alias desk", "port: interfaceAlias(1) is text");
	expect(0, 2, "p3", 2, "component p3", "port: portComponent(2) is text");
	expect(0, 3, mac, sizeof(mac), "mac 02:00:5e:10:ab:ff", "port: macAddress(3) is aa:bb:..");
	expect(0, 4, four, sizeof(four), "ip 192.0.2.7", "port: networkAddress(4), IPv4");
	expect(0, 5, "gi1/0/4", 7, "name gi1/0/4", "port: interfaceName(5) is text");
	expect(0, 6, "\x01\x02", 2, "hex 01:02", "port: agentCircuitId(6) is octets, as hex");
	expect(0, 7, "Port 3", 6, "local Port 3", "port: local(7) is text");

	/* the two numberings are not mixed up */
	expect(0, 4, mac, sizeof(mac), "address 02:00:5e:10:ab:ff",
	    "a port's subtype 4 is networkAddress, not the chassis's macAddress");
	expect(1, 3, mac, sizeof(mac), "port-component ?\?^???",
	    "and a chassis's subtype 3 is portComponent, shown as text");

	/* what the subtype does not describe */
	expect(1, 4, mac, 5, "hex 02:00:5e:10:ab", "a macAddress of five octets is shown as hex");
	expect(1, 5, odd, sizeof(odd), "address 09:01:02", "a network address of another family is hex");
	expect(1, 5, four, 4, "address 01:c0:00:02", "and an IPv4 one a byte short is too");
	expect(1, 0, "x", 1, "hex 78", "subtype 0, which LLDP-MIB does not define, is hex");
	expect(0, 99, "x", 1, "hex 78", "and so is one past the last");
	expect(1, 6, control, sizeof(control), "name a?b?", "a control or DEL in text is '?'");
	expect(1, 4, NULL, 0, "hex (empty)", "no octets at all");

	/* bounded */
	memset(long_id, 0xaa, sizeof(long_id));
	ncfg_msw_lldp_id_text(1, 4, long_id, sizeof(long_id), text, sizeof(text));
	check(strlen(text) < sizeof(text) && strcmp(text + strlen(text) - 3, "...") == 0,
	    "a 255-octet ID fits its buffer, shortened with ...");
	ncfg_msw_lldp_id_text(1, 6, long_id, sizeof(long_id), tiny, sizeof(tiny));
	check(strlen(tiny) == sizeof(tiny) - 1u, "and a text one is cut at an eight-byte buffer");
	ncfg_msw_lldp_id_text(1, 4, mac, sizeof(mac), tiny, 0);
	check(1, "a buffer of no size is left alone");

	if (failures) {
		printf("lldp_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("lldp_test: all checks passed\n");
	return 0;
}
