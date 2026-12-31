/*
 * A `WIFI:` code, which is whatever somebody stuck on a wall.
 *
 * Besides memory, what holds: one that is taken has a name of 1 to 32 bytes with
 * no control character, a passphrase exactly where it is not open, and none in
 * a refusal; and where it can be written again, what is written reads back as
 * the same network.
 */
#include "fuzz.h"

#include "ncfg_wifi_code.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void broken(const char *why)
{
	(void)fprintf(stderr, "%s\n", why);
	abort();
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	ncfg_wifi_code_t code;
	ncfg_wifi_code_t back;
	char             text[NCFG_WIFI_CODE_MAX];
	char             err[512] = "";
	size_t           at;

	if (!ncfg_wifi_code_read((const char *)data, length, &code, err, sizeof(err))) {
		if (!err[0] || code.ssid_size != 0u || code.passphrase[0]) {
			broken("refused, with no reason or with something left");
		}
		return 0;
	}
	if (code.ssid_size == 0u || code.ssid_size > sizeof(code.ssid) ||
	    (code.security == NCFG_WIFI_CODE_OPEN) != (code.passphrase[0] == '\0')) {
		broken("taken, and it is no network");
	}
	for (at = 0; at < code.ssid_size; at++) {
		if (code.ssid[at] < 0x20u || code.ssid[at] == 0x7fu) {
			broken("a control character in the name");
		}
	}
	if (ncfg_wifi_code_write(&code, text, sizeof(text), err, sizeof(err))) {
		if (!ncfg_wifi_code_read(text, strlen(text), &back, err, sizeof(err)) ||
		    back.ssid_size != code.ssid_size || memcmp(back.ssid, code.ssid, code.ssid_size) != 0 ||
		    strcmp(back.passphrase, code.passphrase) != 0 || back.hidden != code.hidden) {
			broken("written and read back, and another network");
		}
	}
	return 0;
}
