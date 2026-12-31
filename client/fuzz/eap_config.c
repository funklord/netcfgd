/*
 * A university's `.eap-config` file, which came by mail or off a web page.
 *
 * Besides memory, what holds: one that is taken names a network, a way to sign in and, but for
 * `pwd`, a certificate and nothing else as PEM; no value has a control character; and one that
 * is refused says why and leaves nothing behind.
 */
#include "fuzz.h"

#include "ncfg_eap_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void broken(const char *why)
{
	(void)fprintf(stderr, "%s\n", why);
	abort();
}

static void a_line(const char *text)
{
	for (; *text; text++) {
		if ((unsigned char)*text < 0x20u || *text == 0x7f) {
			broken("a control character in what was read");
		}
	}
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	ncfg_eap_config_file_t file;
	char                   err[512] = "";
	char                   who[512];
	const char            *at;

	if (!ncfg_eap_config_read((const char *)data, length, &file, err, sizeof(err))) {
		if (!err[0] || file.ssid[0] || file.ca_pem || file.password[0]) {
			broken("refused, with no reason or with something left");
		}
		return 0;
	}
	if (!file.ssid[0] || !file.method[0] || (strcmp(file.method, "pwd") != 0) != (file.ca_pem != NULL)) {
		broken("taken, and it cannot be joined, or not safely");
	}
	a_line(file.ssid);
	a_line(file.anonymous_identity);
	a_line(file.realm);
	a_line(file.username);
	a_line(file.password);
	a_line(file.server_names);
	a_line(file.provider);
	a_line(file.helpdesk);
	for (at = file.ca_pem; at && *at; at++) {
		if (!strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=- \n", *at)) {
			broken("a byte in the certificate that is none of base64's");
		}
	}
	if (ncfg_eap_config_identity(&file, "ann", who, sizeof(who), err, sizeof(err)) &&
	    strncmp(who, "ann", 3) != 0) {
		broken("a user name that is not the one given");
	}
	ncfg_eap_config_free(&file);
	return 0;
}
