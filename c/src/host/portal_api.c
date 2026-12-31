/*
 * portal_api.c -- asking the network itself whether somebody must sign in
 * (project.md 10.1168).
 *
 * A network may say with its lease where its captive portal's API is (RFC 8910,
 * DHCP option 114), and the API answers in JSON whether this device is held back
 * and where to sign in (RFC 8908). So nothing has to be configured and no third
 * party is asked, which is what kept the check behind a URL of the operator's
 * (0061, 0095).
 *
 * THE FAR SIDE IS THE NETWORK, AND NOT TRUSTED
 *   Everything here but `ncfg_portal_api_verdict` runs in the helper that has
 *   given up its privileges, under an alarm. What comes back is one word and one
 *   address, and the address is held to a set of characters before anything
 *   keeps it: it is opened by a person and handed to hooks that run as root.
 */
#include "ncfg/portal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/unifi.h"
#include "ncfg_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The most of a bundle that is read. Debian's is about 220 KB. */
#define AUTHORITIES_MAX (4u * 1024u * 1024u)

static const char captive_word[] = "captive";
static const char free_word[] = "free";

static int made_of_url_characters(const char *text)
{
	static const char also[] = "-._~:/?#[]@&+,=%";
	size_t            at;

	for (at = 0; text[at] != '\0'; at++) {
		const char one = text[at];

		if (!((one >= '0' && one <= '9') || (one >= 'a' && one <= 'z') ||
		        (one >= 'A' && one <= 'Z') || strchr(also, one))) {
			return 0;
		}
	}
	return 1;
}

static int valid_with(const char *url, const char *scheme)
{
	const size_t length = strlen(scheme);

	return strncmp(url, scheme, length) == 0 && url[length] != '\0' && url[length] != '/' &&
	    strlen(url) < (size_t)NCFG_PORTAL_URL_MAX && made_of_url_characters(url);
}

int ncfg_portal_api_valid(const char *url)
{
	return url && valid_with(url, "https://");
}

int ncfg_portal_page_valid(const char *url)
{
	return url && (valid_with(url, "https://") || valid_with(url, "http://"));
}

int ncfg_portal_api_read(const char *body, size_t length, char *said, size_t said_size, char *err,
    size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_json_parse(body ? body : "", length, err, err_size);
	const char      *text;
	char             page[NCFG_PORTAL_URL_MAX];
	size_t           page_length = 0u;
	uint32_t         root;
	uint32_t         captive;

	if (!doc) {
		return 0;
	}
	root = ncfg_json_root(doc);
	captive = ncfg_json_member(doc, root, "captive");
	/* Asked with both fallbacks: a member that is absent or not a boolean answers
	 * with whatever it was given. */
	if (ncfg_json_bool(doc, captive, 0) != ncfg_json_bool(doc, captive, 1)) {
		ncfg_error_set(err, err_size, "the network's sign-in service did not say whether this "
		    "machine is held back");
		ncfg_json_free(doc);
		return 0;
	}
	if (!ncfg_json_bool(doc, captive, 0)) {
		(void)snprintf(said, said_size, "%s", free_word);
	} else {
		text = ncfg_json_string(doc, ncfg_json_member(doc, root, "user-portal-url"), &page_length);
		if (!text || page_length >= sizeof(page) || memchr(text, '\0', page_length)) {
			page_length = 0u;
		}
		memcpy(page, text ? text : "", page_length);
		page[page_length] = '\0';
		/* Whole or not at all: the first half of an address is another address. */
		if (!ncfg_portal_page_valid(page) || page_length + sizeof(captive_word) >= said_size) {
			page[0] = '\0';
		}
		(void)snprintf(said, said_size, "%s%s%s", captive_word, page[0] ? " " : "", page);
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_portal_api_verdict(const char *said, ncfg_portal_result_t *out)
{
	const size_t word = sizeof(captive_word) - 1u;

	memset(out, 0, sizeof(*out));
	if (strcmp(said, free_word) == 0) {
		out->verdict = NCFG_PORTAL_VERDICT_CLEAR;
		(void)snprintf(out->detail, sizeof(out->detail), "the network says nothing is held back");
		return;
	}
	if (strncmp(said, captive_word, word) != 0 || (said[word] != '\0' && said[word] != ' ')) {
		out->verdict = NCFG_PORTAL_VERDICT_UNREACHABLE;
		(void)snprintf(out->detail, sizeof(out->detail), "the probe helper said nothing usable");
		return;
	}
	out->verdict = NCFG_PORTAL_VERDICT_PORTAL;
	/* Checked again on this side: the line came through a pipe from a process
	 * that spoke to the far side. */
	if (said[word] == ' ' && ncfg_portal_page_valid(said + word + 1u)) {
		(void)snprintf(out->page, sizeof(out->page), "%s", said + word + 1u);
	}
	(void)snprintf(out->detail, sizeof(out->detail), "the network says somebody must sign in");
}

/* The system's authorities as text, or NULL where this machine has none. */
static char *authorities(size_t *length)
{
	static const char *const places[] = { "/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem", "/etc/ssl/ca-bundle.pem" };
	size_t                   at;

	for (at = 0; at < sizeof(places) / sizeof(places[0]); at++) {
		FILE  *file = fopen(places[at], "re");
		char  *text;
		size_t got;

		if (!file) {
			continue;
		}
		text = malloc(AUTHORITIES_MAX + 1u);
		got = text ? fread(text, 1u, AUTHORITIES_MAX, file) : 0u;
		(void)fclose(file);
		if (got) {
			text[got] = '\0';
			*length = got + 1u;
			return text;
		}
		free(text);
	}
	return NULL;
}

int ncfg_portal_api_fetch(const char *url, char *said, size_t said_size, char *err,
    size_t err_size)
{
	static const char who[] = "the network's sign-in service";
	ncfg_buf_t        body;
	size_t            length = 0u;
	char             *trusted;
	int               status = 0;
	int               ok;

	if (!ncfg_portal_api_valid(url)) {
		ncfg_error_set(err, err_size, "what the network announced is not an https:// address");
		return 0;
	}
	trusted = authorities(&length);
	if (!trusted) {
		ncfg_error_set(err, err_size, "this machine has no list of certificate authorities to "
		    "check %s by (the package `ca-certificates`)", who);
		return 0;
	}
	ncfg_buf_init(&body, 0);
	ok = ncfg_https_get_public(url, trusted, length, who, &status, &body, err, err_size);
	free(trusted);
	if (ok && status != 200) {
		ncfg_error_set(err, err_size, "%s answered %d", who, status);
		ok = 0;
	}
	ok = ok && ncfg_portal_api_read(body.data, body.length, said, said_size, err, err_size);
	ncfg_buf_free(&body);
	return ok;
}
