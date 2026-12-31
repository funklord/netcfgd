/*
 * ncfg_eap_config.c -- the file described in ncfg_eap_config.h.
 *
 * The XML is read by a walker of what these files use and no more: elements, their text with
 * the five named entities and numbered ones, comments and CDATA. A path of open elements is
 * kept, since `Type` means one thing in an EAPMethod and another inside the tunnel.
 */
#include "ncfg_eap_config.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEPTH_MAX 16
#define ELEMENT_MAX 40
/* A certificate is a few KiB; base64, with room for a large key. */
#define CA_MAX    (32u * 1024u)
#define CA_COUNT  16u

/* One way of signing in, as the file goes. */
typedef struct {
	int    type;        /* the EAP number; 0 for none said */
	int    inner_eap;   /* inside the tunnel, another EAP */
	int    inner_plain; /* or one that is none */
	char   anonymous[NCFG_EAP_CONFIG_TEXT_MAX];
	char   realm[NCFG_EAP_CONFIG_TEXT_MAX];
	char   username[NCFG_EAP_CONFIG_TEXT_MAX];
	char   password[NCFG_EAP_CONFIG_TEXT_MAX];
	char   servers[NCFG_EAP_CONFIG_TEXT_MAX * 4u];
	char  *ca_pem;
	size_t ca_count;
	int    too_much;
} way_t;

typedef struct {
	const char *at;
	const char *end;
	char        path[DEPTH_MAX][ELEMENT_MAX];
	int         depth;
	char       *err;
	size_t      err_size;
} walk_t;

static int refuse(walk_t *walk, const char *format, ...) __attribute__((format(printf, 2, 3)));
static int refuse(walk_t *walk, const char *format, ...)
{
	va_list arguments;

	if (walk->err && walk->err_size > 0) {
		va_start(arguments, format);
		(void)vsnprintf(walk->err, walk->err_size, format, arguments);
		va_end(arguments);
	}
	return 0;
}

static void wipe(void *at, size_t size)
{
	volatile unsigned char *walk = at;

	while (size--) {
		*walk++ = 0;
	}
}

static int is_space(char one)
{
	return one == ' ' || one == '\t' || one == '\n' || one == '\r';
}

static int starts(const walk_t *walk, const char *word)
{
	const size_t length = strlen(word);

	return (size_t)(walk->end - walk->at) >= length && memcmp(walk->at, word, length) == 0;
}

/* Past WORD, or 0 where it does not come. */
static int past(walk_t *walk, const char *word)
{
	const size_t length = strlen(word);

	for (; (size_t)(walk->end - walk->at) >= length; walk->at++) {
		if (memcmp(walk->at, word, length) == 0) {
			walk->at += length;
			return 1;
		}
	}
	return 0;
}

/* The element DEPTH back from the innermost, "" where there is none. */
static const char *outer(const walk_t *walk, int back)
{
	return walk->depth > back ? walk->path[walk->depth - 1 - back] : "";
}

static int within(const walk_t *walk, const char *name)
{
	int at;

	for (at = 0; at < walk->depth; at++) {
		if (strcmp(walk->path[at], name) == 0) {
			return 1;
		}
	}
	return 0;
}

/* A character as UTF-8. How many bytes, 0 for one that is no character of a text. */
static size_t utf8(unsigned long point, char out[4])
{
	if (point < 0x20u || point == 0x7fu || point > 0x10ffffu ||
	    (point >= 0xd800u && point <= 0xdfffu)) {
		return 0;
	}
	if (point < 0x80u) {
		out[0] = (char)point;
		return 1;
	}
	if (point < 0x800u) {
		out[0] = (char)(0xc0u | (point >> 6));
		out[1] = (char)(0x80u | (point & 0x3fu));
		return 2;
	}
	if (point < 0x10000u) {
		out[0] = (char)(0xe0u | (point >> 12));
		out[1] = (char)(0x80u | ((point >> 6) & 0x3fu));
		out[2] = (char)(0x80u | (point & 0x3fu));
		return 3;
	}
	out[0] = (char)(0xf0u | (point >> 18));
	out[1] = (char)(0x80u | ((point >> 12) & 0x3fu));
	out[2] = (char)(0x80u | ((point >> 6) & 0x3fu));
	out[3] = (char)(0x80u | (point & 0x3fu));
	return 4;
}

/* The `&...;` at the walk, as bytes. */
static int entity(walk_t *walk, char out[4], size_t *length)
{
	static const struct {
		const char *name;
		char        is;
	} named[] = { { "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' },
		{ "&apos;", '\'' } };
	unsigned long point = 0;
	size_t        at;
	int           base = 10;
	int           digits = 0;

	for (at = 0; at < sizeof(named) / sizeof(named[0]); at++) {
		if (starts(walk, named[at].name)) {
			walk->at += strlen(named[at].name);
			out[0] = named[at].is;
			*length = 1;
			return 1;
		}
	}
	if (!starts(walk, "&#")) {
		return 0;
	}
	walk->at += 2;
	if (walk->at < walk->end && *walk->at == 'x') {
		base = 16;
		walk->at++;
	}
	for (; walk->at < walk->end && digits < 8 && isxdigit((unsigned char)*walk->at); walk->at++) {
		const char one = *walk->at;
		const int  value = one <= '9' ? one - '0' : (one | 0x20) - 'a' + 10;

		if (value >= base) {
			return 0;
		}
		point = point * (unsigned long)base + (unsigned long)value;
		digits++;
	}
	if (digits == 0 || walk->at >= walk->end || *walk->at != ';') {
		return 0;
	}
	walk->at++;
	*length = utf8(point, out);
	return *length > 0;
}

/*
 * The text up to the next element, trimmed, into OUT; what does not fit is 0 in FITS. Ends at a
 * `<` that opens or closes one. Comments go, CDATA stays.
 */
static int text_here(walk_t *walk, char *out, size_t out_size, int *fits)
{
	size_t length = 0;

	*fits = 1;
	while (walk->at < walk->end) {
		char   bytes[4] = { *walk->at, 0, 0, 0 };
		size_t count = 1;

		if (starts(walk, "<!--")) {
			if (!past(walk, "-->")) {
				return refuse(walk, "this file ends in the middle of a comment");
			}
			continue;
		}
		if (starts(walk, "<![CDATA[")) {
			const char *from = walk->at + 9;

			walk->at = from;
			if (!past(walk, "]]>")) {
				return refuse(walk, "this file ends in the middle of a text");
			}
			for (; from < walk->at - 3; from++) {
				if (length + 1u < out_size) {
					out[length++] = *from;
				} else {
					*fits = 0;
				}
			}
			continue;
		}
		if (bytes[0] == '<') {
			break;
		}
		if (bytes[0] == '&') {
			if (!entity(walk, bytes, &count)) {
				return refuse(walk, "this file uses a name it does not define, so it is damaged");
			}
		} else {
			walk->at++;
		}
		if (length == 0 && count == 1 && is_space(bytes[0])) {
			continue;
		}
		if (length + count >= out_size) {
			*fits = 0;
			continue;
		}
		memcpy(out + length, bytes, count);
		length += count;
	}
	while (length > 0 && is_space(out[length - 1u])) {
		length--;
	}
	out[length] = '\0';
	return 1;
}

/* A line of text, as an identity or a name must be. */
static int is_line(const char *text)
{
	for (; *text; text++) {
		if ((unsigned char)*text < 0x20u || *text == 0x7f) {
			return 0;
		}
	}
	return 1;
}

static void keep(char *out, size_t out_size, const char *text, int fits, int *too_much)
{
	if (!fits || strlen(text) >= out_size || !is_line(text)) {
		*too_much = 1;
		return;
	}
	if (!out[0]) {
		memcpy(out, text, strlen(text) + 1u);
	}
}

/* A name a certificate can have: letters, digits, dots and dashes. */
static int is_host_name(const char *text)
{
	const char *at;

	for (at = text; *at; at++) {
		if (!isalnum((unsigned char)*at) && *at != '.' && *at != '-') {
			return 0;
		}
	}
	return at != text;
}

/* One more certificate, its base64 wrapped as PEM. */
static int keep_ca(walk_t *walk, way_t *way, const char *text)
{
	static const char opening[] = "-----BEGIN CERTIFICATE-----\n";
	static const char closing[] = "-----END CERTIFICATE-----\n";
	const size_t      had = way->ca_pem ? strlen(way->ca_pem) : 0;
	const size_t      length = strlen(text);
	size_t            digits = 0;
	size_t            pad = 0;
	size_t            at;
	char             *grown;
	char             *to;

	if (way->ca_count >= CA_COUNT) {
		return refuse(walk, "this file has more certificates than one place needs");
	}
	grown = realloc(way->ca_pem, had + length + length / 64u + sizeof(opening) + sizeof(closing) + 2u);
	if (!grown) {
		return refuse(walk, "out of memory");
	}
	way->ca_pem = grown;
	to = grown + had;
	memcpy(to, opening, sizeof(opening));
	to += sizeof(opening) - 1u;
	for (at = 0; at < length; at++) {
		const char one = text[at];

		if (is_space(one)) {
			continue;
		}
		if (one == '=') {
			pad++;
		} else if (pad > 0 || (!isalnum((unsigned char)one) && one != '+' && one != '/')) {
			return refuse(walk, "a certificate in this file is not one: it is damaged");
		}
		*to++ = one;
		if (++digits % 64u == 0) {
			*to++ = '\n';
		}
	}
	/* The first byte of any certificate is 0x30, which is `M` and one more. */
	if (digits < 64u || digits % 4u != 0 || pad > 2u || grown[had + sizeof(opening) - 1u] != 'M') {
		return refuse(walk, "a certificate in this file is not one: it is damaged");
	}
	if (digits % 64u != 0) {
		*to++ = '\n';
	}
	memcpy(to, closing, sizeof(closing));
	way->ca_count++;
	return 1;
}

/* The way of signing in as `wifi_add` has it, or 0 where netcfgd has none for it. */
static int way_words(const way_t *way, char *method, size_t method_size, char *phase2,
    size_t phase2_size)
{
	static const struct {
		int         type;
		int         inner_eap;
		int         inner_plain;
		const char *method;
		const char *phase2;
	} ways[] = {
		{ 25, 26, 0, "peap", "auth=MSCHAPV2" },
		{ 25, 0, 3, "peap", "auth=MSCHAPV2" },
		{ 25, 6, 0, "peap", "auth=GTC" },
		{ 25, 0, 0, "peap", "auth=MSCHAPV2" },
		{ 21, 0, 1, "ttls", "auth=PAP" },
		{ 21, 0, 2, "ttls", "auth=MSCHAP" },
		{ 21, 0, 3, "ttls", "auth=MSCHAPV2" },
		{ 21, 26, 0, "ttls", "autheap=MSCHAPV2" },
		{ 21, 6, 0, "ttls", "autheap=GTC" },
		{ 52, 0, 0, "pwd", "" }
	};
	size_t at;

	for (at = 0; at < sizeof(ways) / sizeof(ways[0]); at++) {
		if (ways[at].type == way->type && ways[at].inner_eap == way->inner_eap &&
		    ways[at].inner_plain == way->inner_plain) {
			(void)snprintf(method, method_size, "%s", ways[at].method);
			(void)snprintf(phase2, phase2_size, "%s", ways[at].phase2);
			return 1;
		}
	}
	return 0;
}

static void way_free(way_t *way)
{
	free(way->ca_pem);
	wipe(way, sizeof(*way));
}

/* What was read of the whole file besides what is kept. */
typedef struct {
	int  providers;
	int  has_eduroam;   /* its Passpoint number, where no name is given */
	int  wants_own;     /* a way that needs a certificate of one's own */
	int  untrusted;     /* a way with no certificate to check the server by */
	int  unknown;
	int  too_much;
	way_t way;
} found_t;

/* The way just closed becomes the file's where it is the first that can be used: they are in
 * the order the place prefers. */
static void settle_way(found_t *found, ncfg_eap_config_file_t *out)
{
	way_t *way = &found->way;

	if (!out->method[0]) {
		if (way->type == 13) {
			found->wants_own = 1;
		} else if (way->too_much) {
			found->too_much = 1;
		} else if (!way_words(way, out->method, sizeof(out->method), out->phase2,
		               sizeof(out->phase2))) {
			found->unknown = 1;
		} else if (way->type != 52 && !way->ca_pem) {
			out->method[0] = '\0';
			found->untrusted = 1;
		} else {
			(void)snprintf(out->anonymous_identity, sizeof(out->anonymous_identity), "%s",
			    way->type != 52 ? way->anonymous : "");
			(void)snprintf(out->realm, sizeof(out->realm), "%s", way->realm);
			(void)snprintf(out->username, sizeof(out->username), "%s", way->username);
			(void)snprintf(out->password, sizeof(out->password), "%s", way->password);
			if (way->type != 52) {
				(void)snprintf(out->server_names, sizeof(out->server_names), "%s", way->servers);
				out->ca_pem = way->ca_pem;
				way->ca_pem = NULL;
			}
		}
	}
	way_free(way);
}

/* What the text of the element just opened says. */
static int take_text(walk_t *walk, found_t *found, ncfg_eap_config_file_t *out, const char *text,
    int fits)
{
	const char *name = outer(walk, 0);
	const char *in = outer(walk, 1);
	way_t      *way = &found->way;

	if (within(walk, "AuthenticationMethod")) {
		const int inner = within(walk, "InnerAuthenticationMethod");

		if (strcmp(name, "Type") == 0) {
			const int number = fits && text[0] && strlen(text) < 5u &&
			    strspn(text, "0123456789") == strlen(text) ? atoi(text) : -1;

			if (strcmp(in, "NonEAPAuthMethod") == 0) {
				way->inner_plain = number;
			} else if (inner) {
				way->inner_eap = number;
			} else {
				way->type = number;
			}
		} else if (strcmp(name, "CA") == 0 && !inner) {
			if (!fits) {
				return refuse(walk, "a certificate in this file is larger than one is");
			}
			return keep_ca(walk, way, text);
		} else if (strcmp(name, "ServerID") == 0 && !inner) {
			const size_t had = strlen(way->servers);

			if (!fits || !is_host_name(text) ||
			    had + strlen(text) + 2u > sizeof(way->servers)) {
				way->too_much = 1;
			} else {
				(void)snprintf(way->servers + had, sizeof(way->servers) - had, "%s%s",
				    had ? ";" : "", text);
			}
		} else if (strcmp(name, "OuterIdentity") == 0 || strcmp(name, "AnonymousIdentity") == 0) {
			keep(way->anonymous, sizeof(way->anonymous), text, fits, &way->too_much);
		} else if (strcmp(name, "InnerIdentitySuffix") == 0) {
			keep(way->realm, sizeof(way->realm), text, fits, &way->too_much);
		} else if (strcmp(name, "UserName") == 0) {
			keep(way->username, sizeof(way->username), text, fits, &way->too_much);
		} else if (strcmp(name, "Password") == 0) {
			keep(way->password, sizeof(way->password), text, fits, &way->too_much);
		}
		return 1;
	}
	if (strcmp(in, "IEEE80211") == 0 && strcmp(name, "SSID") == 0) {
		if (!fits || strlen(text) >= sizeof(out->ssid) || !text[0] || !is_line(text)) {
			return refuse(walk, "this file names a network no access point can have");
		}
		if (!out->ssid[0]) {
			(void)snprintf(out->ssid, sizeof(out->ssid), "%s", text);
		} else if (strcmp(out->ssid, text) != 0) {
			out->other_ssids++;
		}
	} else if (strcmp(in, "IEEE80211") == 0 && strcmp(name, "ConsortiumOID") == 0) {
		found->has_eduroam |= fits && (strcmp(text, "001bc50460") == 0 ||
		    strcmp(text, "001BC50460") == 0);
	} else if (strcmp(in, "ProviderInfo") == 0 && strcmp(name, "DisplayName") == 0) {
		int unused;

		keep(out->provider, sizeof(out->provider), text, fits, &unused);
	} else if (strcmp(in, "Helpdesk") == 0 &&
	    (strcmp(name, "EmailAddress") == 0 || strcmp(name, "WebAddress") == 0)) {
		int unused;

		keep(out->helpdesk, sizeof(out->helpdesk), text, fits, &unused);
	}
	return 1;
}

/* The name of the element at the walk, any prefix off it. */
static int element_name(walk_t *walk, char *out)
{
	size_t length = 0;

	for (; walk->at < walk->end && !is_space(*walk->at) && *walk->at != '>' && *walk->at != '/';
	    walk->at++) {
		if (*walk->at == ':') {
			length = 0;
			continue;
		}
		if (length + 1u >= ELEMENT_MAX || (!isalnum((unsigned char)*walk->at) && *walk->at != '_' &&
		    *walk->at != '-' && *walk->at != '.')) {
			return 0;
		}
		out[length++] = *walk->at;
	}
	out[length] = '\0';
	return length > 0;
}

/* Past the attributes, which say nothing this needs; ALONE where the element is `<a/>`. */
static int past_attributes(walk_t *walk, int *alone)
{
	char quote = '\0';

	*alone = 0;
	for (; walk->at < walk->end; walk->at++) {
		if (quote) {
			quote = *walk->at == quote ? '\0' : quote;
		} else if (*walk->at == '"' || *walk->at == '\'') {
			quote = *walk->at;
		} else if (*walk->at == '>') {
			*alone = walk->at[-1] == '/';
			walk->at++;
			return 1;
		} else if (*walk->at == '<') {
			return 0;
		}
	}
	return 0;
}

/* The whole file. TEXT is CA_MAX bytes of room. */
static int read_all(walk_t *walk, found_t *found, ncfg_eap_config_file_t *out, char *text)
{
	int fits;
	int root = 0;

	while (walk->at < walk->end) {
		char name[ELEMENT_MAX];
		int  alone;

		if (*walk->at != '<' || starts(walk, "<!--") || starts(walk, "<![CDATA[")) {
			if (!text_here(walk, text, CA_MAX, &fits)) {
				return 0;
			}
			if (walk->depth == 0 && text[0]) {
				return refuse(walk, "this is not an .eap-config file");
			}
			continue;
		}
		if (starts(walk, "<?")) {
			if (!past(walk, "?>")) {
				return refuse(walk, "this file ends before it is complete");
			}
			continue;
		}
		if (starts(walk, "<!")) {
			return refuse(walk, "this file declares names of its own (a DOCTYPE), which no "
			    ".eap-config file has a use for and which netcfgd does not read");
		}
		if (starts(walk, "</")) {
			walk->at += 2;
			if (!element_name(walk, name) || walk->depth == 0 ||
			    strcmp(name, outer(walk, 0)) != 0 || !past(walk, ">")) {
				return refuse(walk, "this file is damaged: what it opens it does not close");
			}
			if (strcmp(name, "AuthenticationMethod") == 0) {
				settle_way(found, out);
			}
			walk->depth--;
			continue;
		}
		walk->at++;
		if (!element_name(walk, name) || !past_attributes(walk, &alone)) {
			return refuse(walk, "this is not an .eap-config file");
		}
		if (walk->depth == 0 && (root || strcmp(name, "EAPIdentityProviderList") != 0)) {
			return refuse(walk, "this is not an .eap-config file, which is what "
			    "cat.eduroam.org gives for a university");
		}
		root = 1;
		if (strcmp(name, "EAPIdentityProvider") == 0 && ++found->providers > 1) {
			return refuse(walk, "this file is of several places at once; get the one of yours");
		}
		if (alone) {
			continue;
		}
		if (walk->depth >= DEPTH_MAX) {
			return refuse(walk, "this file is nested deeper than an .eap-config file is");
		}
		memcpy(walk->path[walk->depth++], name, sizeof(name));
		if (strcmp(name, "AuthenticationMethod") == 0) {
			way_free(&found->way);
		}
		if (!text_here(walk, text, CA_MAX, &fits) || (text[0] && !take_text(walk, found, out, text,
		        fits))) {
			return 0;
		}
	}
	if (walk->depth != 0 || !root) {
		return refuse(walk, root ? "this file ends before it is complete"
		                         : "this is not an .eap-config file");
	}
	return 1;
}

/* Whether what was read is a network that can be joined, or why not. */
static int judge(walk_t *walk, const found_t *found, ncfg_eap_config_file_t *out)
{
	if (!out->method[0]) {
		return refuse(walk, "%s",
		    found->untrusted ? "this file does not say how to know the real server, so anybody "
		                       "could ask for your password: nothing was taken from it"
		    : found->wants_own ? "this place signs people in by a certificate of their own, which "
		                         "netcfgd takes by hand: `ncfg wifi add --eap tls`"
		    : found->too_much ? "this file says something longer than such a file has"
		    : found->unknown ? "this place signs people in in a way netcfgd does not have"
		                     : "this file does not say how to sign in");
	}
	if (!out->ssid[0]) {
		/* Its number and no name: the name is as fixed as the number. */
		if (!found->has_eduroam) {
			return refuse(walk, "this file does not say which network it is for");
		}
		(void)snprintf(out->ssid, sizeof(out->ssid), "eduroam");
	}
	return 1;
}

int ncfg_eap_config_read(const char *text, size_t size, ncfg_eap_config_file_t *out, char *err,
    size_t err_size)
{
	walk_t  walk;
	found_t found;
	char   *room;
	int     ok;

	memset(out, 0, sizeof(*out));
	memset(&walk, 0, sizeof(walk));
	memset(&found, 0, sizeof(found));
	walk.at = text;
	walk.end = text + size;
	walk.err = err;
	walk.err_size = err_size;
	if (size > NCFG_EAP_CONFIG_MAX) {
		return refuse(&walk, "this file is larger than an .eap-config file is");
	}
	if (size == 0 || memchr(text, '\0', size)) {
		return refuse(&walk, "this is not an .eap-config file");
	}
	if (size >= 3u && memcmp(text, "\xef\xbb\xbf", 3u) == 0) {
		walk.at += 3;
	}
	room = malloc(CA_MAX);
	if (!room) {
		return refuse(&walk, "out of memory");
	}
	ok = read_all(&walk, &found, out, room) && judge(&walk, &found, out);
	way_free(&found.way);
	wipe(room, CA_MAX);
	free(room);
	if (!ok) {
		ncfg_eap_config_free(out);
	}
	return ok;
}

int ncfg_eap_config_identity(const ncfg_eap_config_file_t *file, const char *given, char *out,
    size_t out_size, char *err, size_t err_size)
{
	const char *at = strrchr(given, '@');
	const char *realm = file->realm;
	walk_t      walk = { NULL, NULL, { { 0 } }, 0, err, err_size };
	size_t      length;
	int         written;

	if (!given[0] || at == given || !is_line(given)) {
		return refuse(&walk, "a user name is needed%s%s", realm[0] ? ", such as you@" : "", realm);
	}
	if (at && realm[0]) {
		/* `student.example.ac.uk` is `example.ac.uk`'s too. */
		const char *said = at + 1;
		size_t      over;

		length = strlen(realm);
		over = strlen(said) >= length ? strlen(said) - length : 0;
		if (strlen(said) < length || (over > 0 && said[over - 1u] != '.')) {
			return refuse(&walk, "that user name is of another place: here they end in @%s", realm);
		}
		for (written = 0; realm[written]; written++) {
			if (tolower((unsigned char)said[over + (size_t)written]) !=
			    tolower((unsigned char)realm[written])) {
				return refuse(&walk, "that user name is of another place: here they end in @%s",
				    realm);
			}
		}
	}
	written = snprintf(out, out_size, "%s%s%s", given, !at && realm[0] ? "@" : "", !at ? realm : "");
	if (written < 0 || (size_t)written >= out_size) {
		return refuse(&walk, "that user name is too long");
	}
	return 1;
}

void ncfg_eap_config_free(ncfg_eap_config_file_t *file)
{
	free(file->ca_pem);
	wipe(file, sizeof(*file));
}
