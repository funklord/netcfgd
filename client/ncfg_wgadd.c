/*
 * ncfg_wgadd.c -- one more device on a WireGuard tunnel. The header says why.
 *
 * What is typed goes into a string of netcfgd's grammar and into a file another
 * program reads, so each value is held to the characters it can have first.
 */
#include "ncfg_wgadd.h"

#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LETTERS "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
#define DIGITS "0123456789"
#define APART " ,\t\n"
/* How far an address is looked for: more than a tunnel has devices. */
#define TRIED_MAX 65536u

typedef struct {
	int           family; /* 4 or 6 */
	unsigned char raw[16];
	unsigned      length; /* of the prefix */
} range_t;

static int refuse(char *err, size_t err_size, const char *format, ...)
    __attribute__((format(printf, 3, 4)));

static int refuse(char *err, size_t err_size, const char *format, ...)
{
	va_list arguments;

	if (err && err_size) {
		va_start(arguments, format);
		(void)vsnprintf(err, err_size, format, arguments);
		va_end(arguments);
	}
	return 0;
}

void ncfg_wgadd_wipe(void *bytes, size_t length)
{
	volatile unsigned char *at = bytes;

	while (length--) {
		*at++ = 0;
	}
}

static unsigned bits_of(const range_t *range)
{
	return range->family == 4 ? 32u : 128u;
}

/* The next of LIST, from *AT; 0 at its end, and -1 for one that is no address. */
static int next_range(const char **at, range_t *out)
{
	char   word[64];
	char  *slash;
	char  *end = NULL;
	size_t length;

	*at += strspn(*at, APART);
	length = strcspn(*at, APART);
	if (length == 0u) {
		return 0;
	}
	if (length >= sizeof(word)) {
		*at += length;
		return -1;
	}
	memcpy(word, *at, length);
	word[length] = '\0';
	*at += length;
	slash = strchr(word, '/');
	if (slash) {
		*slash = '\0';
	}
	memset(out, 0, sizeof(*out));
	out->family = inet_pton(AF_INET, word, out->raw) == 1 ? 4 :
	    inet_pton(AF_INET6, word, out->raw) == 1 ? 6 : 0;
	if (!out->family) {
		return -1;
	}
	out->length = bits_of(out);
	if (slash) {
		const unsigned long given = strtoul(slash + 1, &end, 10);

		if (slash[1] < '0' || slash[1] > '9' || *end || given > bits_of(out)) {
			return -1;
		}
		out->length = (unsigned)given;
	}
	return 1;
}

/* Whether A and B agree on their first LENGTH bits. */
static int agree(const unsigned char *a, const unsigned char *b, unsigned length)
{
	const unsigned whole = length / 8u;
	const unsigned rest = length % 8u;

	return memcmp(a, b, whole) == 0 &&
	    (rest == 0u || ((a[whole] ^ b[whole]) & (0xffu << (8u - rest)) & 0xffu) == 0u);
}

/* Whether TAKEN has ADDRESS, by itself or in a range smaller than the tunnel's: a
 * peer for everything is a way out, and has not used every address up. */
static int is_taken(const range_t *address, unsigned tunnel, const char *taken)
{
	range_t one;
	int     got;

	while ((got = next_range(&taken, &one)) != 0) {
		if (got > 0 && one.family == address->family && one.length > tunnel &&
		    agree(one.raw, address->raw, one.length)) {
			return 1;
		}
	}
	return 0;
}

/* The first address of OWN's network that neither it nor TAKEN has. */
static int free_address(const range_t *own, const char *taken, range_t *out)
{
	const unsigned bytes = own->family == 4 ? 4u : 16u;
	unsigned long  tried;
	unsigned       at;

	*out = *own;
	for (at = 0; at < bytes; at++) {
		const unsigned kept = own->length > at * 8u ? own->length - at * 8u : 0u;

		out->raw[at] = kept >= 8u ? own->raw[at] :
		    (unsigned char)(own->raw[at] & (0xff00u >> kept) & 0xffu);
	}
	out->length = own->length;
	for (tried = 0; tried < TRIED_MAX; tried++) {
		range_t after;

		/* One further, and out of the network is the end of it. */
		for (at = bytes; at > 0u && ++out->raw[at - 1u] == 0u; at--) {
		}
		if (!agree(out->raw, own->raw, own->length)) {
			return 0;
		}
		after = *out;
		for (at = bytes; at > 0u && ++after.raw[at - 1u] == 0u; at--) {
		}
		/* IPv4's last is its broadcast. */
		if (own->family == 4 && !agree(after.raw, own->raw, own->length)) {
			return 0;
		}
		if (memcmp(out->raw, own->raw, bytes) != 0 && !is_taken(out, own->length, taken)) {
			return 1;
		}
	}
	return 0;
}

/* RANGE as text at the end of TO, with LENGTH, after ", " where there is one. */
static int add_range(char *to, size_t size, const range_t *range, unsigned length, const char *before,
    const char *after)
{
	char         text[INET6_ADDRSTRLEN];
	const size_t used = strlen(to);

	return inet_ntop(range->family == 4 ? AF_INET : AF_INET6, range->raw, text, sizeof(text)) &&
	    (size_t)snprintf(to + used, size - used, "%s%s%s/%u%s", used ? ", " : "", before, text, length,
	        after) < size - used;
}

static void base64_of(const unsigned char key[NCFG_WGADD_KEY], char out[45])
{
	static const char letters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t            at;
	size_t            used = 0;

	for (at = 0; at < NCFG_WGADD_KEY; at += 3u) {
		const unsigned long three = ((unsigned long)key[at] << 16) |
		    ((unsigned long)(at + 1u < NCFG_WGADD_KEY ? key[at + 1u] : 0u) << 8) |
		    (at + 2u < NCFG_WGADD_KEY ? key[at + 2u] : 0u);

		out[used++] = letters[(three >> 18) & 63u];
		out[used++] = letters[(three >> 12) & 63u];
		out[used++] = letters[(three >> 6) & 63u];
		out[used++] = at + 2u < NCFG_WGADD_KEY ? letters[three & 63u] : '=';
	}
	out[used] = '\0';
}

/* ENDPOINT with PORT where it names none, as `wg-quick` writes one. */
static int endpoint_of(const char *endpoint, int port, char *out, size_t size)
{
	unsigned char raw[16];
	char          host[256];
	const char   *colon = strrchr(endpoint, ':');
	const char   *after = NULL;
	size_t        length = strlen(endpoint);
	int           six;

	if (endpoint[0] == '[') {
		const char *close = strchr(endpoint, ']');

		if (!close || (close[1] && close[1] != ':')) {
			return 0;
		}
		length = (size_t)(close - endpoint) - 1u;
		after = close[1] ? close + 2 : NULL;
		endpoint++;
	} else if (colon && strchr(endpoint, ':') == colon) {
		length = (size_t)(colon - endpoint);
		after = colon + 1;
	}
	if (length == 0u || length >= sizeof(host) || length > 253u) {
		return 0;
	}
	memcpy(host, endpoint, length);
	host[length] = '\0';
	if (after) {
		if (!after[0] || strlen(after) > 5u || strspn(after, DIGITS) != strlen(after)) {
			return 0;
		}
		port = atoi(after);
	}
	six = inet_pton(AF_INET6, host, raw) == 1;
	if (port < 1 || port > 65535 ||
	    (!six && (strspn(host, LETTERS DIGITS ".-") != length || host[0] == '-' || host[0] == '.'))) {
		return 0;
	}
	return (size_t)snprintf(out, size, six ? "[%s]:%d" : "%s:%d", host, port) < size;
}

static int usable_name(const char *name)
{
	const size_t length = name ? strlen(name) : 0u;
	size_t       at;

	if (length == 0u || length > 64u || name[0] == ' ' || name[length - 1u] == ' ') {
		return 0;
	}
	for (at = 0; at < length; at++) {
		const unsigned char c = (unsigned char)name[at];

		if (c < 0x20u || c == 0x7fu || c == '"' || c == '\\') {
			return 0;
		}
	}
	return 1;
}

int ncfg_wgadd_make(const ncfg_wgadd_ask_t *ask, const unsigned char secret[NCFG_WGADD_KEY],
    const unsigned char open[NCFG_WGADD_KEY], ncfg_wgadd_t *out, char *err, size_t err_size)
{
	char        reached[300];
	char        given[256] = "";  /* the other device's addresses */
	char        quoted[256] = ""; /* the same, as the grammar's list */
	char        through[256] = "";
	char        resolvers[256] = "";
	char        text[2048];
	char        key[45];
	const char *at;
	range_t     own;
	int         got;

	memset(out, 0, sizeof(*out));
	if (!usable_name(ask->name)) {
		return refuse(err, err_size, "a device's name is 1 to 64 bytes, with no quote, backslash or "
		    "control character");
	}
	if (!ask->public_key || strlen(ask->public_key) != 44u || ask->public_key[43] != '=' ||
	    strspn(ask->public_key, LETTERS DIGITS "+/") != 43u) {
		return refuse(err, err_size, "the tunnel is not up here, so its public key is not known: give "
		    "it a private key and an address, apply, and add the device then");
	}
	if (ask->listen_port < 1 || ask->listen_port > 65535) {
		return refuse(err, err_size, "the tunnel has no listen port, so nobody can reach it: give it "
		    "one, usually 51820, and apply");
	}
	if (!ask->endpoint || !endpoint_of(ask->endpoint, ask->listen_port, reached, sizeof(reached))) {
		return refuse(err, err_size, "where this machine is reached from outside is a name or an "
		    "address, with or without a port: vpn.example.org, 203.0.113.7:51820 or [2001:db8::1]:51820");
	}
	for (at = ask->addresses ? ask->addresses : ""; (got = next_range(&at, &own)) != 0;) {
		range_t taken;

		/* fe80::/10 is every interface's own, and no address to hand out. */
		if (got < 0 || (own.family == 6 && own.raw[0] == 0xfeu && (own.raw[1] & 0xc0u) == 0x80u)) {
			continue;
		}
		if (own.length + 2u > bits_of(&own)) {
			continue;
		}
		if (!free_address(&own, ask->taken ? ask->taken : "", &taken)) {
			return refuse(err, err_size, "every address of the tunnel's network that was looked at is "
			    "taken");
		}
		if (!add_range(given, sizeof(given), &taken, bits_of(&taken), "", "") ||
		    !add_range(quoted, sizeof(quoted), &taken, bits_of(&taken), "\"", "\"")) {
			return refuse(err, err_size, "the tunnel has more addresses than a device can be given one "
			    "of each of");
		}
		/* The network, which is the address with its host part cleared. */
		for (got = 0; got < 16; got++) {
			const unsigned bit = (unsigned)got * 8u;
			const unsigned kept = own.length > bit ? own.length - bit : 0u;

			own.raw[got] = kept >= 8u ? own.raw[got] :
			    (unsigned char)(own.raw[got] & (0xff00u >> kept) & 0xffu);
		}
		if (!add_range(through, sizeof(through), &own, own.length, "", "")) {
			return refuse(err, err_size, "the tunnel has too many networks");
		}
	}
	if (!given[0]) {
		return refuse(err, err_size, "the tunnel's own address has no network to give another device "
		    "an address in: one such as 10.9.0.1/24 has");
	}
	for (at = ask->dns ? ask->dns : ""; (got = next_range(&at, &own)) != 0;) {
		char         one[INET6_ADDRSTRLEN];
		const size_t used = strlen(resolvers);

		if (got < 0 || own.length != bits_of(&own) ||
		    !inet_ntop(own.family == 4 ? AF_INET : AF_INET6, own.raw, one, sizeof(one)) ||
		    (size_t)snprintf(resolvers + used, sizeof(resolvers) - used, "%s%s", used ? ", " : "DNS = ",
		        one) >= sizeof(resolvers) - used) {
			return refuse(err, err_size, "the resolvers for the device are addresses, such as 10.9.0.1");
		}
	}
	base64_of(open, key);
	(void)snprintf(text, sizeof(text), "\t\tpeer \"%s\" {\n\t\t\tpublic_key = \"%s\"\n\t\t\tallowed_ips = "
	    "[%s]\n\t\t}\n", ask->name, key, quoted);
	out->peer = strdup(text);
	base64_of(secret, key);
	/* 25 seconds: what is behind a phone network's or a home's translation
	 * is reachable only while it goes on saying something. */
	(void)snprintf(text, sizeof(text), "[Interface]\nPrivateKey = %s\nAddress = %s\n%s%s\n[Peer]\n"
	    "PublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\nPersistentKeepalive = 25\n", key, given,
	    resolvers, resolvers[0] ? "\n" : "", ask->public_key,
	    ask->everything ? "0.0.0.0/0, ::/0" : through, reached);
	out->config = strdup(text);
	out->addresses = strdup(given);
	ncfg_wgadd_wipe(text, sizeof(text));
	ncfg_wgadd_wipe(key, sizeof(key));
	if (!out->peer || !out->config || !out->addresses) {
		ncfg_wgadd_free(out);
		return refuse(err, err_size, "out of memory");
	}
	return 1;
}

void ncfg_wgadd_free(ncfg_wgadd_t *made)
{
	if (made->config) {
		ncfg_wgadd_wipe(made->config, strlen(made->config));
	}
	free(made->config);
	free(made->peer);
	free(made->addresses);
	memset(made, 0, sizeof(*made));
}

/* The next token of the grammar from *AT, comments skipped: a brace, a string
 * without its quotes, or a run of anything else. 0 at the end. */
static int next_token(const char **at, const char **word, size_t *length)
{
	const char *from = *at;

	for (;;) {
		from += strspn(from, " \t\r\n;");
		if (*from != '#') {
			break;
		}
		from += strcspn(from, "\n");
	}
	if (!*from) {
		return 0;
	}
	if (*from == '"') {
		const char *end = from + 1;

		while (*end && *end != '"') {
			end += end[0] == '\\' && end[1] ? 2 : 1;
		}
		*word = from + 1;
		*length = (size_t)(end - from) - 1u;
		*at = end + (*end == '"');
		return '"';
	}
	*word = from;
	*length = strchr("{}[]=,", *from) ? 1u : strcspn(from, " \t\r\n;#\"{}[]=,");
	*at = from + *length;
	return *length == 1u && strchr("{}", *from) ? *from : 'w';
}

static int is(const char *word, size_t length, const char *wanted)
{
	return strlen(wanted) == length && memcmp(word, wanted, length) == 0;
}

char *ncfg_wgadd_into(const char *text, const char *device, const char *name, const char *peer,
    char *err, size_t err_size)
{
	const char *at = text;
	const char *word = "";
	const char *end = NULL;
	const char *before[2] = { "", "" }; /* the last two tokens */
	size_t      lengths[2] = { 0, 0 };
	size_t      length = 0;
	int         depth = 0;
	int         inside = 0; /* 1 in the device, 2 in its `wireguard` */
	int         kind;
	char       *out;

	while (!end && (kind = next_token(&at, &word, &length)) != 0) {
		if (kind == '{') {
			if (depth == 0 && is(before[0], lengths[0], "device") && is(before[1], lengths[1], device)) {
				inside = 1;
			} else if (depth == 1 && inside == 1 && is(before[1], lengths[1], "wireguard")) {
				inside = 2;
			} else if (depth == 2 && inside == 2 && is(before[0], lengths[0], "peer") &&
			    is(before[1], lengths[1], name)) {
				(void)refuse(err, err_size, "%s has a device called `%s` already", device, name);
				return NULL;
			}
			depth++;
		} else if (kind == '}') {
			depth--;
			if (depth == 1 && inside == 2) {
				end = word;
			} else if (depth <= 0) {
				inside = 0;
				depth = 0;
			}
		}
		before[0] = before[1];
		lengths[0] = lengths[1];
		before[1] = word;
		lengths[1] = length;
	}
	if (!end) {
		(void)refuse(err, err_size, "there is no `wireguard` block of %s in that file", device);
		return NULL;
	}
	/* On a line of its own, before the one that closes the block. */
	while (end > text && (end[-1] == ' ' || end[-1] == '\t')) {
		end--;
	}
	length = strlen(text) + strlen(peer) + 2u;
	out = malloc(length);
	if (!out) {
		(void)refuse(err, err_size, "out of memory");
		return NULL;
	}
	(void)snprintf(out, length, "%.*s%s%s%s", (int)(end - text), text,
	    end > text && end[-1] != '\n' ? "\n" : "", peer, end);
	return out;
}

int ncfg_wgadd_public(const char *addresses, char *out, size_t out_size)
{
	/* What no network elsewhere routes to: RFC 1918, a provider's shared range,
	 * loopback and link-local. */
	static const char within[] = "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 "
	    "172.16.0.0/12 192.168.0.0/16 224.0.0.0/3";
	range_t one;
	int     got;

	while ((got = next_range(&addresses, &one)) != 0) {
		const char *list = within;
		range_t     local;
		int         reachable = got > 0;

		while (reachable && one.family == 4 && next_range(&list, &local) > 0) {
			reachable = !agree(one.raw, local.raw, local.length);
		}
		/* IPv6's is 2000::/3, all of it. */
		if (reachable && (one.family == 4 || (one.raw[0] & 0xe0u) == 0x20u)) {
			return inet_ntop(one.family == 4 ? AF_INET : AF_INET6, one.raw, out,
			    (socklen_t)out_size) != NULL;
		}
	}
	return 0;
}
