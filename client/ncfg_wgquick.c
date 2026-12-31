/*
 * ncfg_wgquick.c -- reading a `wg-quick` file. The header says why and what.
 *
 * Every value goes into a quoted string of netcfgd's grammar, so each is held to
 * the characters its key can have before it is written: a quote or a newline in
 * one would be configuration of somebody else's writing.
 */
#include "ncfg_wgquick.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define PEERS_MAX 64u
#define LINE_MAX_BYTES 4096u

typedef struct {
	char  *text;
	size_t used;
	size_t room;
	int    failed;
} growing_t;

static void add(growing_t *to, const char *format, ...) __attribute__((format(printf, 2, 3)));

static void add(growing_t *to, const char *format, ...)
{
	va_list arguments;
	int     needed;
	char   *grown;

	if (to->failed) {
		return;
	}
	va_start(arguments, format);
	needed = vsnprintf(NULL, 0, format, arguments);
	va_end(arguments);
	if (needed < 0) {
		to->failed = 1;
		return;
	}
	if (to->used + (size_t)needed + 1u > to->room) {
		to->room = (to->used + (size_t)needed + 1u) * 2u;
		grown = realloc(to->text, to->room);
		if (!grown) {
			to->failed = 1;
			return;
		}
		to->text = grown;
	}
	va_start(arguments, format);
	(void)vsnprintf(to->text + to->used, to->room - to->used, format, arguments);
	va_end(arguments);
	to->used += (size_t)needed;
}

static const char *text_of(const growing_t *from)
{
	return from->text ? from->text : "";
}

static void wipe(char *value)
{
	volatile char *at = value;

	while (at && *at) {
		*at++ = '\0';
	}
}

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

static int only_of(const char *value, const char *allowed)
{
	return value[0] != '\0' && strspn(value, allowed) == strlen(value);
}

#define LETTERS "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
#define DIGITS "0123456789"

/* 32 bytes in base64: what every key of WireGuard's is. */
static int is_key(const char *value)
{
	return strlen(value) == 44u && value[43] == '=' &&
	    strspn(value, LETTERS DIGITS "+/") == 43u;
}

/* 4 or 6 for an address with or without a prefix length, else 0. */
static int family_of(const char *value, char *address, size_t size, int *length)
{
	const char   *slash = strchr(value, '/');
	const size_t  bytes = slash ? (size_t)(slash - value) : strlen(value);
	unsigned char raw[16];
	int           family;

	*length = -1;
	if (bytes >= size) {
		return 0;
	}
	memcpy(address, value, bytes);
	address[bytes] = '\0';
	family = inet_pton(AF_INET, address, raw) == 1 ? 4 :
	    inet_pton(AF_INET6, address, raw) == 1 ? 6 : 0;
	if (family && slash) {
		if (!only_of(slash + 1, DIGITS) || strlen(slash + 1) > 3u) {
			return 0;
		}
		*length = atoi(slash + 1);
		if (*length > (family == 4 ? 32 : 128)) {
			return 0;
		}
	}
	return family;
}

/* ADDRESS/LENGTH with what is past the length cleared, as a route has to be. */
static void network_of(int family, const char *address, int length, char *out, size_t size)
{
	unsigned char raw[16] = { 0 };
	char          text[INET6_ADDRSTRLEN] = "";
	const int     bytes = family == 4 ? 4 : 16;
	int           at;

	(void)inet_pton(family == 4 ? AF_INET : AF_INET6, address, raw);
	for (at = 0; at < bytes; at++) {
		const int left = length - at * 8;

		if (left <= 0) {
			raw[at] = 0;
		} else if (left < 8) {
			raw[at] = (unsigned char)(raw[at] & (0xff00u >> left));
		}
	}
	(void)inet_ntop(family == 4 ? AF_INET : AF_INET6, raw, text, sizeof(text));
	(void)snprintf(out, size, "%s/%u", text, (unsigned)length & 0xffu);
}

/* A host and a port: `name:1`, `192.0.2.1:1` or `[2001:db8::1]:1`. */
static int is_endpoint(const char *value)
{
	const char *colon = strrchr(value, ':');

	return colon && colon != value && only_of(colon + 1, DIGITS) && strlen(colon + 1) <= 5u &&
	    atol(colon + 1) > 0 && atol(colon + 1) <= 65535 &&
	    only_of(value, LETTERS DIGITS ".-_:[]");
}

static int number_of(const char *value, unsigned long most, unsigned long *out)
{
	char *end;

	if (!isdigit((unsigned char)value[0])) {
		return 0;
	}
	*out = strtoul(value, &end, 0);
	return *end == '\0' && *out <= most;
}

int ncfg_wgquick_name_of(const char *path, char *out, size_t out_size)
{
	const char *slash = strrchr(path, '/');
	const char *name = slash ? slash + 1 : path;
	size_t      length = strlen(name);

	if (length > 5u && (strcmp(name + length - 5u, ".conf") == 0 ||
	    strcmp(name + length - 5u, ".ovpn") == 0)) {
		length -= 5u;
	}
	/* The kernel's fifteen bytes, and what a drop-in's name may hold. */
	if (length == 0u || length > 15u || length >= out_size ||
	    strspn(name, LETTERS DIGITS "_-") < length || name[0] == '-') {
		return 0;
	}
	memcpy(out, name, length);
	out[length] = '\0';
	return 1;
}

typedef struct {
	growing_t     address, servers, search, peers, routes, notes;
	unsigned long port, mark, mtu, table;
	int           has_private, has_port, has_mark, has_mtu, has_table, no_routes;
	int           everything4, everything6;
	/* Of the peer being read. */
	char          public_key[64], endpoint[300];
	growing_t     allowed;
	unsigned long keepalive;
	int           has_keepalive, has_shared, in_peer, peer_line;
	size_t        peer_count;
} reading_t;

static int keep_secret(ncfg_wgquick_t *out, const char *name, const char *value)
{
	ncfg_wgquick_secret_t *grown = realloc(out->secrets,
	    (out->secret_count + 1u) * sizeof(*grown));

	if (!grown) {
		return 0;
	}
	out->secrets = grown;
	grown[out->secret_count].name = strdup(name);
	grown[out->secret_count].value = strdup(value);
	out->secret_count++;
	return grown[out->secret_count - 1u].name && grown[out->secret_count - 1u].value;
}

/* The peer read so far, written out. */
static int end_peer(reading_t *now, const char *name, char *err, size_t err_size)
{
	if (!now->in_peer) {
		return 1;
	}
	if (!now->public_key[0] || now->allowed.used == 0u) {
		return refuse(err, err_size, "the [Peer] at line %d has no %s", now->peer_line,
		    now->public_key[0] ? "AllowedIPs" : "PublicKey");
	}
	add(&now->peers, "\t\tpeer \"peer%zu\" {\n\t\t\tpublic_key = \"%s\"\n", now->peer_count,
	    now->public_key);
	if (now->has_shared) {
		add(&now->peers, "\t\t\tpreshared_key = \"@secret:%s-psk%zu\"\n", name, now->peer_count);
	}
	add(&now->peers, "\t\t\tallowed_ips = [%s]\n", text_of(&now->allowed));
	if (now->endpoint[0]) {
		add(&now->peers, "\t\t\tendpoint = \"%s\"\n", now->endpoint);
	}
	if (now->has_keepalive) {
		add(&now->peers, "\t\t\tkeepalive = %lu\n", now->keepalive);
	}
	add(&now->peers, "\t\t}\n");
	now->public_key[0] = '\0';
	now->endpoint[0] = '\0';
	now->allowed.used = 0;
	now->has_keepalive = 0;
	now->has_shared = 0;
	now->in_peer = 0;
	return 1;
}

/* One of the comma-separated parts of `Address`, `DNS` or `AllowedIPs`. */
static int take_part(reading_t *now, const char *key, const char *part, int line, char *err,
    size_t err_size)
{
	char      address[INET6_ADDRSTRLEN];
	int       length;
	const int family = family_of(part, address, sizeof(address), &length);
	const int whole = length >= 0 ? length : family == 4 ? 32 : 128;

	if (strcasecmp(key, "DNS") == 0) {
		if (family && length < 0) {
			add(&now->servers, "%s\"%s\"", now->servers.used ? ", " : "", address);
		} else if (!family && only_of(part, LETTERS DIGITS ".-_")) {
			add(&now->search, "%s\"%s\"", now->search.used ? ", " : "", part);
		} else {
			return refuse(err, err_size, "line %d: `DNS` is an address or a domain", line);
		}
		return 1;
	}
	if (!family) {
		return refuse(err, err_size, "line %d: `%s` is addresses, with a length like /24", line,
		    key);
	}
	if (strcasecmp(key, "Address") == 0) {
		add(&now->address, "%s\"%s/%d\"", now->address.used ? ", " : "", address, whole);
		return 1;
	}
	{
		char network[INET6_ADDRSTRLEN + 8];

		network_of(family, address, whole, network, sizeof(network));
		add(&now->allowed, "%s\"%s\"", now->allowed.used ? ", " : "", network);
		if (whole == 0) {
			now->everything4 = now->everything4 || family == 4;
			now->everything6 = now->everything6 || family == 6;
		} else {
			add(&now->routes, " %s", network);
		}
	}
	return 1;
}

static int take(reading_t *now, ncfg_wgquick_t *out, const char *name, const char *key,
    char *value, int line, char *err, size_t err_size)
{
	char secret[64];

	if (!value[0]) {
		return refuse(err, err_size, "line %d: `%.40s` has nothing after the `=`", line, key);
	}
	if (strcasecmp(key, "Address") == 0 || strcasecmp(key, "DNS") == 0 ||
	    strcasecmp(key, "AllowedIPs") == 0) {
		char *state = NULL;
		char *part;

		if ((strcasecmp(key, "AllowedIPs") == 0) != now->in_peer) {
			return refuse(err, err_size, "line %d: `%s` is in the wrong section", line, key);
		}
		for (part = strtok_r(value, ", \t", &state); part; part = strtok_r(NULL, ", \t", &state)) {
			if (!take_part(now, key, part, line, err, err_size)) {
				return 0;
			}
		}
		return 1;
	}
	if (strcasecmp(key, "PrivateKey") == 0 || strcasecmp(key, "PresharedKey") == 0) {
		const int shared = strcasecmp(key, "PresharedKey") == 0;

		if (!is_key(value) || shared != now->in_peer || (shared && now->has_shared) ||
		    (!shared && now->has_private)) {
			return refuse(err, err_size, "line %d: `%s` is not a WireGuard key, or is one too many",
			    line, shared ? "PresharedKey" : "PrivateKey");
		}
		(void)snprintf(secret, sizeof(secret), shared ? "%s-psk%zu" : "%s", name, now->peer_count);
		now->has_shared = now->has_shared || shared;
		now->has_private = now->has_private || !shared;
		return keep_secret(out, secret, value) || refuse(err, err_size, "out of memory");
	}
	if (now->in_peer && strcasecmp(key, "PublicKey") == 0 && is_key(value)) {
		(void)snprintf(now->public_key, sizeof(now->public_key), "%s", value);
		return 1;
	}
	if (now->in_peer && strcasecmp(key, "Endpoint") == 0 && is_endpoint(value) &&
	    strlen(value) < sizeof(now->endpoint)) {
		(void)snprintf(now->endpoint, sizeof(now->endpoint), "%s", value);
		return 1;
	}
	if (now->in_peer && strcasecmp(key, "PersistentKeepalive") == 0 &&
	    (strcasecmp(value, "off") == 0 || number_of(value, 65535, &now->keepalive))) {
		now->has_keepalive = strcasecmp(value, "off") != 0 && now->keepalive != 0u;
		return 1;
	}
	if (!now->in_peer && strcasecmp(key, "ListenPort") == 0 && number_of(value, 65535, &now->port)) {
		now->has_port = 1;
		return 1;
	}
	if (!now->in_peer && strcasecmp(key, "MTU") == 0 && number_of(value, 65535, &now->mtu)) {
		now->has_mtu = 1;
		return 1;
	}
	if (!now->in_peer && strcasecmp(key, "FwMark") == 0 &&
	    (strcasecmp(value, "off") == 0 || number_of(value, 0x7fffffffUL, &now->mark))) {
		now->has_mark = strcasecmp(value, "off") != 0 && now->mark != 0u;
		return 1;
	}
	if (!now->in_peer && strcasecmp(key, "Table") == 0 &&
	    (strcasecmp(value, "off") == 0 || strcasecmp(value, "auto") == 0 ||
	     number_of(value, 0xffffffffUL, &now->table))) {
		now->no_routes = strcasecmp(value, "off") == 0;
		now->has_table = isdigit((unsigned char)value[0]) && now->table != 0u;
		return 1;
	}
	if (!now->in_peer && (strcasecmp(key, "PreUp") == 0 || strcasecmp(key, "PostUp") == 0 ||
	    strcasecmp(key, "PreDown") == 0 || strcasecmp(key, "PostDown") == 0)) {
		add(&now->notes, "line %d: the %s command is left out; netcfgd runs none from such a file\n",
		    line, key);
		return 1;
	}
	if (!now->in_peer && strcasecmp(key, "SaveConfig") == 0) {
		return 1;
	}
	return refuse(err, err_size, "line %d: `%.40s` is not something a wg-quick file has here, or "
	    "not with that value", line, key);
}

/* A number of NAME's own, so that two tunnels have neither mark, table nor rule
 * in common. netcfgd refuses two rules at one priority, were they ever to meet. */
static unsigned long own_number(const char *name, unsigned long among)
{
	uint32_t sum = 2166136261u;

	for (; *name; name++) {
		sum = (sum ^ (unsigned char)*name) * 16777619u;
	}
	return sum % among;
}

static void write_rules(growing_t *text, const char *name, int six, unsigned long mark,
    unsigned long table)
{
	const unsigned long at = 20000u + 2u * own_number(name, 5000u);
	const char         *family = six ? "\tfamily = \"inet6\"\n" : "";

	add(text, "rule \"%s-%d-near\" {\n%s\tpriority = %lu\n\tlookup = 254\n"
	    "\tsuppress_prefixlength = 0\n}\n", name, six ? 6 : 4, family, at);
	add(text, "rule \"%s-%d\" {\n%s\tpriority = %lu\n\tfwmark = %lu\n\tinvert = true\n"
	    "\tlookup = %lu\n}\n", name, six ? 6 : 4, family, at + 1u, mark, table);
}

static void write_out(reading_t *now, const char *name, growing_t *text)
{
	const int           everything = !now->no_routes && !now->has_table &&
	    (now->everything4 || now->everything6);
	const unsigned long mark = now->has_mark ? now->mark : 51820u + own_number(name, 10000u);
	char               *state = NULL;
	char               *route;
	int                 count = 0;

	add(text, "# From a wg-quick file, by netcfgd. `ncfg tunnel up %s` turns it on.\n"
	    "device %s {\n", name, name);
	if (now->has_mtu) {
		add(text, "\tmtu = %lu\n", now->mtu);
	}
	add(text, "\twireguard {\n\t\tprivate_key = \"@secret:%s\"\n", name);
	if (now->has_port) {
		add(text, "\t\tlisten_port = %lu\n", now->port);
	}
	if (everything || now->has_mark) {
		add(text, "\t\tfwmark = %lu\n", mark);
	}
	add(text, "%s\t}\n}\ninterface %s {\n\tenabled = false\n", text_of(&now->peers), name);
	if (now->address.used) {
		add(text, "\tconfig = [%s]\n", text_of(&now->address));
	} else {
		add(text, "\tconfig = \"null\"\n");
	}
	if (!now->no_routes && (now->routes.used || now->everything4 || now->everything6)) {
		char table[32] = "";

		if (now->has_table || everything) {
			(void)snprintf(table, sizeof(table), " table %lu", now->has_table ? now->table : mark);
		}
		add(text, "\troutes = [");
		if (now->everything4) {
			add(text, "\"default%s\"", table);
			count++;
		}
		if (now->everything6) {
			add(text, "%s\"::/0%s\"", count++ ? ", " : "", table);
		}
		if (now->routes.text) {
			for (route = strtok_r(now->routes.text, " ", &state); route;
			    route = strtok_r(NULL, " ", &state)) {
				add(text, "%s\"%s%s\"", count++ ? ", " : "", route, now->has_table ? table : "");
			}
		}
		add(text, "]\n");
	}
	if (now->servers.used || now->search.used) {
		add(text, "\tdns {\n");
		if (now->servers.used) {
			add(text, "\t\tservers = [%s]\n", text_of(&now->servers));
		}
		if (now->search.used) {
			add(text, "\t\tsearch = [%s]\n", text_of(&now->search));
		}
		add(text, "\t}\n");
	}
	add(text, "}\n");
	if (everything && now->everything4) {
		write_rules(text, name, 0, mark, mark);
	}
	if (everything && now->everything6) {
		write_rules(text, name, 1, mark, mark);
	}
}

static char *trimmed(char *text)
{
	char *end;

	while (isspace((unsigned char)*text)) {
		text++;
	}
	for (end = text + strlen(text); end > text && isspace((unsigned char)end[-1]); end--) {
	}
	*end = '\0';
	return text;
}

static int read_lines(reading_t *now, ncfg_wgquick_t *out, const char *name, const char *text,
    char *err, size_t err_size)
{
	char held[LINE_MAX_BYTES];
	int  line = 0;
	int  section = 0;
	int  ok = 1;

	while (ok && *text) {
		const size_t length = strcspn(text, "\n");
		char        *at;
		char        *equals;

		line++;
		if (length >= sizeof(held)) {
			return refuse(err, err_size, "line %d is too long", line);
		}
		memcpy(held, text, length);
		held[length] = '\0';
		text += length + (text[length] == '\n');
		held[strcspn(held, "#")] = '\0';
		at = trimmed(held);
		if (!*at) {
			continue;
		}
		if (strcasecmp(at, "[Interface]") == 0 || strcasecmp(at, "[Peer]") == 0) {
			ok = end_peer(now, name, err, err_size);
			section = 1;
			if (ok && (at[1] == 'P' || at[1] == 'p')) {
				now->in_peer = 1;
				now->peer_line = line;
				now->peer_count++;
				if (now->peer_count > PEERS_MAX) {
					ok = refuse(err, err_size, "more than %u peers", PEERS_MAX);
				}
			}
			continue;
		}
		equals = strchr(at, '=');
		if (!equals || !section) {
			ok = refuse(err, err_size, "line %d is not a line of a wg-quick file, which has "
			    "`[Interface]`, `[Peer]` and `Key = value`", line);
		} else {
			*equals = '\0';
			ok = take(now, out, name, trimmed(at), trimmed(equals + 1), line, err, err_size);
		}
	}
	wipe(held);
	return ok && end_peer(now, name, err, err_size);
}

int ncfg_wgquick_read(const char *name, const char *text, ncfg_wgquick_t *out, char *err,
    size_t err_size)
{
	reading_t now;
	growing_t written = { 0 };
	char      usable[16];
	int       ok;

	memset(&now, 0, sizeof(now));
	memset(out, 0, sizeof(*out));
	if (!name || !ncfg_wgquick_name_of(name, usable, sizeof(usable)) || strcmp(usable, name) != 0) {
		return refuse(err, err_size, "`%.40s` cannot name a tunnel: at most fifteen letters, "
		    "digits, `-` and `_`", name ? name : "");
	}
	ok = read_lines(&now, out, name, text, err, err_size);
	if (ok && (now.peer_count == 0u || !now.has_private)) {
		ok = refuse(err, err_size, "this is no whole wg-quick file: it has no %s",
		    now.peer_count == 0u ? "[Peer]" : "PrivateKey under [Interface]");
	}
	if (ok) {
		out->takes_everything = !now.no_routes && (now.everything4 || now.everything6);
		write_out(&now, name, &written);
		if (written.failed || now.peers.failed || now.address.failed || now.routes.failed ||
		    now.servers.failed || now.search.failed || now.allowed.failed || now.notes.failed) {
			ok = refuse(err, err_size, "out of memory");
		}
	}
	out->text = written.text;
	out->notes = now.notes.text ? now.notes.text : strdup("");
	free(now.address.text);
	free(now.servers.text);
	free(now.search.text);
	free(now.peers.text);
	free(now.routes.text);
	free(now.allowed.text);
	if (!ok || !out->notes) {
		ncfg_wgquick_free(out);
		return 0;
	}
	return 1;
}

void ncfg_wgquick_free(ncfg_wgquick_t *read)
{
	size_t at;

	for (at = 0; at < read->secret_count; at++) {
		wipe(read->secrets[at].value);
		free(read->secrets[at].value);
		free(read->secrets[at].name);
	}
	free(read->secrets);
	free(read->text);
	free(read->notes);
	memset(read, 0, sizeof(*read));
}
