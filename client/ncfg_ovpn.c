/*
 * ncfg_ovpn.c -- taking an OpenVPN file in. The header says why and what.
 */
#include "ncfg_ovpn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * HOW A LINE IS READ
 *   As openvpn 2.6 reads it (`parse_line`, `check_inline_file` and
 *   `read_inline_file` in its options.c), since a word it reads and this does
 *   not is a program run as root. Where the two could come apart -- a line
 *   longer than its buffer, a control byte, a quote or a backslash in the
 *   directive's own word -- the line is refused and not guessed at.
 */
#define LINE_BYTES 254u /* its buffers hold 255, the newline among them */
#define WORDS_MAX  16u

/* A directive a stored file may have, and the most arguments it takes. */
typedef struct {
	const char *word;
	int         most;
} allowed_t;

#define ANY 16

/* Each looked up in openvpn(8) and in options.c: none runs a program, loads a
 * library or names a file. `http-proxy` has a file for its third, below. */
static const allowed_t allowed[] = {
	{ "allow-compression", 1 }, { "allow-pull-fqdn", 0 }, { "allow-recursive-routing", 0 },
	{ "auth", 1 }, { "auth-nocache", 0 }, { "auth-retry", 1 }, { "auth-user-pass", 0 },
	{ "bind", 1 }, { "block-ipv6", 0 }, { "block-outside-dns", 0 }, { "cipher", 1 },
	{ "client", 0 }, { "client-nat", 4 }, { "comp-lzo", 1 }, { "comp-noadapt", 0 },
	{ "compat-mode", 2 }, { "compress", 1 }, { "connect-retry", 2 }, { "connect-retry-max", 1 },
	{ "connect-timeout", 1 }, { "data-ciphers", 1 }, { "data-ciphers-fallback", 1 }, { "dev", 1 },
	{ "dev-type", 1 }, { "dhcp-option", 3 }, { "disable-dco", 0 }, { "disable-occ", 0 },
	{ "dns", ANY }, { "echo", ANY }, { "ecdh-curve", 1 }, { "explicit-exit-notify", 1 }, { "fast-io", 0 },
	{ "float", 0 }, { "fragment", 2 }, { "group", 1 }, { "hand-window", 1 }, { "http-proxy", 3 },
	{ "http-proxy-option", 3 }, { "http-proxy-retry", 0 }, { "http-proxy-timeout", 1 },
	{ "ifconfig", 2 }, { "ifconfig-ipv6", 2 }, { "ifconfig-noexec", 0 }, { "ifconfig-nowarn", 0 },
	{ "ignore-unknown-option", ANY }, { "inactive", 2 }, { "keepalive", 2 }, { "key-direction", 1 },
	{ "key-method", 1 }, { "link-mtu", 1 }, { "local", 1 }, { "lport", 1 },
	{ "max-packet-size", 1 }, { "mssfix", 2 }, { "mtu-disc", 1 }, { "mtu-test", 0 }, { "mute", 1 },
	{ "mute-replay-warnings", 0 }, { "ncp-ciphers", 1 }, { "ncp-disable", 0 }, { "nobind", 0 },
	{ "ns-cert-type", 1 }, { "passtos", 0 }, { "peer-fingerprint", 1 }, { "persist-key", 0 },
	{ "persist-local-ip", 0 }, { "persist-remote-ip", 0 }, { "persist-tun", 0 }, { "ping", 1 },
	{ "ping-exit", 1 }, { "ping-restart", 1 }, { "ping-timer-rem", 0 }, { "port", 1 },
	{ "proto", 1 }, { "proto-force", 1 }, { "pull", 0 }, { "pull-filter", 2 },
	{ "push-peer-info", 0 }, { "rcvbuf", 1 }, { "redirect-gateway", ANY },
	{ "redirect-private", ANY }, { "register-dns", 0 }, { "remote", 3 }, { "remote-cert-eku", 1 },
	{ "remote-cert-ku", ANY }, { "remote-cert-tls", 1 }, { "remote-random", 0 },
	{ "remote-random-hostname", 0 }, { "reneg-bytes", 1 }, { "reneg-pkts", 1 }, { "reneg-sec", 2 },
	{ "replay-window", 2 }, { "resolv-retry", 1 }, { "route", 4 }, { "route-delay", 2 },
	{ "route-gateway", 1 }, { "route-ipv6", 3 }, { "route-ipv6-gateway", 1 }, { "route-method", 1 },
	{ "route-metric", 1 }, { "route-noexec", 0 }, { "route-nopull", 0 }, { "rport", 1 },
	{ "server-poll-timeout", 1 }, { "session-timeout", 1 }, { "shaper", 1 }, { "single-session", 0 }, { "sndbuf", 1 },
	{ "socket-flags", ANY }, { "socks-proxy", 2 }, { "socks-proxy-retry", 0 },
	{ "static-challenge", 2 }, { "suppress-timestamps", 0 }, { "tcp-nodelay", 0 }, { "tls-cert-profile", 1 }, { "tls-cipher", 1 }, { "tls-ciphersuites", 1 },
	{ "tls-client", 0 }, { "tls-exit", 0 }, { "tls-groups", 1 }, { "tls-timeout", 1 },
	{ "tls-version-max", 1 }, { "tls-version-min", 2 }, { "topology", 1 }, { "tran-window", 1 },
	{ "tun-ipv6", 0 }, { "tun-mtu", 2 }, { "tun-mtu-extra", 1 }, { "tun-mtu-max", 1 },
	{ "txqueuelen", 1 }, { "user", 1 }, { "verb", 1 }, { "verify-hash", 2 }, { "verify-x509-name", 2 }
};

/* What may come inline, between `<word>` and `</word>`; and `connection`. */
static const char *const blocks[] = {
	"auth-user-pass", "ca", "cert", "crl-verify", "dh", "extra-certs", "http-proxy-user-pass", "key",
	"peer-fingerprint", "pkcs12", "secret", "tls-auth", "tls-crypt", "tls-crypt-v2", "verify-hash"
};

/* Why a directive is refused, for those that are to be expected. */
enum { SCRIPT, OURS, FOREIGN };

static const struct {
	const char *word;
	int         why;
} refused[] = {
	{ "dns-updown", SCRIPT }, { "down", SCRIPT }, { "down-pre", SCRIPT }, { "ipchange", SCRIPT },
	{ "iproute", SCRIPT }, { "route-pre-down", SCRIPT }, { "route-up", SCRIPT },
	{ "script-security", SCRIPT }, { "setenv", SCRIPT }, { "setenv-safe", SCRIPT }, { "up", SCRIPT },
	{ "up-delay", SCRIPT }, { "up-restart", SCRIPT },
	{ "daemon", OURS }, { "log", OURS }, { "log-append", OURS }, { "management", OURS },
	{ "management-client", OURS }, { "management-forget-disconnect", OURS },
	{ "management-hold", OURS }, { "management-log-cache", OURS },
	{ "management-query-passwords", OURS }, { "management-query-proxy", OURS },
	{ "management-query-remote", OURS }, { "management-signal", OURS },
	{ "management-up-down", OURS }, { "status", OURS }, { "status-version", OURS },
	{ "syslog", OURS }, { "writepid", OURS },
	{ "askpass", FOREIGN }, { "auth-user-pass-verify", FOREIGN }, { "capath", FOREIGN },
	{ "cd", FOREIGN }, { "chroot", FOREIGN }, { "client-config-dir", FOREIGN },
	{ "client-connect", FOREIGN }, { "client-crresponse", FOREIGN },
	{ "client-disconnect", FOREIGN }, { "config", FOREIGN }, { "dev-node", FOREIGN },
	{ "engine", FOREIGN }, { "learn-address", FOREIGN }, { "pkcs11-id", FOREIGN },
	{ "pkcs11-providers", FOREIGN }, { "plugin", FOREIGN }, { "providers", FOREIGN },
	{ "replay-persist", FOREIGN }, { "tls-crypt-v2-verify", FOREIGN },
	{ "tls-export-cert", FOREIGN }, { "tls-verify", FOREIGN }, { "tmp-dir", FOREIGN }
};

#define COUNT(table) (sizeof(table) / sizeof((table)[0]))

typedef struct {
	const char *at;
	const char *end;
	unsigned    number;
	int         connection; /* inside a `<connection>`, whose lines are read like the rest */
} reader_t;

typedef struct {
	const char *start; /* where it is in the file, any inline block with it */
	const char *after;
	unsigned    number;
	const char *unread; /* why it cannot be read plainly, or NULL */
	const char *words[WORDS_MAX];
	size_t      count;
	int         block; /* words[0] is the name of one, which was passed over */
	char        text[LINE_BYTES + WORDS_MAX + 2u];
} line_t;

static void reader_of(reader_t *reader, const char *text, size_t length)
{
	memset(reader, 0, sizeof(*reader));
	reader->at = text;
	reader->end = text + length;
}

static int is_blank(char byte)
{
	return byte == ' ' || byte == '\t' || byte == '\r' || byte == '\v' || byte == '\f';
}

/* One whole line from the reader, without its newline. 0 at the end. */
static int raw_line(reader_t *reader, const char **start, size_t *length)
{
	const char *newline;

	if (reader->at >= reader->end) {
		return 0;
	}
	*start = reader->at;
	newline = memchr(*start, '\n', (size_t)(reader->end - *start));
	*length = (size_t)((newline ? newline : reader->end) - *start);
	reader->at = newline ? newline + 1 : reader->end;
	reader->number++;
	return 1;
}

/* Whether a line ends the inline TAG: by how it begins, as openvpn has it. */
static int closes(const char *start, size_t length, const char *tag)
{
	const size_t size = strlen(tag);

	while (length && is_blank(*start)) {
		start++;
		length--;
	}
	return length >= size + 3u && start[0] == '<' && start[1] == '/' &&
	    memcmp(start + 2, tag, size) == 0 && start[size + 2u] == '>';
}

/* The words of one line into OUT, or why they are not to be had. */
static void split(const char *start, size_t length, line_t *out)
{
	enum { BETWEEN, PLAIN, DOUBLE, SINGLE } state = BETWEEN;
	int    escaped = 0;
	size_t used = 0;
	size_t word = 0;
	size_t at;

	if (length > LINE_BYTES) {
		out->unread = "it is longer than the 254 bytes openvpn reads a line to";
		return;
	}
	for (at = 0; at < length; at++) {
		if (((unsigned char)start[at] < 0x20u && start[at] != '\t' && start[at] != '\r') ||
		    start[at] == 0x7f) {
			out->unread = "it has a control character in it";
			return;
		}
	}
	for (at = 0; at <= length; at++) {
		/* The end of a line is a blank to openvpn. */
		const char byte = at < length ? start[at] : ' ';
		int        done = 0;

		if (at == length && escaped) {
			out->unread = "it ends in a backslash";
			return;
		}
		if (!escaped && byte == '\\' && state != SINGLE) {
			if (out->count == 0u) {
				out->unread = "its first word has a backslash in it";
				return;
			}
			escaped = 1;
			continue;
		}
		if (state == BETWEEN) {
			if (is_blank(byte)) {
				/* An escaped one too, as openvpn has it. */
				escaped = 0;
				continue;
			}
			if (byte == '#' || byte == ';') {
				return;
			}
			if (out->count == WORDS_MAX) {
				out->unread = "it has more words than openvpn reads";
				return;
			}
			word = used;
			if (!escaped && (byte == '"' || byte == '\'')) {
				if (out->count == 0u) {
					out->unread = "its first word is in quotes";
					return;
				}
				state = byte == '"' ? DOUBLE : SINGLE;
				continue;
			}
			state = PLAIN;
		} else if (state == PLAIN) {
			done = !escaped && is_blank(byte);
		} else {
			done = !escaped && byte == (state == DOUBLE ? '"' : '\'');
			if (at == length && !done) {
				out->unread = "it opens a quote and does not close it";
				return;
			}
		}
		if (done) {
			out->text[used++] = '\0';
			out->words[out->count++] = out->text + word;
			state = BETWEEN;
			continue;
		}
		if (escaped && byte != '\\' && byte != '"' && !is_blank(byte)) {
			out->unread = "it has a backslash before something that needs none";
			return;
		}
		escaped = 0;
		out->text[used++] = byte;
	}
}

/* Past the inline block TAG. 0, with the line saying why, where it cannot be. */
static int pass_block(reader_t *reader, const char *tag, line_t *out)
{
	const char *start;
	size_t      length;

	while (raw_line(reader, &start, &length)) {
		/* openvpn takes such a line in pieces, and a piece may begin with the
		 * end tag. No certificate has a `<` in it. */
		if (length > LINE_BYTES && memchr(start, '<', length)) {
			out->unread = "a line in it is longer than openvpn reads, and has a `<` in it";
			return 0;
		}
		if (closes(start, length, tag)) {
			return 1;
		}
	}
	out->unread = "it opens an inline block that nothing closes";
	return 0;
}

/* The next line that says something. 0 at the end of the file. */
static int next_line(reader_t *reader, line_t *out)
{
	const char *start;
	size_t      length;

	while (raw_line(reader, &start, &length)) {
		memset(out, 0, sizeof(*out));
		out->start = start;
		out->number = reader->number;
		if (reader->connection && closes(start, length, "connection")) {
			reader->connection = 0;
			continue;
		}
		if (out->number == 1u && length >= 3u && memcmp(start, "\xef\xbb\xbf", 3) == 0) {
			start += 3; /* a byte order mark, which openvpn passes over */
			length -= 3u;
		}
		split(start, length, out);
		if (!out->unread && out->count == 0u) {
			continue;
		}
		if (!out->unread) {
			const char *word = out->words[0];
			size_t      size;

			if (strlen(word) > 2u && strncmp(word, "--", 2) == 0) {
				word += 2;
			}
			size = strlen(word);
			if (out->count == 1u && size > 2u && word[0] == '<' && word[size - 1u] == '>') {
				out->text[(size_t)(word - out->text) + size - 1u] = '\0';
				word++;
				out->block = 1;
				if (reader->connection) {
					out->unread = "it opens a block inside a `<connection>`";
				} else if (strcmp(word, "connection") == 0) {
					reader->connection = 1;
					continue;
				} else {
					(void)pass_block(reader, word, out);
				}
			}
			out->words[0] = word;
		}
		out->after = reader->at;
		return 1;
	}
	if (reader->connection) {
		reader->connection = 0;
		memset(out, 0, sizeof(*out));
		out->start = out->after = reader->end;
		out->number = reader->number;
		out->unread = "the file ends inside a `<connection>`";
		return 1;
	}
	return 0;
}

static int word_is(const line_t *line, const char *word)
{
	return !line->unread && !line->block && strcmp(line->words[0], word) == 0;
}

static int is_a_block(const char *word)
{
	size_t at;

	for (at = 0; at < COUNT(blocks); at++) {
		if (strcmp(word, blocks[at]) == 0) {
			return 1;
		}
	}
	return 0;
}

/*
 * What is wrong with a line, or NULL. *WORD is its directive where that is one
 * of openvpn's, so that it can be said; anything else may be a key gone astray
 * and is not. *SPARE is whether the tunnel does without the line.
 */
static const char *wrong_with(const line_t *line, const char **word, int *spare)
{
	const char *const *words = line->words;
	size_t             count = line->count;
	size_t             at;

	*word = NULL;
	*spare = 0;
	if (line->unread) {
		return line->unread;
	}
	if (line->block) {
		return is_a_block(words[0]) ? NULL : "it opens a block that is not one a VPN's file has";
	}
	/* `setenv opt X` is X, to openvpn. */
	if (count > 2u && strcmp(words[0], "setenv") == 0 && strcmp(words[1], "opt") == 0) {
		words += 2;
		count -= 2u;
	}
	for (at = 0; at < COUNT(allowed); at++) {
		if (strcmp(words[0], allowed[at].word) != 0) {
			continue;
		}
		*word = allowed[at].word;
		if (strcmp(words[0], "auth-user-pass") == 0 && count > 1u) {
			return "it names a file with the login, which did not come with this one: leave "
			       "`auth-user-pass` alone on its line, and netcfgd asks for the login and keeps it";
		}
		if (count - 1u > (size_t)allowed[at].most ||
		    (strcmp(words[0], "http-proxy") == 0 && count == 4u && strcmp(words[3], "auto") != 0 &&
		        strcmp(words[3], "auto-nct") != 0)) {
			return "it has more after it than belongs there, and that can be a file's name";
		}
		return NULL;
	}
	for (at = 0; at < COUNT(refused); at++) {
		if (strcmp(words[0], refused[at].word) == 0) {
			*word = refused[at].word;
			*spare = refused[at].why != FOREIGN;
			return refused[at].why == SCRIPT ? "netcfgd runs no script of a file it keeps, and sets the "
			                                   "DNS and the routes itself, so take that line out"
			    : refused[at].why == OURS ? "openvpn's log and its process are netcfgd's to keep, so "
			                                "take that line out"
			                              : "it can run a program as root, or reach a file outside this "
			                                "one";
		}
	}
	for (at = 0; at < COUNT(blocks); at++) {
		if (strcmp(words[0], blocks[at]) == 0) {
			*word = blocks[at];
			return "it names a file, which did not come with this one: put what is in that file here "
			       "instead, between a line `<...>` and a line `</...>` with this word in them";
		}
	}
	return "it does not begin with a word netcfgd knows a VPN's file to have";
}

/* "line 3 `up`" onto OUT, after what is there. 0 where there is no more room. */
static int note_line(char *out, size_t size, const char *between, unsigned number, const char *word)
{
	const size_t used = strlen(out);
	const int    wrote = word ? snprintf(out + used, size - used, "%sline %u `%s`", used ? between : "",
	                               number, word)
	                          : snprintf(out + used, size - used, "%sline %u", used ? between : "", number);

	if (wrote < 0 || (size_t)wrote >= size - used) {
		out[used] = '\0';
		return 0;
	}
	return 1;
}

int ncfg_ovpn_allowed(const char *text, size_t length, char *err, size_t err_size)
{
	reader_t    reader;
	line_t      line;
	const char *word;
	const char *why;
	char        first[256] = "";
	char        more[96] = "";
	int         spare;
	int         fine = 1;

	if (memchr(text, '\0', length)) {
		if (err && err_size) {
			(void)snprintf(err, err_size, "this is no OpenVPN file: it is not text");
		}
		return 0;
	}
	reader_of(&reader, text, length);
	while (next_line(&reader, &line)) {
		why = wrong_with(&line, &word, &spare);
		if (!why) {
			continue;
		}
		if (fine) {
			(void)note_line(first, sizeof(first), "", line.number, word);
			(void)snprintf(first + strlen(first), sizeof(first) - strlen(first), ": %s", why);
		} else if (!note_line(more, sizeof(more), ", ", line.number, word)) {
			break;
		}
		fine = 0;
	}
	memset(&line, 0, sizeof(line));
	if (!fine && err && err_size) {
		(void)snprintf(err, err_size, "%s.%s%s%s A file that needs such a line is named by its path in "
		    "the configuration, by root on the machine", first, more[0] ? " Likewise " : "", more,
		    more[0] ? "." : "");
	}
	return fine;
}

char *ncfg_ovpn_without(const char *text, char *left_out, size_t size)
{
	const size_t length = strlen(text);
	char        *kept = malloc(length + 1u);
	size_t       used = 0;
	reader_t     reader;
	line_t       line;
	const char  *word;
	const char  *from = text;
	int          spare;
	int          fits = 1;

	left_out[0] = '\0';
	if (!kept) {
		return NULL;
	}
	reader_of(&reader, text, length);
	while (next_line(&reader, &line)) {
		if (wrong_with(&line, &word, &spare) && spare) {
			memcpy(kept + used, from, (size_t)(line.start - from));
			used += (size_t)(line.start - from);
			from = line.after;
			fits = fits && note_line(left_out, size, ", ", line.number, word);
		}
	}
	memcpy(kept + used, from, (size_t)(text + length - from));
	used += (size_t)(text + length - from);
	kept[used] = '\0';
	memset(&line, 0, sizeof(line));
	/* Not where a line would go unsaid, nor where the rest is refused still. */
	if (!left_out[0] || !fits || !ncfg_ovpn_allowed(kept, used, NULL, 0)) {
		volatile char *at;

		for (at = kept; *at; at++) {
			*at = '\0';
		}
		free(kept);
		left_out[0] = '\0';
		return NULL;
	}
	return kept;
}

int ncfg_ovpn_is(const char *text)
{
	reader_t reader;
	line_t   line;
	int      found = 0;

	reader_of(&reader, text ? text : "", text ? strlen(text) : 0u);
	while (next_line(&reader, &line)) {
		if (!line.unread && line.words[0][0] == '[') {
			return 0;
		}
		found = found || word_is(&line, "remote") || word_is(&line, "client") || word_is(&line, "dev");
	}
	return found;
}

int ncfg_ovpn_asks_login(const char *text)
{
	reader_t reader;
	line_t   line;

	reader_of(&reader, text ? text : "", text ? strlen(text) : 0u);
	while (next_line(&reader, &line)) {
		if (word_is(&line, "auth-user-pass") && line.count == 1u) {
			return 1;
		}
	}
	return 0;
}

/* VALUE inside a quoted string of netcfgd's grammar; 0 for one it cannot hold. */
static int quoted(const char *value, char *out, size_t size)
{
	size_t used = 0;

	for (; *value; value++) {
		if ((unsigned char)*value < 0x20u || *value == 0x7f || used + 3u > size) {
			return 0;
		}
		if (*value == '"' || *value == '\\') {
			out[used++] = '\\';
		}
		out[used++] = *value;
	}
	out[used] = '\0';
	return used > 0u;
}

static int refuse(char *err, size_t err_size, const char *why)
{
	if (err && err_size) {
		(void)snprintf(err, err_size, "%s", why);
	}
	return 0;
}

int ncfg_ovpn_take(const char *name, const char *text, const char *username, const char *password,
    ncfg_wgquick_t *out, char *err, size_t err_size)
{
	char   usable[16];
	char   user[512] = "";
	char   login[640] = "";
	char   drop_in[2048];
	size_t length;

	memset(out, 0, sizeof(*out));
	if (!name || !ncfg_wgquick_name_of(name, usable, sizeof(usable)) || strcmp(usable, name) != 0) {
		return refuse(err, err_size, "that cannot name a tunnel: at most fifteen letters, digits, "
		    "`-` and `_`");
	}
	length = text ? strlen(text) : 0u;
	if (length == 0u || length > NCFG_OVPN_MAX) {
		return refuse(err, err_size, length ? "this OpenVPN file is longer than the 65536 bytes "
		    "netcfgd takes" : "this OpenVPN file is empty");
	}
	if (!ncfg_ovpn_allowed(text, length, err, err_size)) {
		return 0;
	}
	if ((username != NULL) != (password != NULL)) {
		return refuse(err, err_size, "an OpenVPN login is a name and a password, or neither");
	}
	if (username) {
		if (!quoted(username, user, sizeof(user))) {
			return refuse(err, err_size, "a login's name is at most 250 bytes, with no control "
			    "characters");
		}
		if (!password[0] || strlen(password) > 1024u || strpbrk(password, "\r\n")) {
			return refuse(err, err_size, "a login's password is one line of at most 1024 bytes");
		}
		(void)snprintf(login, sizeof(login), "\t\tusername = \"%s\"\n\t\tpassword = "
		    "\"@secret:%s.login\"\n", user, name);
	}
	(void)snprintf(drop_in, sizeof(drop_in),
	    "# From an OpenVPN file, by netcfgd, which keeps the file as a secret and looks only\n"
	    "# at what it may hold. `ncfg tunnel up %s` turns it on.\n"
	    "device %s {\n\topenvpn {\n\t\tconfig = \"@secret:%s\"\n%s\t}\n}\n"
	    "interface %s {\n\tenabled = false\n\tconfig = \"reported\"\n}\n",
	    name, name, name, login, name);
	out->text = strdup(drop_in);
	out->notes = strdup("");
	out->secrets = calloc(2u, sizeof(*out->secrets));
	if (out->secrets) {
		out->secret_count = username ? 2u : 1u;
		out->secrets[0].name = strdup(name);
		out->secrets[0].value = strdup(text);
		if (username) {
			/* A dot, which no tunnel's name has, so it is never another's file. */
			(void)snprintf(user, sizeof(user), "%s.login", name);
			out->secrets[1].name = strdup(user);
			out->secrets[1].value = strdup(password);
		}
	}
	if (!out->text || !out->notes || !out->secrets || !out->secrets[0].name ||
	    !out->secrets[0].value || (username && (!out->secrets[1].name || !out->secrets[1].value))) {
		ncfg_wgquick_free(out);
		return refuse(err, err_size, "out of memory");
	}
	return 1;
}
