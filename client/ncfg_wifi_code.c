/*
 * ncfg_wifi_code.c -- the `WIFI:` code, written and read. The header says why.
 */
#include "ncfg_wifi_code.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define PREFIX "WIFI:"
#define PREFIX_SIZE (sizeof(PREFIX) - 1u)

/* What a backslash goes before. */
#define ESCAPED "\\;,:\""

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

static int has_control(const unsigned char *bytes, size_t size)
{
	size_t at;

	for (at = 0; at < size; at++) {
		if (bytes[at] < 0x20u || bytes[at] == 0x7fu) {
			return 1;
		}
	}
	return 0;
}

/* Whether BYTES are UTF-8, with no long form, surrogate or past the last. */
static int is_text(const unsigned char *bytes, size_t size)
{
	size_t at = 0;

	while (at < size) {
		const unsigned char first = bytes[at++];
		unsigned long       code;
		unsigned long       least;
		int                 more;

		if (first < 0x80u) {
			continue;
		}
		if (first >= 0xc2u && first <= 0xdfu) {
			more = 1;
			least = 0x80u;
			code = first & 0x1fu;
		} else if ((first & 0xf0u) == 0xe0u) {
			more = 2;
			least = 0x800u;
			code = first & 0x0fu;
		} else if (first >= 0xf0u && first <= 0xf4u) {
			more = 3;
			least = 0x10000u;
			code = first & 0x07u;
		} else {
			return 0;
		}
		for (; more > 0; more--) {
			if (at >= size || (bytes[at] & 0xc0u) != 0x80u) {
				return 0;
			}
			code = (code << 6) | (bytes[at++] & 0x3fu);
		}
		if (code < least || code > 0x10ffffu || (code >= 0xd800u && code <= 0xdfffu)) {
			return 0;
		}
	}
	return 1;
}

void ncfg_wifi_code_wipe(ncfg_wifi_code_t *code)
{
	volatile char *at = code->passphrase;
	size_t         left;

	for (left = sizeof(code->passphrase); left > 0u; left--) {
		*at++ = '\0';
	}
}

int ncfg_wifi_code_is(const char *text, size_t size)
{
	return size >= PREFIX_SIZE && strncasecmp(text, PREFIX, PREFIX_SIZE) == 0;
}

/* One field's value, without its escapes, from *AT to the `;` that ends it or to
 * the end. -1 where it is not one. */
static int take_value(const char *text, size_t size, size_t *at, unsigned char *out, size_t cap,
    size_t *out_size, char *err, size_t err_size)
{
	const size_t begin = *at;
	size_t       used = 0;
	int          last_plain = 0;

	while (*at < size && text[*at] != ';') {
		char one = text[(*at)++];

		last_plain = 1;
		if (one == '\\') {
			if (*at >= size || !text[*at] || !strchr(ESCAPED, text[*at])) {
				return refuse(err, err_size, "this code has a backslash before something that "
				    "needs none, so what it says cannot be told");
			}
			one = text[(*at)++];
			last_plain = 0;
		}
		if (used >= cap) {
			return refuse(err, err_size, "this code has a field longer than any network's");
		}
		out[used++] = (unsigned char)one;
	}
	/* Some writers put quotes round a name that could be read as hex digits:
	 * unescaped, they are not of the name. */
	if (used >= 2u && text[begin] == '"' && last_plain && out[used - 1u] == '"') {
		used -= 2u;
		memmove(out, out + 1, used);
	}
	*out_size = used;
	if (*at < size) {
		(*at)++;
	}
	return 1;
}

static int same(const unsigned char *value, size_t size, const char *word)
{
	return size == strlen(word) && strncasecmp((const char *)value, word, size) == 0;
}

static int mentions(const char *text, const char *word)
{
	for (; *text; text++) {
		if (strncasecmp(text, word, strlen(word)) == 0) {
			return 1;
		}
	}
	return 0;
}

/* `T`. */
static int take_security(const unsigned char *value, size_t size, int *security, char *err,
    size_t err_size)
{
	char word[24] = "";

	if (size == 0u || same(value, size, "nopass")) {
		*security = NCFG_WIFI_CODE_OPEN;
	} else if (same(value, size, "WPA") || same(value, size, "WPA2") ||
	    same(value, size, "WPA/WPA2") || same(value, size, "WPA2/WPA3")) {
		*security = NCFG_WIFI_CODE_WPA;
	} else if (same(value, size, "SAE") || same(value, size, "WPA3")) {
		*security = NCFG_WIFI_CODE_WPA3;
	} else if (same(value, size, "WEP")) {
		return refuse(err, err_size, "this code is for a network with WEP, which anybody near it "
		    "can read, and netcfgd does not join one");
	} else {
		if (size < sizeof(word) && !has_control(value, size) && is_text(value, size)) {
			memcpy(word, value, size);
			word[size] = '\0';
		}
		if (mentions(word, "EAP") || mentions(word, "enterprise")) {
			return refuse(err, err_size, "this code is for a network with a login of your own "
			    "(802.1X), which a code cannot carry whole: add it by its name, with the login "
			    "and the certificate its owner gives");
		}
		return refuse(err, err_size, "this code names a kind of security netcfgd does not know%s%s",
		    word[0] ? ": " : "", word);
	}
	return 1;
}

int ncfg_wifi_code_read(const char *text, size_t size, ncfg_wifi_code_t *out, char *err,
    size_t err_size)
{
	unsigned char value[NCFG_WIFI_CODE_MAX];
	size_t        used = 0;
	size_t        at = PREFIX_SIZE;
	unsigned      seen = 0;
	int           only_wpa3 = 0;
	int           ok = 1;

	memset(out, 0, sizeof(*out));
	if (!ncfg_wifi_code_is(text, size)) {
		return refuse(err, err_size, "this is not a code for a wireless network");
	}
	if (size > NCFG_WIFI_CODE_MAX) {
		return refuse(err, err_size, "this code is longer than any network's");
	}
	/* An empty field, `;;`, is the end. */
	while (ok && at < size && text[at] != ';') {
		const char key = text[at];
		size_t     name = at;
		unsigned   bit;

		while (at < size && text[at] != ':' && text[at] != ';') {
			at++;
		}
		if (at >= size || text[at] != ':') {
			ok = refuse(err, err_size, "this code is not whole: a field in it has no value");
			break;
		}
		name = at - name;
		at++;
		if (!take_value(text, size, &at, value, sizeof(value), &used, err, err_size)) {
			ok = 0;
			break;
		}
		if (name != 1u) {
			/* `PH2` is a login's, whose `E` or `T` says so; anything else is
			 * nothing this knows, and is passed over as phones do. */
			continue;
		}
		bit = key == 'T' ? 1u : key == 'S' ? 2u : key == 'P' ? 4u : key == 'H' ? 8u : 0u;
		if (seen & bit) {
			ok = refuse(err, err_size, "this code says one thing twice, so which it means cannot "
			    "be told");
			break;
		}
		seen |= bit;
		if (key == 'T') {
			ok = take_security(value, used, &out->security, err, err_size);
		} else if (key == 'S') {
			if (used == 0u || used > sizeof(out->ssid) || has_control(value, used)) {
				ok = refuse(err, err_size, "the network's name in this code is not one: a name is 1 "
				    "to 32 bytes, none of them a control character");
				break;
			}
			memcpy(out->ssid, value, used);
			out->ssid_size = used;
		} else if (key == 'P') {
			if (used >= sizeof(out->passphrase) || has_control(value, used) ||
			    !is_text(value, used)) {
				ok = refuse(err, err_size, "the passphrase in this code is not one: it is too long, "
				    "or not text");
				break;
			}
			memcpy(out->passphrase, value, used);
			out->passphrase[used] = '\0';
		} else if (key == 'H') {
			out->hidden = same(value, used, "true");
		} else if (key == 'E' && used > 0u) {
			ok = take_security((const unsigned char *)"EAP", 3u, &out->security, err, err_size);
		} else if (key == 'R' && used > 0u) {
			/* The Wi-Fi Alliance's "transition disable", in hex, whose lowest
			 * bit is "WPA3 only". */
			only_wpa3 = value[used - 1u] != 0u &&
			    strchr("13579bdfBDF", (int)value[used - 1u]) != NULL;
		}
	}
	for (at++; ok && at < size; at++) {
		if (!text[at] || !strchr("; \r\n", text[at])) {
			ok = refuse(err, err_size, "this code goes on after its end");
		}
	}
	if (ok && out->ssid_size == 0u) {
		ok = refuse(err, err_size, "this code names no network");
	}
	/* `T` left out is open, as iOS and Android take it; a passphrase beside it
	 * says otherwise, and joining it open would send everything in the clear. */
	if (ok && (out->security == NCFG_WIFI_CODE_OPEN) != (out->passphrase[0] == '\0')) {
		ok = refuse(err, err_size, out->passphrase[0]
		    ? "this code has a passphrase for a network it says has none"
		    : "this code is for a network with a passphrase, and has none");
	}
	if (ok && only_wpa3 && out->security == NCFG_WIFI_CODE_WPA) {
		out->security = NCFG_WIFI_CODE_WPA3;
	}
	{
		volatile unsigned char *gone = value;

		for (at = 0; at < sizeof(value); at++) {
			gone[at] = 0;
		}
	}
	if (!ok) {
		ncfg_wifi_code_wipe(out);
		memset(out, 0, sizeof(*out));
	}
	return ok;
}

static int put(char *out, size_t out_size, size_t *used, const char *bytes, size_t size, int escape)
{
	size_t at;

	for (at = 0; at < size; at++) {
		if (escape && strchr(ESCAPED, bytes[at])) {
			if (*used + 1u >= out_size) {
				return 0;
			}
			out[(*used)++] = '\\';
		}
		if (*used + 1u >= out_size) {
			return 0;
		}
		out[(*used)++] = bytes[at];
	}
	out[*used] = '\0';
	return 1;
}

int ncfg_wifi_code_write(const ncfg_wifi_code_t *from, char *out, size_t out_size, char *err,
    size_t err_size)
{
	const int    open = from->security == NCFG_WIFI_CODE_OPEN;
	const size_t phrase = strlen(from->passphrase);
	size_t       used = 0;

	if (out_size > 0u) {
		out[0] = '\0';
	}
	if (from->ssid_size == 0u || from->ssid_size > sizeof(from->ssid) ||
	    has_control(from->ssid, from->ssid_size) || !is_text(from->ssid, from->ssid_size)) {
		return refuse(err, err_size, "this network's name is not text, and a phone reads a code's "
		    "name as text, so it would look for another network");
	}
	if (open != (phrase == 0u) || has_control((const unsigned char *)from->passphrase, phrase) ||
	    !is_text((const unsigned char *)from->passphrase, phrase)) {
		return refuse(err, err_size, "what is stored for this network is no passphrase a phone "
		    "could type");
	}
	if (!put(out, out_size, &used, open ? "WIFI:T:nopass;S:" : "WIFI:T:WPA;S:", open ? 16u : 13u, 0) ||
	    !put(out, out_size, &used, (const char *)from->ssid, from->ssid_size, 1) ||
	    (!open && (!put(out, out_size, &used, ";P:", 3u, 0) ||
	        !put(out, out_size, &used, from->passphrase, phrase, 1))) ||
	    !put(out, out_size, &used, from->hidden ? ";H:true;;" : ";;", from->hidden ? 9u : 2u, 0)) {
		return refuse(err, err_size, "the code does not fit");
	}
	return 1;
}
