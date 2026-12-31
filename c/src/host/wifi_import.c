/*
 * wifi_import.c -- wifi_import.h's reading and writing.
 *
 * Four formats, two readers: NetworkManager's and iwd's files are GLib's key files, and
 * wpa_supplicant's and ifupdown's are lines of their own. Each fills a `found_t` with what
 * the file says and `settle` judges them all alike.
 *
 * What is read was written by root for another program, and is still only text: a file is
 * bounded, and one that makes no sense adds nothing.
 */
#include "ncfg/wifi_import.h"

#include "ncfg/base.h"
#include "ncfg/wifi_profile.h"

#include "host_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILE_MAX_BYTES 262144u
#define FOUND_MAX      1024u

#define FROM_NETWORK_MANAGER "NetworkManager"
#define FROM_IWD             "iwd"
#define FROM_WPA_SUPPLICANT  "wpa_supplicant"
#define FROM_INTERFACES      "/etc/network/interfaces"

/* What a file said, before anything is made of it. */
typedef struct {
	const char *from;
	ncfg_ssid_t ssid;
	int         hidden, by_hand;
	int         access_point; /* this machine's own, not one it joins */
	int         wep;
	int         elsewhere; /* its secret is in a keyring, or asked for each time */
	char       *key_mgmt;  /* in wpa_supplicant's words, lower or upper case */
	char       *psk;
	char       *eap;
	char       *identity, *anonymous_identity, *password;
	char       *phase2;
	char       *ca_cert, *private_key;
	char       *owner; /* NetworkManager's `user:NAME`, whose alone it is */
} raw_t;

typedef struct {
	const ncfg_document_t *desired;
	ncfg_wifi_import_t    *out;
	size_t                 unreadable;
	int                    no_memory;
} import_t;

static void forget(char *text)
{
	if (text) {
		explicit_bzero(text, strlen(text));
		free(text);
	}
}

static void raw_free(raw_t *raw)
{
	forget(raw->key_mgmt);
	forget(raw->psk);
	forget(raw->eap);
	forget(raw->identity);
	forget(raw->anonymous_identity);
	forget(raw->password);
	forget(raw->phase2);
	forget(raw->ca_cert);
	forget(raw->private_key);
	forget(raw->owner);
	memset(raw, 0, sizeof(*raw));
}

static void keep(import_t *import, char **slot, const char *value)
{
	forget(*slot);
	*slot = strdup(value);
	import->no_memory = import->no_memory || !*slot;
}

/* The whole of a regular file, or NULL: not there, too long, or not to be opened, which is
 * counted. SIZE is what there is to wipe before it is freed. */
static char *slurp(import_t *import, const char *path, size_t *size)
{
	struct stat about;
	char       *text = NULL;
	size_t      length = 0;
	int         handle = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);

	if (handle < 0) {
		import->unreadable += errno != ENOENT && errno != ENOTDIR;
		return NULL;
	}
	if (fstat(handle, &about) == 0 && S_ISREG(about.st_mode) && about.st_size >= 0 &&
	    (size_t)about.st_size <= FILE_MAX_BYTES) {
		text = calloc(1, (size_t)about.st_size + 1u);
		import->no_memory = import->no_memory || !text;
	}
	while (text && length < (size_t)about.st_size) {
		ssize_t got = read(handle, text + length, (size_t)about.st_size - length);

		if (got < 0 && errno == EINTR) {
			continue;
		}
		if (got <= 0) {
			break;
		}
		length += (size_t)got;
	}
	(void)close(handle);
	*size = length;
	return text;
}

/* ------------------------------------------------------------------------ *
 * What it comes to
 * ------------------------------------------------------------------------ */

static int same_ssid(const ncfg_ssid_t *one, const ncfg_ssid_t *other)
{
	return one->has && other->has && one->length == other->length &&
	    memcmp(one->bytes, other->bytes, one->length) == 0;
}

static int id_is_taken(const import_t *import, const char *id)
{
	size_t at;

	for (at = 0; at < import->out->count; at++) {
		if (strcmp(import->out->items[at].id, id) == 0) {
			return 1;
		}
	}
	for (at = 0; import->desired && at < import->desired->network_count; at++) {
		if (import->desired->networks[at].id && strcmp(import->desired->networks[at].id, id) == 0) {
			return 1;
		}
	}
	return 0;
}

/* The name itself where it can be a block's label, else as near as that comes. */
static char *id_for(const import_t *import, const ncfg_ssid_t *ssid)
{
	char   base[NCFG_WIFI_PROFILE_ID_MAX + 1u];
	char   id[NCFG_WIFI_PROFILE_ID_MAX + 1u];
	size_t at;
	int    again;

	memcpy(base, ssid->bytes, ssid->length);
	base[ssid->length] = '\0';
	if (strlen(base) != ssid->length || !ncfg_wifi_profile_usable_id(base, NULL, 0)) {
		for (at = 0; at < ssid->length; at++) {
			unsigned char one = ssid->bytes[at];

			base[at] = isalnum(one) || (one != 0u && strchr("-_ ", one) != NULL) ? (char)one : '-';
		}
		if (!ncfg_wifi_profile_usable_id(base, NULL, 0)) {
			(void)snprintf(base, sizeof(base), "%s", "network");
		}
	}
	(void)snprintf(id, sizeof(id), "%s", base);
	for (again = 2; id_is_taken(import, id) && again < 10000; again++) {
		(void)snprintf(id, sizeof(id), "%.58s-%d", base, again);
	}
	return strdup(id);
}

static int is_hex_key(const char *text)
{
	return strlen(text) == 64u && strspn(text, "0123456789abcdefABCDEF") == 64u;
}

static int is_passphrase(const char *text)
{
	size_t length = strlen(text);
	size_t at;

	for (at = 0; at < length; at++) {
		if ((unsigned char)text[at] < 0x20u || text[at] == 0x7f) {
			return 0;
		}
	}
	return length >= 8u && length <= 63u;
}

static const char *known_word(const char *word, const char *const *words, size_t count)
{
	size_t at;

	for (at = 0; word && at < count; at++) {
		if (strcasecmp(word, words[at]) == 0) {
			return words[at];
		}
	}
	return NULL;
}

/* An enterprise network's settings. NULL, or why it is left. */
static const char *settle_enterprise(import_t *import, raw_t *raw, ncfg_wifi_found_t *found)
{
	static const char *const methods[] = { "peap", "ttls", "tls", "pwd" };

	found->security = NCFG_WIFI_SECURITY_EAP;
	found->method = known_word(raw->eap, methods, sizeof(methods) / sizeof(methods[0]));
	if (!found->method) {
		return "it signs in by a method netcfgd does not have";
	}
	if (strcmp(found->method, "tls") == 0) {
		return "it signs in by a certificate and a private key, which `ncfg wifi add --eap tls` "
		    "takes";
	}
	if (raw->ca_cert && raw->ca_cert[0] != '/') {
		return "its certificate is written into its settings and not a file: `ncfg wifi add` "
		    "takes one";
	}
	if (!raw->identity || !raw->identity[0]) {
		return "it has no user name saved";
	}
	if (!raw->password || !raw->password[0]) {
		return "its password is not saved with it";
	}
	found->identity = raw->identity;
	found->anonymous_identity = raw->anonymous_identity;
	found->phase2 = raw->phase2;
	found->ca_cert = raw->ca_cert;
	found->credential = raw->password;
	raw->identity = raw->anonymous_identity = raw->phase2 = raw->ca_cert = raw->password = NULL;
	(void)import;
	return NULL;
}

static const char *settle_security(import_t *import, raw_t *raw, ncfg_wifi_found_t *found)
{
	const char *mgmt = raw->key_mgmt ? raw->key_mgmt : "";
	char       *one;

	for (one = raw->key_mgmt; one && *one; one++) {
		*one = (char)tolower((unsigned char)*one);
	}
	if (raw->wep) {
		return "it is a WEP network, which netcfgd does not join: WEP protects nothing";
	}
	if (strstr(mgmt, "owe")) {
		found->security = NCFG_WIFI_SECURITY_OWE;
		return NULL;
	}
	if (!raw->psk && (strstr(mgmt, "eap") || strstr(mgmt, "8021x") || raw->eap)) {
		return settle_enterprise(import, raw, found);
	}
	if (strstr(mgmt, "none") || (!mgmt[0] && !raw->psk && !raw->elsewhere)) {
		found->security = NCFG_WIFI_SECURITY_OPEN;
		return NULL;
	}
	found->security = NCFG_WIFI_SECURITY_PSK;
	if (strstr(mgmt, "sae") && !strstr(mgmt, "psk")) {
		found->proto = "wpa3";
	}
	if (raw->elsewhere || !raw->psk || !raw->psk[0]) {
		return "its passphrase is not saved with it, but in a keyring or nowhere: `ncfg wifi add` "
		    "asks for it";
	}
	if (is_hex_key(raw->psk)) {
		return "only the key worked out from its passphrase is saved: `ncfg wifi add` asks for "
		    "the passphrase";
	}
	if (!is_passphrase(raw->psk)) {
		return "what is saved as its passphrase is not one: 8 to 63 characters";
	}
	found->credential = raw->psk;
	raw->psk = NULL;
	return NULL;
}

static void found_free(ncfg_wifi_found_t *found)
{
	free(found->id);
	forget(found->identity);
	forget(found->anonymous_identity);
	free(found->phase2);
	free(found->ca_cert);
	forget(found->credential);
	free(found->why);
}

/* Judge RAW and keep it, or drop it where a better one of its name is kept already. */
static void settle(import_t *import, raw_t *raw)
{
	ncfg_wifi_found_t  found;
	ncfg_wifi_found_t *grown;
	const char        *why = NULL;
	const char        *here = NULL;
	size_t             at;
	size_t             same = import->out->count;

	if (!raw->ssid.has || raw->ssid.length == 0 || raw->access_point ||
	    import->out->count >= FOUND_MAX) {
		return;
	}
	for (at = 0; at < import->out->count; at++) {
		if (same_ssid(&import->out->items[at].ssid, &raw->ssid)) {
			same = at;
		}
	}
	if (same < import->out->count && import->out->items[same].state != NCFG_WIFI_FOUND_LEFT) {
		return;
	}
	memset(&found, 0, sizeof(found));
	found.from = raw->from;
	found.ssid = raw->ssid;
	found.hidden = raw->hidden;
	found.by_hand = raw->by_hand;
	why = settle_security(import, raw, &found);
	for (at = 0; import->desired && at < import->desired->network_count; at++) {
		if (same_ssid(&import->desired->networks[at].ssid, &raw->ssid)) {
			found.state = NCFG_WIFI_FOUND_HERE;
			why = NULL;
			here = import->desired->networks[at].id;
		}
	}
	if (raw->owner && found.state == NCFG_WIFI_FOUND_NEW) {
		/* Taken, it would be the whole machine's. */
		char said[160];

		(void)snprintf(said, sizeof(said), "it is %.64s's alone, and a network here is everybody's",
		    raw->owner);
		found.why = strdup(said);
		import->no_memory = import->no_memory || !found.why;
		found.state = NCFG_WIFI_FOUND_LEFT;
	} else if (why) {
		found.state = NCFG_WIFI_FOUND_LEFT;
		found.why = strdup(why);
		import->no_memory = import->no_memory || !found.why;
	}
	if (found.state != NCFG_WIFI_FOUND_NEW) {
		forget(found.credential);
		found.credential = NULL;
	}
	if (same < import->out->count) {
		/* The one before cannot be taken; this one replaces it if it can. */
		if (found.state == NCFG_WIFI_FOUND_LEFT) {
			found_free(&found);
			return;
		}
		found.id = import->out->items[same].id;
		import->out->items[same].id = NULL;
		found_free(&import->out->items[same]);
		import->out->items[same] = found;
		return;
	}
	found.id = here ? strdup(here) : id_for(import, &found.ssid);
	grown = realloc(import->out->items, (import->out->count + 1u) * sizeof(*grown));
	if (grown) {
		import->out->items = grown;
	}
	if (!grown || !found.id) {
		found_free(&found);
		import->no_memory = 1;
		return;
	}
	grown[import->out->count++] = found;
}

/* ------------------------------------------------------------------------ *
 * GLib's key files: NetworkManager and iwd
 * ------------------------------------------------------------------------ */

/* A value's escapes, undone where it stands. */
static void unescape(char *text)
{
	char *to = text;

	for (; *text; text++) {
		if (*text != '\\' || !text[1]) {
			*to++ = *text;
			continue;
		}
		text++;
		*to++ = *text == 's' ? ' ' : *text == 'n' ? '\n' : *text == 't' ? '\t'
		    : *text == 'r' ? '\r' : *text;
	}
	*to = '\0';
}

/* The next `key=value` of a key file, its group's name going to GROUP. 0 at the end. */
static int next_pair(char **rest, char *group, size_t group_size, char **key, char **value)
{
	char *line;

	while ((line = strsep(rest, "\n")) != NULL) {
		char  *equals;
		size_t length = strlen(line);

		if (length > 0 && line[length - 1u] == '\r') {
			line[length - 1u] = '\0';
		}
		line += strspn(line, " \t");
		if (line[0] == '[') {
			line[strcspn(line, "]")] = '\0';
			(void)snprintf(group, group_size, "%s", line + 1);
			continue;
		}
		equals = strchr(line, '=');
		if (line[0] == '#' || !equals || equals == line) {
			continue;
		}
		*value = equals + 1 + strspn(equals + 1, " \t");
		while (equals > line && (equals[-1] == ' ' || equals[-1] == '\t')) {
			equals--;
		}
		*equals = '\0';
		*key = line;
		return 1;
	}
	return 0;
}

static int is_true(const char *value)
{
	return strcasecmp(value, "true") == 0 || strcasecmp(value, "yes") == 0 || strcmp(value, "1") == 0;
}

static void ssid_from_text(ncfg_ssid_t *out, const char *text, size_t length)
{
	if (length > 0 && length <= NCFG_SSID_MAX_LEN) {
		out->has = 1;
		out->length = length;
		memcpy(out->bytes, text, length);
	}
}

/* NetworkManager writes a name that is no text as its bytes: `72;111;109;101;`. */
static void ssid_from_network_manager(ncfg_ssid_t *out, char *value)
{
	unsigned char bytes[NCFG_SSID_MAX_LEN];
	size_t        count = 0;
	const char   *at = value;

	while (*at && count < sizeof(bytes)) {
		char         *end;
		unsigned long one;

		if (!isdigit((unsigned char)*at)) {
			break;
		}
		one = strtoul(at, &end, 10);
		if (one > 255u || *end != ';') {
			break;
		}
		bytes[count++] = (unsigned char)one;
		at = end + 1;
	}
	if (count > 0 && *at == '\0') {
		ssid_from_text(out, (const char *)bytes, count);
		return;
	}
	unescape(value);
	ssid_from_text(out, value, strlen(value));
}

/* The inner method as wpa_supplicant has it: `auth=MSCHAPV2`. */
static void inner_method(import_t *import, raw_t *raw, const char *key, const char *value)
{
	char   text[64];
	size_t at;

	(void)snprintf(text, sizeof(text), "%s=%.40s", key, value);
	text[strcspn(text, ";")] = '\0';
	for (at = strlen(key) + 1u; text[at]; at++) {
		text[at] = (char)toupper((unsigned char)text[at]);
	}
	if (text[strlen(key) + 1u]) {
		keep(import, &raw->phase2, text);
	}
}

static void one_network_manager(import_t *import, char *text)
{
	raw_t raw;
	char  group[64] = "";
	char *rest = text;
	char *key;
	char *value;
	int   wifi = 0;

	memset(&raw, 0, sizeof(raw));
	raw.from = FROM_NETWORK_MANAGER;
	while (next_pair(&rest, group, sizeof(group), &key, &value)) {
		/* The two spellings are NetworkManager's own, old and new. */
		if (strcmp(group, "connection") == 0) {
			if (strcmp(key, "type") == 0) {
				wifi = strcmp(value, "wifi") == 0 || strcmp(value, "802-11-wireless") == 0;
			} else if (strcmp(key, "autoconnect") == 0) {
				raw.by_hand = strcasecmp(value, "false") == 0;
			} else if (strcmp(key, "permissions") == 0 && strncmp(value, "user:", 5u) == 0) {
				value += 5;
				value[strcspn(value, ":;")] = '\0';
				keep(import, &raw.owner, value);
			}
		} else if (strcmp(group, "wifi") == 0 || strcmp(group, "802-11-wireless") == 0) {
			if (strcmp(key, "ssid") == 0) {
				ssid_from_network_manager(&raw.ssid, value);
			} else if (strcmp(key, "hidden") == 0) {
				raw.hidden = is_true(value);
			} else if (strcmp(key, "mode") == 0) {
				raw.access_point = strcmp(value, "infrastructure") != 0;
			}
		} else if (strcmp(group, "wifi-security") == 0 ||
		    strcmp(group, "802-11-wireless-security") == 0) {
			unescape(value);
			if (strcmp(key, "key-mgmt") == 0) {
				/* `none` is WEP here, an open network having no such group; so is
				 * `ieee8021x`, with its keys handed out. */
				raw.wep = strcmp(value, "none") == 0 || strcmp(value, "ieee8021x") == 0;
				keep(import, &raw.key_mgmt, value);
			} else if (strcmp(key, "psk") == 0) {
				keep(import, &raw.psk, value);
			} else if (strcmp(key, "psk-flags") == 0) {
				raw.elsewhere = strcmp(value, "0") != 0;
			}
		} else if (strcmp(group, "802-1x") == 0) {
			if (strcmp(key, "phase2-auth") == 0) {
				inner_method(import, &raw, "auth", value);
				continue;
			}
			if (strcmp(key, "phase2-autheap") == 0) {
				inner_method(import, &raw, "autheap", value);
				continue;
			}
			if (strcmp(key, "eap") == 0) {
				value[strcspn(value, ";")] = '\0';
				keep(import, &raw.eap, value);
				continue;
			}
			unescape(value);
			if (strcmp(key, "identity") == 0) {
				keep(import, &raw.identity, value);
			} else if (strcmp(key, "anonymous-identity") == 0) {
				keep(import, &raw.anonymous_identity, value);
			} else if (strcmp(key, "password") == 0) {
				keep(import, &raw.password, value);
			} else if (strcmp(key, "ca-cert") == 0) {
				keep(import, &raw.ca_cert, strncmp(value, "file://", 7u) == 0 ? value + 7 : value);
			}
		}
	}
	if (wifi) {
		settle(import, &raw);
	}
	raw_free(&raw);
}

/* iwd names the file for the network, `Home.psk`, or `=486f6d65.psk` where the name has
 * more in it than letters, digits, spaces, `-` and `_`. */
static void one_iwd(import_t *import, const char *file, char *text)
{
	const char *dot = strrchr(file, '.');
	raw_t       raw;
	char        group[64] = "";
	char       *rest = text;
	char       *key;
	char       *value;

	memset(&raw, 0, sizeof(raw));
	raw.from = FROM_IWD;
	if (file[0] == '=') {
		(void)ncfg_ssid_parse_hex(file + 1, (size_t)(dot - file) - 1u, &raw.ssid, NULL, 0);
	} else {
		ssid_from_text(&raw.ssid, file, (size_t)(dot - file));
	}
	keep(import, &raw.key_mgmt, strcmp(dot, ".psk") == 0 ? "wpa-psk"
	    : strcmp(dot, ".8021x") == 0 ? "wpa-eap" : "none");
	while (next_pair(&rest, group, sizeof(group), &key, &value)) {
		unescape(value);
		if (strcmp(group, "Settings") == 0 && strcmp(key, "Hidden") == 0) {
			raw.hidden = is_true(value);
		} else if (strcmp(group, "Settings") == 0 && strcmp(key, "AutoConnect") == 0) {
			raw.by_hand = strcasecmp(value, "false") == 0;
		} else if (strcmp(group, "Security") != 0) {
			continue;
		} else if (strcmp(key, "Passphrase") == 0) {
			keep(import, &raw.psk, value);
		} else if (strcmp(key, "PreSharedKey") == 0 && !raw.psk) {
			keep(import, &raw.psk, value);
		} else if (strcmp(key, "EAP-Method") == 0) {
			keep(import, &raw.eap, value);
		} else if (strcmp(key, "EAP-PEAP-CACert") == 0 || strcmp(key, "EAP-TTLS-CACert") == 0) {
			keep(import, &raw.ca_cert, value);
		} else if (strcmp(key, "EAP-Identity") == 0) {
			/* The outer one, which is the inner's where nothing else is said. */
			keep(import, &raw.anonymous_identity, value);
		} else if (strcmp(key, "EAP-PEAP-Phase2-Method") == 0) {
			inner_method(import, &raw, "auth", value);
		} else if (strcmp(key, "EAP-TTLS-Phase2-Method") == 0) {
			const char *tunneled = strstr(value, "Tunneled-");

			inner_method(import, &raw, tunneled ? "auth" : "autheap", tunneled ? tunneled + 9 : value);
		} else if (strstr(key, "Phase2-Identity")) {
			keep(import, &raw.identity, value);
		} else if (strstr(key, "Phase2-Password") || strcmp(key, "EAP-Password") == 0) {
			keep(import, &raw.password, value);
		}
	}
	if (!raw.identity && raw.anonymous_identity) {
		raw.identity = raw.anonymous_identity;
		raw.anonymous_identity = NULL;
	}
	settle(import, &raw);
	raw_free(&raw);
}

/* ------------------------------------------------------------------------ *
 * wpa_supplicant's configuration
 * ------------------------------------------------------------------------ */

static int hex_digit(int one)
{
	return one >= '0' && one <= '9' ? one - '0'
	    : isxdigit(one) ? tolower(one) - 'a' + 10 : -1;
}

/*
 * A value as text, where it stands: `"text"`, `P"te\x78t"` or bare. The length goes to
 * LENGTH, since an SSID may have a NUL, and QUOTED says which it was: an unquoted `psk`
 * is a key and an unquoted `ssid` hex.
 */
static char *wpa_value(char *value, size_t *length, int *quoted)
{
	char *end;
	char *to;
	char *at;

	*quoted = 0;
	if (value[0] == '"' || (value[0] == 'P' && value[1] == '"')) {
		int escaped = value[0] == 'P';

		value += escaped ? 2 : 1;
		end = strrchr(value, '"');
		if (!end) {
			*length = strlen(value);
			return value;
		}
		*end = '\0';
		*quoted = 1;
		*length = (size_t)(end - value);
		if (!escaped) {
			return value;
		}
		for (at = to = value; at < end; at++) {
			if (*at != '\\' || at + 1 >= end) {
				*to++ = *at;
				continue;
			}
			at++;
			if (*at == 'x' && at + 2 < end + 1 && hex_digit(at[1]) >= 0 && hex_digit(at[2]) >= 0) {
				*to++ = (char)(hex_digit(at[1]) * 16 + hex_digit(at[2]));
				at += 2;
			} else {
				*to++ = *at == 'n' ? '\n' : *at == 'r' ? '\r' : *at == 't' ? '\t'
				    : *at == 'e' ? '\033' : *at;
			}
		}
		*to = '\0';
		*length = (size_t)(to - value);
		return value;
	}
	value[strcspn(value, "#")] = '\0';
	*length = strlen(value);
	while (*length > 0 && isspace((unsigned char)value[*length - 1u])) {
		value[--*length] = '\0';
	}
	return value;
}

static void one_wpa_supplicant(import_t *import, char *text)
{
	raw_t raw;
	char *rest = text;
	char *line;
	int   inside = 0;

	memset(&raw, 0, sizeof(raw));
	while ((line = strsep(&rest, "\n")) != NULL) {
		char  *equals;
		char  *value;
		size_t length;
		int    quoted;

		line += strspn(line, " \t\r");
		if (line[0] == '#' || line[0] == '\0') {
			continue;
		}
		if (!inside) {
			if (strncmp(line, "network={", 9u) == 0) {
				inside = 1;
				raw.from = FROM_WPA_SUPPLICANT;
			}
			continue;
		}
		if (line[0] == '}') {
			settle(import, &raw);
			raw_free(&raw);
			inside = 0;
			continue;
		}
		equals = strchr(line, '=');
		if (!equals) {
			continue;
		}
		*equals = '\0';
		value = wpa_value(equals + 1 + strspn(equals + 1, " \t"), &length, &quoted);
		if (strcmp(line, "ssid") == 0) {
			if (quoted) {
				ssid_from_text(&raw.ssid, value, length);
			} else {
				size_t at;

				for (at = 0; at < length; at++) {
					value[at] = (char)tolower((unsigned char)value[at]);
				}
				(void)ncfg_ssid_parse_hex(value, length, &raw.ssid, NULL, 0);
			}
		} else if (strcmp(line, "psk") == 0 || strcmp(line, "sae_password") == 0) {
			keep(import, &raw.psk, value);
		} else if (strcmp(line, "key_mgmt") == 0) {
			keep(import, &raw.key_mgmt, value);
		} else if (strcmp(line, "scan_ssid") == 0) {
			raw.hidden = is_true(value);
		} else if (strcmp(line, "disabled") == 0) {
			raw.by_hand = is_true(value);
		} else if (strcmp(line, "mode") == 0) {
			raw.access_point = strcmp(value, "0") != 0;
		} else if (strncmp(line, "wep_key", 7u) == 0) {
			raw.wep = 1;
		} else if (strcmp(line, "eap") == 0) {
			value[strcspn(value, " ")] = '\0';
			keep(import, &raw.eap, value);
		} else if (strcmp(line, "identity") == 0) {
			keep(import, &raw.identity, value);
		} else if (strcmp(line, "anonymous_identity") == 0) {
			keep(import, &raw.anonymous_identity, value);
		} else if (strcmp(line, "password") == 0) {
			/* `hash:` is the password's MD4, which is no password. */
			keep(import, &raw.password, quoted ? value : "");
		} else if (strcmp(line, "phase2") == 0) {
			keep(import, &raw.phase2, value);
		} else if (strcmp(line, "ca_cert") == 0) {
			keep(import, &raw.ca_cert, value);
		}
	}
	raw_free(&raw);
}

/* ------------------------------------------------------------------------ *
 * /etc/network/interfaces
 * ------------------------------------------------------------------------ */

/* The rest of an option's line, without the quotes some write round it. */
static char *interfaces_value(char *value)
{
	size_t length;

	value += strspn(value, " \t");
	length = strlen(value);
	while (length > 0 && isspace((unsigned char)value[length - 1u])) {
		value[--length] = '\0';
	}
	if (length >= 2u && value[0] == '"' && value[length - 1u] == '"') {
		value[length - 1u] = '\0';
		value++;
	}
	return value;
}

static void one_interfaces(import_t *import, char *text)
{
	static const char *const starts[] = { "iface", "auto", "mapping", "source",
		"source-directory", "no-auto-down", "no-scripts", "rename", "template" };
	raw_t raw;
	char *rest = text;
	char *line;

	memset(&raw, 0, sizeof(raw));
	raw.from = FROM_INTERFACES;
	while ((line = strsep(&rest, "\n")) != NULL) {
		char *value;

		line += strspn(line, " \t");
		value = line + strcspn(line, " \t");
		if (*value) {
			*value++ = '\0';
		}
		if (known_word(line, starts, sizeof(starts) / sizeof(starts[0])) ||
		    strncmp(line, "allow-", 6u) == 0) {
			settle(import, &raw);
			raw_free(&raw);
			raw.from = FROM_INTERFACES;
			continue;
		}
		value = interfaces_value(value);
		if (strcmp(line, "wpa-ssid") == 0) {
			ssid_from_text(&raw.ssid, value, strlen(value));
		} else if (strcmp(line, "wpa-psk") == 0) {
			keep(import, &raw.psk, value);
		} else if (strcmp(line, "wpa-key-mgmt") == 0) {
			keep(import, &raw.key_mgmt, value);
		} else if (strcmp(line, "wpa-scan-ssid") == 0) {
			raw.hidden = is_true(value);
		} else if (strcmp(line, "wpa-eap") == 0) {
			keep(import, &raw.eap, value);
		} else if (strcmp(line, "wpa-identity") == 0) {
			keep(import, &raw.identity, value);
		} else if (strcmp(line, "wpa-anonymous-identity") == 0) {
			keep(import, &raw.anonymous_identity, value);
		} else if (strcmp(line, "wpa-password") == 0) {
			keep(import, &raw.password, value);
		} else if (strcmp(line, "wpa-phase2") == 0) {
			keep(import, &raw.phase2, value);
		} else if (strcmp(line, "wpa-ca-cert") == 0) {
			keep(import, &raw.ca_cert, value);
		}
	}
	settle(import, &raw);
	raw_free(&raw);
}

/* ------------------------------------------------------------------------ *
 * The places
 * ------------------------------------------------------------------------ */

typedef enum { AS_NETWORK_MANAGER, AS_IWD, AS_WPA_SUPPLICANT, AS_INTERFACES } format_t;

static void one_file(import_t *import, const char *path, const char *name, format_t format)
{
	size_t size = 0;
	char  *text = slurp(import, path, &size);

	if (!text) {
		return;
	}
	if (format == AS_NETWORK_MANAGER) {
		one_network_manager(import, text);
	} else if (format == AS_IWD) {
		one_iwd(import, name, text);
	} else if (format == AS_WPA_SUPPLICANT) {
		one_wpa_supplicant(import, text);
	} else {
		one_interfaces(import, text);
	}
	/* By its size: the readers cut it into lines. */
	explicit_bzero(text, size);
	free(text);
}

static int by_name(const void *one, const void *other)
{
	return strcmp(*(char *const *)one, *(char *const *)other);
}

static int is_of(const char *name, format_t format)
{
	const char *dot = strrchr(name, '.');

	if (name[0] == '.' || name[strlen(name) - 1u] == '~') {
		return 0;
	}
	switch (format) {
	case AS_IWD:
		return dot && dot != name && (strcmp(dot, ".psk") == 0 || strcmp(dot, ".open") == 0 ||
		    strcmp(dot, ".8021x") == 0);
	case AS_WPA_SUPPLICANT:
		return dot && strcmp(dot, ".conf") == 0;
	/* Older NetworkManagers wrote no suffix at all. */
	case AS_NETWORK_MANAGER:
	case AS_INTERFACES:
	default:
		return 1;
	}
}

/* Each file of a directory, by name, so that two runs say the same. */
static void every_file(import_t *import, const char *directory, format_t format)
{
	DIR           *open_directory = opendir(directory);
	struct dirent *entry;
	char         **names = NULL;
	size_t         count = 0;
	size_t         capacity = 0;
	size_t         at;

	if (!open_directory) {
		import->unreadable += errno != ENOENT && errno != ENOTDIR;
		return;
	}
	while ((entry = readdir(open_directory)) != NULL) {
		if (is_of(entry->d_name, format) &&
		    !ncfg_host_strings_add(&names, &count, &capacity, entry->d_name)) {
			import->no_memory = 1;
		}
	}
	(void)closedir(open_directory);
	if (count > 1u) {
		qsort(names, count, sizeof(*names), by_name);
	}
	for (at = 0; at < count; at++) {
		char *path = ncfg_host_join(directory, names[at], NULL, 0);

		if (path) {
			one_file(import, path, names[at], format);
		}
		import->no_memory = import->no_memory || !path;
		free(path);
		free(names[at]);
	}
	free(names);
}

int ncfg_wifi_import_read(const char *root, const ncfg_document_t *desired, ncfg_wifi_import_t *out,
    size_t *unreadable, char *err, size_t err_size)
{
	static const struct {
		const char *path;
		int         directory;
		format_t    format;
	} places[] = {
		{ "/etc/NetworkManager/system-connections", 1, AS_NETWORK_MANAGER },
		{ "/var/lib/iwd", 1, AS_IWD },
		{ "/etc/wpa_supplicant.conf", 0, AS_WPA_SUPPLICANT },
		{ "/etc/wpa_supplicant", 1, AS_WPA_SUPPLICANT },
		{ "/etc/network/interfaces", 0, AS_INTERFACES },
		{ "/etc/network/interfaces.d", 1, AS_INTERFACES },
	};
	import_t import = { desired, out, 0, 0 };
	size_t   at;

	memset(out, 0, sizeof(*out));
	for (at = 0; at < sizeof(places) / sizeof(places[0]); at++) {
		char path[4096];

		if (snprintf(path, sizeof(path), "%s%s", root ? root : "", places[at].path) >=
		    (int)sizeof(path)) {
			continue;
		}
		if (places[at].directory) {
			every_file(&import, path, places[at].format);
		} else {
			one_file(&import, path, "", places[at].format);
		}
	}
	if (unreadable) {
		*unreadable = import.unreadable;
	}
	if (import.no_memory) {
		ncfg_wifi_import_free(out);
		ncfg_error_set(err, err_size, "out of memory reading the networks other programs saved");
		return 0;
	}
	return 1;
}

void ncfg_wifi_import_free(ncfg_wifi_import_t *import)
{
	size_t at;

	for (at = 0; at < import->count; at++) {
		found_free(&import->items[at]);
	}
	free(import->items);
	memset(import, 0, sizeof(*import));
}

/* ------------------------------------------------------------------------ *
 * Taking them
 * ------------------------------------------------------------------------ */

const char *ncfg_wifi_found_word(int state)
{
	return state == NCFG_WIFI_FOUND_NEW ? "new" : state == NCFG_WIFI_FOUND_HERE ? "here"
	    : state == NCFG_WIFI_FOUND_LEFT ? "left" : state == NCFG_WIFI_FOUND_TAKEN ? "taken"
	    : "refused";
}

const char *ncfg_wifi_found_security(const ncfg_wifi_found_t *found)
{
	return found->security == NCFG_WIFI_SECURITY_OPEN ? "open"
	    : found->security == NCFG_WIFI_SECURITY_OWE ? "owe"
	    : found->security == NCFG_WIFI_SECURITY_EAP ? "eap" : "psk";
}

int ncfg_wifi_import_encode(const ncfg_wifi_import_t *import, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_json_writer_t writer;
	size_t             at;

	ncfg_json_write_init(&writer, out);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_member_string(&writer, "response", "wifi_import");
	ncfg_json_write_key(&writer, "networks");
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < import->count; at++) {
		const ncfg_wifi_found_t *found = &import->items[at];

		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_string(&writer, "name", found->id);
		ncfg_json_write_member_string(&writer, "from", found->from);
		ncfg_json_write_member_string(&writer, "security", ncfg_wifi_found_security(found));
		ncfg_json_write_member_string(&writer, "state", ncfg_wifi_found_word(found->state));
		if (found->why) {
			ncfg_json_write_member_string(&writer, "why", found->why);
		}
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_object_end(&writer);
	if (!ncfg_json_write_done(&writer)) {
		ncfg_error_set(err, err_size, "the networks other programs saved do not fit in an answer");
		return 0;
	}
	return 1;
}

static int is_named(const char *id, const char *const *names, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (strcmp(names[at], id) == 0) {
			return 1;
		}
	}
	return count == 0u;
}

/* Each name is one that can be taken. */
static int names_are_there(const ncfg_wifi_import_t *import, const char *const *names, size_t count,
    char *err, size_t err_size)
{
	size_t at;
	size_t of;

	for (at = 0; at < count; at++) {
		const ncfg_wifi_found_t *found = NULL;

		for (of = 0; of < import->count; of++) {
			found = strcmp(import->items[of].id, names[at]) == 0 ? &import->items[of] : found;
		}
		if (!found) {
			ncfg_error_set(err, err_size, "no other program has a network `%s` saved here: `ncfg wifi "
			    "import` lists those there are", names[at]);
			return 0;
		}
		if (found->state == NCFG_WIFI_FOUND_LEFT) {
			ncfg_error_set(err, err_size, "`%s` is not taken: %s", names[at], found->why);
			return 0;
		}
	}
	return 1;
}

int ncfg_wifi_import_take(ncfg_wifi_import_t *import, const char *config_dir, const char *factory_dir,
    const char *const *names, size_t count, char *err, size_t err_size)
{
	size_t at;

	if (!names_are_there(import, names, count, err, err_size)) {
		return 0;
	}
	for (at = 0; at < import->count; at++) {
		ncfg_wifi_found_t  *found = &import->items[at];
		ncfg_wifi_profile_t profile;
		char                said[NCFG_ERROR_MAX] = "";

		if (found->state != NCFG_WIFI_FOUND_NEW || !is_named(found->id, names, count)) {
			continue;
		}
		memset(&profile, 0, sizeof(profile));
		profile.id = found->id;
		profile.ssid = found->ssid;
		profile.hidden = found->hidden;
		profile.by_hand = found->by_hand;
		profile.security = found->security;
		profile.proto = found->proto;
		profile.method = found->method;
		profile.identity = found->identity;
		profile.anonymous_identity = found->anonymous_identity;
		profile.phase2 = found->phase2;
		profile.ca_cert = found->ca_cert;
		if (ncfg_wifi_profile_install(config_dir, factory_dir, &profile, found->credential,
		        found->credential ? strlen(found->credential) : 0u, NULL, NULL, said, sizeof(said))) {
			found->state = NCFG_WIFI_FOUND_TAKEN;
			continue;
		}
		found->state = NCFG_WIFI_FOUND_REFUSED;
		free(found->why);
		found->why = strdup(said);
	}
	return 1;
}
