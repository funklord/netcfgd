/*
 * enterprise.c -- an 802.1X network for netcfgd's own station (10.1105): which ones it
 * can hold, its settings as the station's file carries them, and at the join the TLS
 * tunnel they make (`ncfg/eap_tls.h`).
 *
 * WHAT THE FILE IS TOLD
 *   The method, the identities, the server name, and **where** the password, the CA,
 *   and the client's certificate and key are: a path the station opens, or a secret's
 *   provider and name. Never their content, as the SAE passphrase is never in it
 *   (10.1099's 3b): the station reads them at the join through the resolver the daemon
 *   has, and wipes them once the tunnel has its copy.
 */
#include "station_internal.h"

#include "../backend_internal.h"

#include "ncfg/base.h"
#include "ncfg/eap_tls.h"
#include "ncfg/log.h"
#include "ncfg/sha256.h"

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* A certificate, its chain or a key, as read: a long chain fits with room. */
#define SOURCE_MAX 65536u
/* Every `eap` line of one network, each value in hex at most twice its field. */
#define LINES_MAX 6144u

static void hex_of(const char *text, char *out)
{
	static const char digits[] = "0123456789abcdef";
	size_t            at;

	for (at = 0; text[at]; at++) {
		out[2u * at] = digits[(uint8_t)text[at] >> 4];
		out[2u * at + 1u] = digits[(uint8_t)text[at] & 15u];
	}
	out[2u * at] = '\0';
}

static int nibble(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* Text from HEX into OUT of SIZE, NUL-terminated; 0 for anything that is not, or does not fit,
 * or would carry a NUL. */
static int text_of(const char *hex, char *out, size_t size)
{
	const size_t length = strlen(hex);
	size_t       at;

	if (length % 2u != 0u || length / 2u >= size) {
		return 0;
	}
	for (at = 0; at < length / 2u; at++) {
		const int high = nibble(hex[2u * at]);
		const int low = nibble(hex[2u * at + 1u]);

		if (high < 0 || low < 0 || (high == 0 && low == 0)) {
			return 0;
		}
		out[at] = (char)(high * 16 + low);
	}
	out[length / 2u] = '\0';
	return 1;
}

static const char *method_word(uint8_t method)
{
	return method == NCFG_EAP_TYPE_TLS ? "tls" : method == NCFG_EAP_TYPE_TTLS ? "ttls" : "peap";
}

/* ---- which networks: the daemon's half ------------------------------------ */

/* A secret's reference the station can read itself: any provider but the estate's,
 * which needs a node. */
static int readable_ref(const ncfg_secret_ref_t *reference, const char *what, char *why, size_t why_size)
{
	if (!reference || !reference->name || !reference->name[0]) {
		ncfg_error_set(why, why_size, "names no %s", what);
		return 0;
	}
	if (reference->provider == NCFG_SECRET_PROVIDER_ESTATE) {
		ncfg_error_set(why, why_size, "keeps its %s as an estate's secret, which needs a node to read, and "
		    "netcfgd's station serves none; wpa_supplicant is given it by the daemon", what);
		return 0;
	}
	if (strlen(reference->name) >= NCFG_STATION_SECRET_NAME_MAX) {
		ncfg_error_set(why, why_size, "names its %s by a name longer than %u characters", what,
		    NCFG_STATION_SECRET_NAME_MAX - 1u);
		return 0;
	}
	return 1;
}

static int readable_source(const ncfg_cert_source_t *source, const char *what, char *why, size_t why_size)
{
	if (!source->has) {
		ncfg_error_set(why, why_size, "names no %s", what);
		return 0;
	}
	if (source->kind == NCFG_CERT_SOURCE_STORED) {
		return readable_ref(&source->stored, what, why, why_size);
	}
	if (!source->path || source->path[0] != '/' || strlen(source->path) >= NCFG_STATION_PATH_MAX) {
		ncfg_error_set(why, why_size, "names its %s by no absolute path of fewer than %u characters", what,
		    NCFG_STATION_PATH_MAX);
		return 0;
	}
	return 1;
}

/* Whether PHASE2 is what METHOD implies, or nothing: `PAP` or `auth=PAP` inside TTLS,
 * `MSCHAPV2` or `auth=MSCHAPV2` inside PEAP, nothing inside EAP-TLS. */
static int phase2_implied(int method, const char *phase2)
{
	const char *word = phase2;

	if (!phase2 || !phase2[0]) {
		return 1;
	}
	if (strncasecmp(word, "auth=", 5) == 0) {
		word += 5;
	}
	return (method == NCFG_EAP_METHOD_TTLS && strcasecmp(word, "PAP") == 0) ||
	    (method == NCFG_EAP_METHOD_PEAP && strcasecmp(word, "MSCHAPV2") == 0);
}

int ncfg_station_eap_fits(const ncfg_eap_config_t *eap, char *why, size_t why_size)
{
	const char *identity = eap ? eap->identity : NULL;

	if (!eap) {
		ncfg_error_set(why, why_size, "has no EAP settings");
		return 0;
	}
	if (eap->method == NCFG_EAP_METHOD_PWD) {
		ncfg_error_set(why, why_size, "is joined by EAP-PWD, which netcfgd's station does not do; "
		    "wpa_supplicant does it");
		return 0;
	}
	if (eap->method != NCFG_EAP_METHOD_PEAP && eap->method != NCFG_EAP_METHOD_TTLS &&
	    eap->method != NCFG_EAP_METHOD_TLS) {
		ncfg_error_set(why, why_size, "is joined by an EAP method netcfgd's station does not know");
		return 0;
	}
	if (!phase2_implied(eap->method, eap->phase2)) {
		ncfg_error_set(why, why_size, "asks for phase2 `%s` inside %s, where netcfgd's station does only %s; "
		    "wpa_supplicant does it", eap->phase2, eap->method == NCFG_EAP_METHOD_TTLS ? "TTLS"
		    : eap->method == NCFG_EAP_METHOD_PEAP ? "PEAP" : "EAP-TLS",
		    eap->method == NCFG_EAP_METHOD_TTLS ? "PAP" : eap->method == NCFG_EAP_METHOD_PEAP ? "MSCHAPv2"
		                                                                                      : "no inner method");
		return 0;
	}
	if (!identity || !identity[0] || strlen(identity) > NCFG_EAP_IDENTITY_MAX ||
	    (eap->anonymous_identity && strlen(eap->anonymous_identity) > NCFG_EAP_IDENTITY_MAX)) {
		ncfg_error_set(why, why_size, "has no identity, or one longer than EAP's %u bytes",
		    NCFG_EAP_IDENTITY_MAX);
		return 0;
	}
	if (eap->domain_suffix_match && strlen(eap->domain_suffix_match) >= NCFG_STATION_EAP_TEXT_MAX) {
		ncfg_error_set(why, why_size, "names its server by more than %u characters",
		    NCFG_STATION_EAP_TEXT_MAX - 1u);
		return 0;
	}
	/* **No server believed unchecked** (`eap_tls.h`): where nothing is pinned, the tunnel's
	 * other end could be anybody's, and the password would be theirs. */
	if (!eap->ca_cert.has) {
		ncfg_error_set(why, why_size, "names no CA certificate, and netcfgd's station checks every "
		    "server against one; wpa_supplicant joins it unchecked");
		return 0;
	}
	if (!readable_source(&eap->ca_cert, "CA certificate", why, why_size)) {
		return 0;
	}
	if (eap->method == NCFG_EAP_METHOD_TLS) {
		return readable_source(&eap->client_cert, "client certificate", why, why_size) &&
		    readable_source(&eap->private_key, "private key", why, why_size);
	}
	return readable_ref(eap->password, "password", why, why_size);
}

static void source_of(const ncfg_cert_source_t *source, ncfg_station_source_t *out)
{
	memset(out, 0, sizeof(*out));
	if (!source->has) {
		return;
	}
	out->has = 1;
	if (source->kind == NCFG_CERT_SOURCE_STORED) {
		out->stored = 1;
		out->provider = source->stored.provider;
		(void)snprintf(out->where, sizeof(out->where), "%s", source->stored.name);
	} else {
		(void)snprintf(out->where, sizeof(out->where), "%s", source->path);
	}
}

int ncfg_station_eap_settings(const ncfg_eap_config_t *eap, ncfg_station_eap_t *out, char *why,
    size_t why_size)
{
	memset(out, 0, sizeof(*out));
	if (!ncfg_station_eap_fits(eap, why, why_size)) {
		return 0;
	}
	out->method = eap->method == NCFG_EAP_METHOD_TLS ? NCFG_EAP_TYPE_TLS
	            : eap->method == NCFG_EAP_METHOD_TTLS ? NCFG_EAP_TYPE_TTLS
	                                                  : NCFG_EAP_TYPE_PEAP;
	(void)snprintf(out->identity, sizeof(out->identity), "%s", eap->identity);
	if (eap->anonymous_identity) {
		(void)snprintf(out->anonymous_identity, sizeof(out->anonymous_identity), "%s", eap->anonymous_identity);
	}
	if (eap->method != NCFG_EAP_METHOD_TLS) {
		out->password_provider = eap->password->provider;
		(void)snprintf(out->password_name, sizeof(out->password_name), "%s", eap->password->name);
	}
	if (eap->domain_suffix_match) {
		(void)snprintf(out->domain_suffix_match, sizeof(out->domain_suffix_match), "%s",
		    eap->domain_suffix_match);
	}
	source_of(&eap->ca_cert, &out->ca);
	if (eap->method == NCFG_EAP_METHOD_TLS) {
		source_of(&eap->client_cert, &out->client_cert);
		source_of(&eap->private_key, &out->private_key);
	}
	return 1;
}

/* ---- the station's file --------------------------------------------------- */

/* One line, `eap WORDS\n`, onto TEXT at *USED; 0 where it does not fit. */
static int line(char *text, size_t cap, size_t *used, const char *format, ...)
{
	va_list args;
	int     length;

	va_start(args, format);
	length = vsnprintf(text + *used, cap - *used, format, args);
	va_end(args);
	if (length < 0 || (size_t)length >= cap - *used) {
		return 0;
	}
	*used += (size_t)length;
	return 1;
}

static int source_line(char *text, size_t cap, size_t *used, const char *word,
    const ncfg_station_source_t *source)
{
	char hex[2u * NCFG_STATION_PATH_MAX + 1u];

	if (!source->has) {
		return 1;
	}
	hex_of(source->where, hex);
	return source->stored ? line(text, cap, used, "eap %s stored %d %s\n", word, source->provider, hex)
	                      : line(text, cap, used, "eap %s path %s\n", word, hex);
}

size_t ncfg_station_eap_lines(const ncfg_station_eap_t *eap, char *text, size_t cap)
{
	char   hex[2u * NCFG_STATION_EAP_TEXT_MAX + 1u];
	size_t used = 0;
	int    ok;

	if (!text || cap == 0u) {
		return 0;
	}
	text[0] = '\0';
	ok = line(text, cap, &used, "eap method %s\n", method_word(eap->method));
	hex_of(eap->identity, hex);
	ok = ok && line(text, cap, &used, "eap identity %s\n", hex);
	if (eap->anonymous_identity[0]) {
		hex_of(eap->anonymous_identity, hex);
		ok = ok && line(text, cap, &used, "eap anonymous %s\n", hex);
	}
	if (eap->password_name[0]) {
		hex_of(eap->password_name, hex);
		ok = ok && line(text, cap, &used, "eap password %d %s\n", eap->password_provider, hex);
	}
	if (eap->domain_suffix_match[0]) {
		hex_of(eap->domain_suffix_match, hex);
		ok = ok && line(text, cap, &used, "eap domain %s\n", hex);
	}
	ok = ok && source_line(text, cap, &used, "ca", &eap->ca) &&
	    source_line(text, cap, &used, "cert", &eap->client_cert) &&
	    source_line(text, cap, &used, "key", &eap->private_key);
	return ok ? used : 0u;
}

/* A provider's number: digits, and nothing else. */
static int provider_of(const char *word, int *out)
{
	if (!word || !word[0] || strspn(word, "0123456789") != strlen(word) || strlen(word) > 3u) {
		return 0;
	}
	*out = atoi(word);
	return 1;
}

static int source_read(char *words, ncfg_station_source_t *out)
{
	char *rest = strchr(words, ' ');
	char *name;

	if (!rest || out->has) {
		return 0;
	}
	*rest++ = '\0';
	memset(out, 0, sizeof(*out));
	if (strcmp(words, "path") == 0) {
		out->has = text_of(rest, out->where, sizeof(out->where)) && out->where[0] == '/';
		return out->has;
	}
	name = strchr(rest, ' ');
	if (strcmp(words, "stored") != 0 || !name) {
		return 0;
	}
	*name++ = '\0';
	out->stored = 1;
	out->has = provider_of(rest, &out->provider) && text_of(name, out->where, NCFG_STATION_SECRET_NAME_MAX) &&
	    out->where[0];
	return out->has;
}

int ncfg_station_eap_line(ncfg_station_eap_t *eap, char *words)
{
	char *value = strchr(words, ' ');

	if (!value) {
		return 0;
	}
	*value++ = '\0';
	if (strcmp(words, "method") == 0) {
		eap->method = strcmp(value, "tls") == 0 ? NCFG_EAP_TYPE_TLS : strcmp(value, "ttls") == 0 ? NCFG_EAP_TYPE_TTLS
		            : strcmp(value, "peap") == 0 ? NCFG_EAP_TYPE_PEAP : 0u;
		return eap->method != 0u;
	}
	if (strcmp(words, "identity") == 0) {
		return text_of(value, eap->identity, sizeof(eap->identity)) && eap->identity[0];
	}
	if (strcmp(words, "anonymous") == 0) {
		return text_of(value, eap->anonymous_identity, sizeof(eap->anonymous_identity));
	}
	if (strcmp(words, "domain") == 0) {
		return text_of(value, eap->domain_suffix_match, sizeof(eap->domain_suffix_match));
	}
	if (strcmp(words, "password") == 0) {
		char *name = strchr(value, ' ');

		if (!name) {
			return 0;
		}
		*name++ = '\0';
		return provider_of(value, &eap->password_provider) &&
		    text_of(name, eap->password_name, sizeof(eap->password_name)) && eap->password_name[0];
	}
	if (strcmp(words, "ca") == 0) {
		return source_read(value, &eap->ca);
	}
	if (strcmp(words, "cert") == 0) {
		return source_read(value, &eap->client_cert);
	}
	if (strcmp(words, "key") == 0) {
		return source_read(value, &eap->private_key);
	}
	return 0;
}

int ncfg_station_eap_complete(const ncfg_station_eap_t *eap)
{
	return eap->method != 0u && eap->identity[0] && eap->ca.has &&
	    (eap->method == NCFG_EAP_TYPE_TLS ? eap->client_cert.has && eap->private_key.has : eap->password_name[0] != 0);
}

/* ---- the digest ----------------------------------------------------------- */

int ncfg_station_digest(const ncfg_wifi_network_t *network, const ncfg_secret_resolver_t *secrets,
    char out[NCFG_STATION_DIGEST_HEX], char *why, size_t why_size)
{
	ncfg_station_eap_t eap;
	ncfg_secret_t     *secret;
	char               text[LINES_MAX + 1024u];
	size_t             used;

	if (network->security.kind == NCFG_SECURITY_OWE) {
		ncfg_sha256_hex("", 0u, out);
		return 1;
	}
	if (!secrets) {
		ncfg_error_set(why, why_size, "needs a secret, and there is no way to read one");
		return 0;
	}
	if (network->security.kind == NCFG_SECURITY_PSK) {
		secret = ncfg_secret_resolve(secrets, &network->security.psk.passphrase, NULL, why, why_size);
		if (!secret) {
			return 0;
		}
		ncfg_sha256_hex(ncfg_secret_expose(secret), strlen(ncfg_secret_expose(secret)), out);
		ncfg_secret_free(secret);
		return 1;
	}
	if (network->security.kind != NCFG_SECURITY_EAP ||
	    !ncfg_station_eap_settings(&network->security.eap, &eap, why, why_size)) {
		if (network->security.kind != NCFG_SECURITY_EAP) {
			ncfg_error_set(why, why_size, "is no network netcfgd's station holds");
		}
		return 0;
	}
	/* Its settings as the file has them, and the password as the store has it now: a
	 * changed one is a station started again, as a changed passphrase is. */
	used = ncfg_station_eap_lines(&eap, text, LINES_MAX);
	if (used == 0u) {
		ncfg_error_set(why, why_size, "has EAP settings too long for netcfgd's station");
		return 0;
	}
	if (network->security.eap.method != NCFG_EAP_METHOD_TLS) {
		const char *value;

		secret = ncfg_secret_resolve(secrets, network->security.eap.password, NULL, why, why_size);
		if (!secret) {
			explicit_bzero(text, sizeof(text));
			return 0;
		}
		value = ncfg_secret_expose(secret);
		if (strlen(value) >= sizeof(text) - used) {
			ncfg_secret_free(secret);
			ncfg_error_set(why, why_size, "has a password longer than netcfgd's station takes");
			explicit_bzero(text, sizeof(text));
			return 0;
		}
		memcpy(text + used, value, strlen(value));
		used += strlen(value);
		ncfg_secret_free(secret);
	}
	ncfg_sha256_hex(text, used, out);
	explicit_bzero(text, sizeof(text));
	return 1;
}

/* ---- at the join: the station's half -------------------------------------- */

/* What SOURCE names, read: a file of the station's, or a secret. Malloc'd, NUL after LENGTH,
 * which Mbed TLS asks of PEM. NULL with WHY. */
static uint8_t *source_bytes(const ncfg_station_t *station, const ncfg_station_source_t *source, const char *what,
    size_t *length, char *why, size_t why_size)
{
	*length = 0;
	if (!source->has) {
		return NULL;
	}
	if (!source->stored) {
		char *bytes = ncfg_backend_read_file(source->where, length, SOURCE_MAX);

		if (!bytes) {
			ncfg_error_set(why, why_size, "its %s, %s, cannot be read: %s", what, source->where, strerror(errno));
			return NULL;
		}
		if (*length >= SOURCE_MAX || *length == 0u) {
			ncfg_error_set(why, why_size, "its %s, %s, is %s", what, source->where,
			    *length ? "longer than any certificate" : "empty");
			explicit_bzero(bytes, *length);
			free(bytes);
			return NULL;
		}
		return (uint8_t *)bytes;
	}
	{
		ncfg_secret_ref_t reference;
		ncfg_secret_t    *secret;
		char              said[NCFG_ERROR_MAX] = "";
		char             *bytes;

		reference.provider = source->provider;
		reference.name = (char *)(uintptr_t)source->where;
		secret = station->secrets ? ncfg_secret_resolve(station->secrets, &reference, NULL, said, sizeof(said))
		                          : NULL;
		if (!secret) {
			ncfg_error_set(why, why_size, "its %s, the secret `%s`, cannot be read: %s", what, source->where,
			    said[0] ? said : "the station was told no place for it");
			return NULL;
		}
		*length = strlen(ncfg_secret_expose(secret));
		bytes = malloc(*length + 1u);
		if (bytes) {
			memcpy(bytes, ncfg_secret_expose(secret), *length + 1u);
		} else {
			ncfg_error_set(why, why_size, "no memory for its %s", what);
		}
		ncfg_secret_free(secret);
		return (uint8_t *)bytes;
	}
}

static void forget(uint8_t *bytes, size_t length)
{
	if (bytes) {
		explicit_bzero(bytes, length);
		free(bytes);
	}
}

ncfg_eap_tls_t *ncfg_station_eap_open(const ncfg_station_t *station, char *why, size_t why_size)
{
	const ncfg_station_eap_t *eap = &station->eap;
	ncfg_eap_tls_settings_t   settings;
	ncfg_eap_tls_t           *tls = NULL;
	ncfg_secret_t            *password = NULL;
	uint8_t                  *ca;
	uint8_t                  *cert = NULL;
	uint8_t                  *key = NULL;
	size_t                    ca_length = 0;
	size_t                    cert_length = 0;
	size_t                    key_length = 0;

	memset(&settings, 0, sizeof(settings));
	ca = source_bytes(station, &eap->ca, "CA certificate", &ca_length, why, why_size);
	if (!ca) {
		return NULL;
	}
	if (eap->method == NCFG_EAP_TYPE_TLS) {
		cert = source_bytes(station, &eap->client_cert, "client certificate", &cert_length, why, why_size);
		key = cert ? source_bytes(station, &eap->private_key, "private key", &key_length, why, why_size) : NULL;
		if (!key) {
			forget(ca, ca_length);
			forget(cert, cert_length);
			return NULL;
		}
	} else {
		/* The password read now, from where the daemon keeps it, and wiped as soon as the
		 * tunnel has its copy (10.1099's 3b, as the SAE passphrase). */
		ncfg_secret_ref_t reference;
		char              said[NCFG_ERROR_MAX] = "";

		reference.provider = eap->password_provider;
		reference.name = (char *)(uintptr_t)eap->password_name;
		password = station->secrets && eap->password_name[0]
		               ? ncfg_secret_resolve(station->secrets, &reference, NULL, said, sizeof(said))
		               : NULL;
		if (!password) {
			ncfg_error_set(why, why_size, "its password cannot be read: %s",
			    said[0] ? said : "the station was told no place for it");
			forget(ca, ca_length);
			return NULL;
		}
	}
	settings.method = eap->method;
	settings.ca = ca;
	settings.ca_length = ca_length;
	settings.server_name = eap->domain_suffix_match[0] ? eap->domain_suffix_match : NULL;
	settings.client_cert = cert;
	settings.client_cert_length = cert_length;
	settings.private_key = key;
	settings.private_key_length = key_length;
	settings.identity = eap->identity;
	settings.password = password ? ncfg_secret_expose(password) : NULL;
	settings.password_length = password ? strlen(ncfg_secret_expose(password)) : 0u;
	tls = ncfg_eap_tls_new(&settings, why, why_size);
	explicit_bzero(&settings, sizeof(settings));
	ncfg_secret_free(password);
	forget(ca, ca_length);
	forget(cert, cert_length);
	forget(key, key_length);
	if (tls) {
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: the %s tunnel made, the server to be checked against "
		    "%s%s%s", station->interface, method_word(eap->method), eap->ca.where,
		    eap->domain_suffix_match[0] ? " and to carry a name ending in " : "", eap->domain_suffix_match);
	}
	return tls;
}
