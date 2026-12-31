/*
 * The TLS tunnel of EAP's TLS-carrying methods, on Mbed TLS (`ncfg/eap_tls.h`,
 * project.md 10.1105). TLS's records go in and out through two buffers the EAP peer
 * fills and empties; the server's certificate is checked against the CA and the
 * server name; the master secret is kept as TLS exports it, for the MSK; and after
 * the handshake each method runs what it runs inside -- nothing for EAP-TLS, PAP's
 * attributes for TTLS.
 */
#include "ncfg/eap_tls.h"

#include "ncfg/log.h"
#include "ncfg/peap.h"

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#define TTLS_AVP_USER_NAME     1u
#define TTLS_AVP_USER_PASSWORD 2u
#define TTLS_AVP_MANDATORY     0x40u
#define MASTER_LEN             48u
#define PASSWORD_MAX           256u

struct ncfg_eap_tls {
	uint8_t                  method;
	char                     server_name[1024];
	int                      has_server_name;
	char                     identity[256];
	uint8_t                  password[PASSWORD_MAX];
	size_t                   password_length;
	int                      has_own;
	mbedtls_ssl_config       conf;
	mbedtls_ssl_context      ssl;
	mbedtls_x509_crt         ca;
	mbedtls_x509_crt         own;
	mbedtls_pk_context       key;
	/* What TLS has not read yet of what it was given, kept for the next step: a
	 * record may end beyond a message, and what follows a handshake's last is
	 * the method's. */
	uint8_t                  pending[NCFG_EAP_MESSAGE_MAX];
	size_t                   pending_length;
	/* What the step is reading and writing. */
	const uint8_t           *in;
	size_t                   in_length;
	size_t                   in_at;
	uint8_t                 *out;
	size_t                   out_cap;
	size_t                   out_length;
	/* The keys as TLS exported them. */
	int                      exported;
	uint8_t                  master[MASTER_LEN];
	uint8_t                  randoms[64]; /* client's, then server's */
	mbedtls_tls_prf_types    prf;
	int                      inner_sent;
	ncfg_peap_inner_t        peap;
	int                      done;
	char                     why[200];
};

static void say(ncfg_eap_tls_t *tls, const char *format, ...)
{
	va_list args;

	va_start(args, format);
	(void)vsnprintf(tls->why, sizeof(tls->why), format, args);
	va_end(args);
	ncfg_log_emitf("station", NCFG_LOG_WARNING, "EAP TLS: %s", tls->why);
}

static int random_bytes(void *context, unsigned char *out, size_t length)
{
	size_t had = 0;

	(void)context;
	while (had < length) {
		const ssize_t got = getrandom(out + had, length - had, 0);

		if (got < 0) {
			if (errno == EINTR) {
				continue;
			}
			ncfg_log_emitf("station", NCFG_LOG_ERROR,
			    "no random bytes from the kernel for TLS: %s", strerror(errno));
			return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
		}
		had += (size_t)got;
	}
	return 0;
}

static int tls_send(void *context, const unsigned char *bytes, size_t length)
{
	ncfg_eap_tls_t *tls = context;

	if (length > tls->out_cap - tls->out_length) {
		return MBEDTLS_ERR_SSL_WANT_WRITE;
	}
	memcpy(tls->out + tls->out_length, bytes, length);
	tls->out_length += length;
	return (int)length;
}

static int tls_receive(void *context, unsigned char *bytes, size_t length)
{
	ncfg_eap_tls_t *tls = context;
	const size_t    left = tls->in_length - tls->in_at;
	const size_t    take = length < left ? length : left;

	if (take == 0u) {
		return MBEDTLS_ERR_SSL_WANT_READ;
	}
	memcpy(bytes, tls->in + tls->in_at, take);
	tls->in_at += take;
	return (int)take;
}

static void exported(void *context, mbedtls_ssl_key_export_type type, const unsigned char *secret,
    size_t secret_length, const unsigned char client_random[32], const unsigned char server_random[32],
    mbedtls_tls_prf_types prf)
{
	ncfg_eap_tls_t *tls = context;

	if (type != MBEDTLS_SSL_KEY_EXPORT_TLS12_MASTER_SECRET || secret_length != MASTER_LEN) {
		return;
	}
	memcpy(tls->master, secret, MASTER_LEN);
	memcpy(tls->randoms, client_random, 32u);
	memcpy(tls->randoms + 32, server_random, 32u);
	tls->prf = prf;
	tls->exported = 1;
}

/* NAME is the WANT bytes of SUFFIX, or ends in it at a label, case aside (decision 0206). */
static int ends_in_one(const unsigned char *name, size_t length, const char *suffix, size_t want)
{
	size_t i;

	if (length < want || want == 0u) {
		return 0;
	}
	for (i = 0; i < want; i++) {
		if (tolower(name[length - want + i]) != tolower((unsigned char)suffix[i])) {
			return 0;
		}
	}
	return length == want || name[length - want - 1u] == '.';
}

/* NAME ends in one of SUFFIXES, which have `;` between them as wpa_supplicant's do: a
 * university has several servers. */
static int ends_in(const unsigned char *name, size_t length, const char *suffixes)
{
	for (;;) {
		const size_t want = strcspn(suffixes, ";");

		if (ends_in_one(name, length, suffixes, want)) {
			return 1;
		}
		if (!suffixes[want]) {
			return 0;
		}
		suffixes += want + 1u;
	}
}

/* The server's own certificate carries the name: a DNS name of its alternative
 * names, or its common name where it has none. */
static int names_server(const mbedtls_x509_crt *crt, const char *suffix)
{
	const mbedtls_x509_sequence *at;
	const mbedtls_x509_name     *part;
	int                          has_dns = 0;

	for (at = &crt->subject_alt_names; at && at->buf.p; at = at->next) {
		mbedtls_x509_subject_alternative_name name;

		if (mbedtls_x509_parse_subject_alt_name(&at->buf, &name) != 0) {
			continue;
		}
		if (name.type == MBEDTLS_X509_SAN_DNS_NAME) {
			has_dns = 1;
			if (ends_in(name.san.unstructured_name.p, name.san.unstructured_name.len, suffix)) {
				mbedtls_x509_free_subject_alt_name(&name);
				return 1;
			}
		}
		mbedtls_x509_free_subject_alt_name(&name);
	}
	if (has_dns) {
		return 0;
	}
	for (part = &crt->subject; part; part = part->next) {
		if (MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &part->oid) == 0 &&
		    ends_in(part->val.p, part->val.len, suffix)) {
			return 1;
		}
	}
	return 0;
}

static int verify(void *context, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
	ncfg_eap_tls_t *tls = context;

	if (depth == 0 && tls->has_server_name && !names_server(crt, tls->server_name)) {
		*flags |= MBEDTLS_X509_BADCERT_CN_MISMATCH;
		ncfg_log_emitf("station", NCFG_LOG_WARNING,
		    "EAP TLS: the server's certificate does not name %s", tls->server_name);
	}
	return 0;
}

/* A PEM text needs its terminating NUL counted; DER is taken as it is. */
static int parse_certificates(mbedtls_x509_crt *into, const uint8_t *bytes, size_t length)
{
	uint8_t *text;
	int      result;

	if (length && bytes[length - 1u] == '\0') {
		return mbedtls_x509_crt_parse(into, bytes, length);
	}
	text = malloc(length + 1u);
	if (!text) {
		return -1;
	}
	memcpy(text, bytes, length);
	text[length] = '\0';
	result = mbedtls_x509_crt_parse(into, text, memchr(bytes, '-', length) ? length + 1u : length);
	free(text);
	return result;
}

static int parse_key(mbedtls_pk_context *into, const uint8_t *bytes, size_t length)
{
	uint8_t *text = malloc(length + 1u);
	int      result;

	if (!text) {
		return -1;
	}
	memcpy(text, bytes, length);
	text[length] = '\0';
	result = mbedtls_pk_parse_key(into, text, memchr(bytes, '-', length) ? length + 1u : length, NULL, 0,
	    random_bytes, NULL);
	mbedtls_platform_zeroize(text, length);
	free(text);
	return result;
}

ncfg_eap_tls_t *ncfg_eap_tls_new(const ncfg_eap_tls_settings_t *settings, char *why, size_t why_size)
{
	ncfg_eap_tls_t *tls;
	int             result;

#define REFUSE(...) do { (void)snprintf(why, why_size, __VA_ARGS__); ncfg_eap_tls_free(tls); return NULL; } while (0)
	tls = calloc(1u, sizeof(*tls));
	if (!tls) {
		(void)snprintf(why, why_size, "no memory for a TLS tunnel");
		return NULL;
	}
	mbedtls_ssl_config_init(&tls->conf);
	mbedtls_ssl_init(&tls->ssl);
	mbedtls_x509_crt_init(&tls->ca);
	mbedtls_x509_crt_init(&tls->own);
	mbedtls_pk_init(&tls->key);
	if (!settings) {
		REFUSE("a TLS tunnel asked for with nothing to make it from");
	}
	tls->method = settings->method;
	if (tls->method != NCFG_EAP_TYPE_TLS && tls->method != NCFG_EAP_TYPE_TTLS &&
	    tls->method != NCFG_EAP_TYPE_PEAP) {
		REFUSE("EAP method %u is not one netcfgd's station runs yet", (unsigned)settings->method);
	}
	/* **No server is believed unchecked**: without a CA there is nothing to check it by. */
	if (!settings->ca || !settings->ca_length) {
		REFUSE("no CA to check the server's certificate by: netcfgd's station joins no "
		    "enterprise network without one");
	}
	if ((result = parse_certificates(&tls->ca, settings->ca, settings->ca_length)) != 0) {
		REFUSE("the CA does not parse as certificates (-0x%04x)", (unsigned)-result);
	}
	if (settings->server_name && settings->server_name[0]) {
		if (strlen(settings->server_name) >= sizeof(tls->server_name)) {
			REFUSE("the server name is longer than a DNS name");
		}
		(void)snprintf(tls->server_name, sizeof(tls->server_name), "%s", settings->server_name);
		tls->has_server_name = 1;
	}
	if (tls->method == NCFG_EAP_TYPE_TLS) {
		if (!settings->client_cert || !settings->private_key) {
			REFUSE("EAP-TLS needs this side's certificate and key");
		}
		if ((result = parse_certificates(&tls->own, settings->client_cert,
		         settings->client_cert_length)) != 0) {
			REFUSE("this side's certificate does not parse (-0x%04x)", (unsigned)-result);
		}
		if ((result = parse_key(&tls->key, settings->private_key, settings->private_key_length)) != 0) {
			REFUSE("this side's key does not parse, or is encrypted (-0x%04x)", (unsigned)-result);
		}
		tls->has_own = 1;
	} else {
		if (!settings->identity || !settings->password ||
		    strlen(settings->identity) >= sizeof(tls->identity) ||
		    settings->password_length > PASSWORD_MAX) {
			REFUSE("%s needs an inner identity and a password of at most %u bytes",
			    tls->method == NCFG_EAP_TYPE_PEAP ? "PEAP" : "TTLS", PASSWORD_MAX);
		}
		if (tls->method == NCFG_EAP_TYPE_PEAP &&
		    !ncfg_peap_inner_init(&tls->peap, settings->identity, settings->password,
		        settings->password_length)) {
			REFUSE("PEAP's inner MSCHAPv2 cannot take this identity or password: %s", tls->peap.why);
		}
		(void)snprintf(tls->identity, sizeof(tls->identity), "%s", settings->identity);
		memcpy(tls->password, settings->password, settings->password_length);
		tls->password_length = settings->password_length;
	}
	if ((result = mbedtls_ssl_config_defaults(&tls->conf, MBEDTLS_SSL_IS_CLIENT,
	         MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
		REFUSE("TLS could not be set up (-0x%04x)", (unsigned)-result);
	}
	mbedtls_ssl_conf_min_tls_version(&tls->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	mbedtls_ssl_conf_max_tls_version(&tls->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	mbedtls_ssl_conf_authmode(&tls->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_ca_chain(&tls->conf, &tls->ca, NULL);
	mbedtls_ssl_conf_verify(&tls->conf, verify, tls);
	mbedtls_ssl_conf_rng(&tls->conf, random_bytes, NULL);
	if (tls->has_own && (result = mbedtls_ssl_conf_own_cert(&tls->conf, &tls->own, &tls->key)) != 0) {
		REFUSE("this side's certificate and key do not go together (-0x%04x)", (unsigned)-result);
	}
	if ((result = mbedtls_ssl_setup(&tls->ssl, &tls->conf)) != 0) {
		REFUSE("TLS could not be set up (-0x%04x)", (unsigned)-result);
	}
	/* The name is checked by `verify`, at a label, rather than TLS's own exact match. */
	(void)mbedtls_ssl_set_hostname(&tls->ssl, NULL);
	mbedtls_ssl_set_bio(&tls->ssl, tls, tls_send, tls_receive, NULL);
	mbedtls_ssl_set_export_keys_cb(&tls->ssl, exported, tls);
	return tls;
#undef REFUSE
}

void ncfg_eap_tls_free(ncfg_eap_tls_t *tls)
{
	if (!tls) {
		return;
	}
	mbedtls_ssl_free(&tls->ssl);
	mbedtls_ssl_config_free(&tls->conf);
	mbedtls_x509_crt_free(&tls->ca);
	mbedtls_x509_crt_free(&tls->own);
	mbedtls_pk_free(&tls->key);
	ncfg_peap_inner_clear(&tls->peap);
	mbedtls_platform_zeroize(tls, sizeof(*tls));
	free(tls);
}

/* TTLS's PAP (RFC 5281 11.2.5): User-Name and User-Password, the password padded
 * with NULs to a multiple of 16, each attribute to a multiple of 4. */
static size_t ttls_pap(const ncfg_eap_tls_t *tls, uint8_t *out, size_t cap)
{
	const size_t name_length = strlen(tls->identity);
	const size_t padded = (tls->password_length + 15u) / 16u * 16u;
	const size_t name_avp = 8u + name_length;
	const size_t password_avp = 8u + (padded ? padded : 16u);
	const size_t total = (name_avp + 3u) / 4u * 4u + password_avp;
	size_t       at = 0;

	if (total > cap) {
		return 0;
	}
	memset(out, 0, total);
	out[3] = TTLS_AVP_USER_NAME;
	out[4] = TTLS_AVP_MANDATORY;
	out[5] = (uint8_t)(name_avp >> 16);
	out[6] = (uint8_t)(name_avp >> 8);
	out[7] = (uint8_t)name_avp;
	memcpy(out + 8, tls->identity, name_length);
	at = (name_avp + 3u) / 4u * 4u;
	out[at + 3] = TTLS_AVP_USER_PASSWORD;
	out[at + 4] = TTLS_AVP_MANDATORY;
	out[at + 5] = (uint8_t)(password_avp >> 16);
	out[at + 6] = (uint8_t)(password_avp >> 8);
	out[at + 7] = (uint8_t)password_avp;
	memcpy(out + at + 8, tls->password, tls->password_length);
	return total;
}

/* Into the tunnel as one record. */
static int write_record(ncfg_eap_tls_t *tls, const uint8_t *bytes, size_t length)
{
	size_t written = 0;

	while (written < length) {
		const int result = mbedtls_ssl_write(&tls->ssl, bytes + written, length - written);

		if (result <= 0) {
			say(tls, "the tunnel would not take what was to go in it (-0x%04x)", (unsigned)-result);
			return 0;
		}
		written += (size_t)result;
	}
	return 1;
}

/* PEAP after the handshake: each record of the server's is one inner packet, given to
 * MSCHAPv2's state, and its answer goes back as one record. */
static ncfg_eap_tunnel_step_t peap_records(ncfg_eap_tls_t *tls, size_t *out_length)
{
	uint8_t                record[NCFG_EAP_PACKET_MAX];
	uint8_t                answer[NCFG_EAP_PACKET_MAX];
	ncfg_eap_tunnel_step_t step = NCFG_EAP_TUNNEL_MORE;

	for (;;) {
		size_t    answered = 0;
		const int got = mbedtls_ssl_read(&tls->ssl, record, sizeof(record));

		if (got == MBEDTLS_ERR_SSL_WANT_READ) {
			break;
		}
		if (got <= 0) {
			say(tls, "the tunnel closed, or a record did not read (-0x%04x)", (unsigned)-got);
			step = NCFG_EAP_TUNNEL_FAILED;
			break;
		}
		step = ncfg_peap_inner_receive(&tls->peap, record, (size_t)got, answer, sizeof(answer), &answered);
		if (answered && !write_record(tls, answer, answered)) {
			step = NCFG_EAP_TUNNEL_FAILED;
		}
		mbedtls_platform_zeroize(answer, sizeof(answer));
		if (step == NCFG_EAP_TUNNEL_FAILED) {
			say(tls, "PEAP's inner method failed: %s", tls->peap.why);
			break;
		}
		if (step == NCFG_EAP_TUNNEL_DONE) {
			tls->done = 1;
			break;
		}
	}
	mbedtls_platform_zeroize(record, sizeof(record));
	*out_length = tls->out_length;
	return step;
}

static ncfg_eap_tunnel_step_t step_inner(void *context, uint8_t version, const uint8_t *in, size_t in_length,
    uint8_t *out, size_t out_cap, size_t *out_length)
{
	ncfg_eap_tls_t *tls = context;
	int             result;

	(void)version;
	if (in_length > sizeof(tls->pending) - tls->pending_length) {
		say(tls, "the server said more than a message holds");
		return NCFG_EAP_TUNNEL_FAILED;
	}
	if (in_length) {
		memcpy(tls->pending + tls->pending_length, in, in_length);
		tls->pending_length += in_length;
	}
	tls->in = tls->pending;
	tls->in_length = tls->pending_length;
	tls->in_at = 0;
	tls->out = out;
	tls->out_cap = out_cap;
	tls->out_length = 0;
	*out_length = 0;
	if (tls->done) {
		say(tls, "the server spoke after the method had finished");
		return NCFG_EAP_TUNNEL_FAILED;
	}
	if (!mbedtls_ssl_is_handshake_over(&tls->ssl)) {
		result = mbedtls_ssl_handshake(&tls->ssl);
		*out_length = tls->out_length;
		if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE) {
			return NCFG_EAP_TUNNEL_MORE;
		}
		if (result != 0) {
			const uint32_t flags = mbedtls_ssl_get_verify_result(&tls->ssl);

			if (result == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
				say(tls, "the server's certificate was refused:%s%s%s%s (flags 0x%x)",
				    (flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) ? " not signed by the CA" : "",
				    (flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) ? " not the server named" : "",
				    (flags & MBEDTLS_X509_BADCERT_EXPIRED) ? " expired" : "",
				    (flags & MBEDTLS_X509_BADCERT_FUTURE) ? " not yet valid" : "", (unsigned)flags);
			} else {
				say(tls, "the TLS handshake failed (-0x%04x)", (unsigned)-result);
			}
			return NCFG_EAP_TUNNEL_FAILED;
		}
		if (!tls->exported) {
			say(tls, "TLS finished without giving its master secret");
			return NCFG_EAP_TUNNEL_FAILED;
		}
		ncfg_log_emitf("station", NCFG_LOG_INFO, "EAP TLS: handshake done, %s",
		    mbedtls_ssl_get_ciphersuite(&tls->ssl));
	}
	if (tls->method == NCFG_EAP_TYPE_TLS) {
		/* Nothing runs inside: the handshake was the authentication. */
		tls->done = 1;
		return NCFG_EAP_TUNNEL_DONE;
	}
	if (tls->method == NCFG_EAP_TYPE_PEAP) {
		return peap_records(tls, out_length);
	}
	/* TTLS: PAP's attributes, once, into the tunnel; the server answers with
	 * Success or Failure. */
	if (!tls->inner_sent) {
		uint8_t      attributes[8u + 256u + 8u + PASSWORD_MAX + 16u];
		const size_t length = ttls_pap(tls, attributes, sizeof(attributes));
		size_t       written = 0;

		while (length && written < length) {
			result = mbedtls_ssl_write(&tls->ssl, attributes + written, length - written);
			if (result <= 0) {
				break;
			}
			written += (size_t)result;
		}
		mbedtls_platform_zeroize(attributes, sizeof(attributes));
		if (!length || written != length) {
			say(tls, "PAP's attributes could not be written into the tunnel");
			return NCFG_EAP_TUNNEL_FAILED;
		}
		tls->inner_sent = 1;
		tls->done = 1;
		*out_length = tls->out_length;
		return NCFG_EAP_TUNNEL_DONE;
	}
	say(tls, "TTLS went on after PAP");
	return NCFG_EAP_TUNNEL_FAILED;
}

/* The step, and then what TLS read taken off what it was given. */
static ncfg_eap_tunnel_step_t step(void *context, uint8_t version, const uint8_t *in, size_t in_length,
    uint8_t *out, size_t out_cap, size_t *out_length)
{
	ncfg_eap_tls_t              *tls = context;
	const ncfg_eap_tunnel_step_t result = step_inner(context, version, in, in_length, out, out_cap,
	    out_length);

	if (tls->in == tls->pending && tls->in_at) {
		memmove(tls->pending, tls->pending + tls->in_at, tls->pending_length - tls->in_at);
		tls->pending_length -= tls->in_at;
	}
	tls->in = NULL;
	tls->in_length = 0;
	tls->in_at = 0;
	return result;
}

static int msk(void *context, uint8_t out[NCFG_EAP_MSK_LEN])
{
	ncfg_eap_tls_t *tls = context;
	/* RFC 5216 2.3 and RFC 5281 8: the method's label over both randoms. */
	const char *label = tls->method == NCFG_EAP_TYPE_TTLS ? "ttls keying material" : "client EAP encryption";

	if (!tls->exported || !tls->done) {
		return 0;
	}
	return mbedtls_ssl_tls_prf(tls->prf, tls->master, MASTER_LEN, label, tls->randoms,
	    sizeof(tls->randoms), out, NCFG_EAP_MSK_LEN) == 0;
}

static void reset(void *context)
{
	ncfg_eap_tls_t *tls = context;

	(void)mbedtls_ssl_session_reset(&tls->ssl);
	tls->pending_length = 0;
	mbedtls_platform_zeroize(tls->master, sizeof(tls->master));
	tls->exported = 0;
	tls->inner_sent = 0;
	tls->done = 0;
	if (tls->method == NCFG_EAP_TYPE_PEAP) {
		char *password = (char *)tls->password;

		/* MSCHAPv2 made new from what it was made from: the identity and password kept. */
		ncfg_peap_inner_clear(&tls->peap);
		(void)ncfg_peap_inner_init(&tls->peap, tls->identity, password, tls->password_length);
	}
}

void ncfg_eap_tls_tunnel(ncfg_eap_tls_t *tls, ncfg_eap_tunnel_t *out)
{
	out->step = step;
	out->msk = msk;
	out->reset = reset;
	out->context = tls;
}

const char *ncfg_eap_tls_why(const ncfg_eap_tls_t *tls)
{
	return tls ? tls->why : "";
}
