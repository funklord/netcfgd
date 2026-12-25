/*
 * The SNMP engine's BER, messages and USM (`ncfg/snmp.h`, project.md 10.1116),
 * without an agent: what goes on the wire is compared with bytes worked out
 * by hand from RFC 3416, the keys with RFC 3414 A.3's, and what may not be
 * read is refused. tests/live/snmp_interop.sh puts the same engine to net-snmp.
 */
#include "ncfg/snmp.h"

#include "../src/backend/snmp/snmp_internal.h"
#include "../src/backend/snmp/usm_internal.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static ncfg_snmp_oid_t oid(const char *text)
{
	ncfg_snmp_oid_t out;
	char            err[128];

	if (!ncfg_snmp_oid_parse(text, &out, err, sizeof(err))) {
		printf("bad test OID %s: %s\n", text, err);
		exit(2);
	}
	return out;
}

static void oids(void)
{
	ncfg_snmp_oid_t parsed;
	char            text[64];
	char            err[128];

	check(ncfg_snmp_oid_parse(".1.3.6.1.2.1.1.1.0", &parsed, err, sizeof(err)) && parsed.length == 9u,
	    "an OID with a leading dot is read");
	ncfg_snmp_oid_format(&parsed, text, sizeof(text));
	check(strcmp(text, "1.3.6.1.2.1.1.1.0") == 0, "and written back without it");
	check(!ncfg_snmp_oid_parse("1.3.", &parsed, err, sizeof(err)), "a trailing dot is refused");
	check(!ncfg_snmp_oid_parse("1.3.x", &parsed, err, sizeof(err)), "a letter is refused");
	check(!ncfg_snmp_oid_parse("1.40", &parsed, err, sizeof(err)), "1.40 is not an OID's beginning");
	check(!ncfg_snmp_oid_parse("1.3.4294967296", &parsed, err, sizeof(err)),
	    "a subidentifier past 32 bits is refused");
	{
		ncfg_snmp_oid_t a = oid("1.3.6.1.2.1.2");
		ncfg_snmp_oid_t b = oid("1.3.6.1.2.1.2.2.1.1.1");
		ncfg_snmp_oid_t c = oid("1.3.6.1.2.1.3");

		check(ncfg_snmp_oid_under(&b, &a) && !ncfg_snmp_oid_under(&c, &a),
		    "under: a table's column is under it, the next object is not");
		check(ncfg_snmp_oid_compare(&a, &b) < 0 && ncfg_snmp_oid_compare(&b, &c) < 0 &&
		        ncfg_snmp_oid_compare(&a, &a) == 0,
		    "and the order is a walk's");
	}
}

/* RFC 3416's GetRequest for sysDescr.0 over v2c, community "public", request-id 1. */
static const uint8_t get_sysdescr[] = {
	0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', 0xa0, 0x19, 0x02,
	0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b,
	0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
};

/* net-snmp 5.9.4's own snmpget and snmpbulkwalk, as `-d` dumped what they sent:
 * an encoder written apart from ours, with the request-ids it chose. */
static const uint8_t netsnmp_get[] = {
	0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69,
	0x63, 0xa0, 0x1c, 0x02, 0x04, 0x76, 0xcd, 0x56, 0xcc, 0x02, 0x01, 0x00,
	0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01,
	0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
};
static const uint8_t netsnmp_bulk[] = {
	0x30, 0x27, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69,
	0x63, 0xa5, 0x1a, 0x02, 0x04, 0x68, 0xab, 0x9f, 0x83, 0x02, 0x01, 0x00,
	0x02, 0x01, 0x05, 0x30, 0x0c, 0x30, 0x0a, 0x06, 0x06, 0x2b, 0x06, 0x01,
	0x02, 0x01, 0x01, 0x05, 0x00,
};

static void netsnmp_bytes(void)
{
	ncfg_snmp_pdu_t *pdu = calloc(1, sizeof(*pdu));
	uint8_t          out[256];
	size_t           start = 0;
	size_t           length;

	pdu->type = NCFG_SNMP_GET;
	pdu->request_id = 0x76cd56cc;
	pdu->varbind_count = 1;
	pdu->varbinds[0].name = oid("1.3.6.1.2.1.1.1.0");
	pdu->varbinds[0].type = NCFG_SNMP_NULL;
	length = ncfg_snmp_v2c_encode((const uint8_t *)"public", 6u, pdu, out, sizeof(out), &start);
	check(length == sizeof(netsnmp_get) && memcmp(out + start, netsnmp_get, length) == 0,
	    "net-snmp's snmpget sent the bytes we write for its GetRequest");
	pdu->type = NCFG_SNMP_GET_BULK;
	pdu->request_id = 0x68ab9f83;
	pdu->error_status = 0; /* non-repeaters */
	pdu->error_index = 5;  /* max-repetitions */
	pdu->varbinds[0].name = oid("1.3.6.1.2.1.1");
	length = ncfg_snmp_v2c_encode((const uint8_t *)"public", 6u, pdu, out, sizeof(out), &start);
	check(length == sizeof(netsnmp_bulk) && memcmp(out + start, netsnmp_bulk, length) == 0,
	    "and snmpbulkwalk the bytes we write for its GetBulkRequest");
	free(pdu);
}

static void encoding(void)
{
	ncfg_snmp_pdu_t *pdu = calloc(1, sizeof(*pdu));
	ncfg_snmp_pdu_t *back = calloc(1, sizeof(*back));
	uint8_t          out[2048];
	size_t           start = 0;
	size_t           length;
	char             err[160];

	pdu->type = NCFG_SNMP_GET;
	pdu->request_id = 1;
	pdu->varbind_count = 1;
	pdu->varbinds[0].name = oid("1.3.6.1.2.1.1.1.0");
	pdu->varbinds[0].type = NCFG_SNMP_NULL;
	length = ncfg_snmp_v2c_encode((const uint8_t *)"public", 6u, pdu, out, sizeof(out), &start);
	check(length == sizeof(get_sysdescr) && memcmp(out + start, get_sysdescr, length) == 0,
	    "a v2c GetRequest is the bytes RFC 3416 has");

	/* Every type, at its edges, there and back. */
	memset(pdu, 0, sizeof(*pdu));
	pdu->type = NCFG_SNMP_SET;
	pdu->request_id = INT32_MAX;
	{
		static const struct {
			uint8_t  type;
			int64_t  integer;
			uint64_t counter;
		} values[] = {
			{ NCFG_SNMP_INTEGER, 0, 0 },          { NCFG_SNMP_INTEGER, -1, 0 },
			{ NCFG_SNMP_INTEGER, 127, 0 },        { NCFG_SNMP_INTEGER, 128, 0 },
			{ NCFG_SNMP_INTEGER, -128, 0 },       { NCFG_SNMP_INTEGER, -129, 0 },
			{ NCFG_SNMP_INTEGER, INT32_MIN, 0 },  { NCFG_SNMP_INTEGER, INT32_MAX, 0 },
			{ NCFG_SNMP_COUNTER32, 0, 0 },        { NCFG_SNMP_COUNTER32, 0, UINT32_MAX },
			{ NCFG_SNMP_GAUGE32, 0, 0x80u },      { NCFG_SNMP_TIMETICKS, 0, 4000000000u },
			{ NCFG_SNMP_COUNTER64, 0, UINT64_MAX },
		};
		size_t at;

		for (at = 0; at < sizeof(values) / sizeof(values[0]); at++) {
			ncfg_snmp_varbind_t *one = &pdu->varbinds[pdu->varbind_count++];

			one->name = oid("1.3.6.1.4.1.99999.1");
			one->name.sub[one->name.length++] = (uint32_t)at;
			one->type = values[at].type;
			one->integer = values[at].integer;
			one->counter = values[at].counter;
		}
		{
			ncfg_snmp_varbind_t *one = &pdu->varbinds[pdu->varbind_count++];

			one->name = oid("2.999.4294967295");
			one->type = NCFG_SNMP_OCTET_STRING;
			one->bytes_length = NCFG_SNMP_VALUE_MAX;
			memset(one->bytes, 0xa5, one->bytes_length);
		}
		{
			ncfg_snmp_varbind_t *one = &pdu->varbinds[pdu->varbind_count++];

			one->name = oid("1.3.6.1.2.1.4.20.1.1.10.0.0.1");
			one->type = NCFG_SNMP_IP_ADDRESS;
			one->bytes_length = 4;
			memcpy(one->bytes, "\x0a\x00\x00\x01", 4u);
		}
		{
			ncfg_snmp_varbind_t *one = &pdu->varbinds[pdu->varbind_count++];

			one->name = oid("1.3.6.1.2.1.1.2.0");
			one->type = NCFG_SNMP_OBJECT_ID;
			one->oid = oid("1.3.6.1.4.1.8072.3.2.10");
		}
		pdu->varbinds[pdu->varbind_count].name = oid("1.3.6.1.2.1.1.9.1.2.1");
		pdu->varbinds[pdu->varbind_count++].type = NCFG_SNMP_NO_SUCH_INSTANCE;
	}
	length = ncfg_snmp_pdu_encode(pdu, out, sizeof(out) + 0u, &start);
	check(length == 0u, "a PDU past the buffer is not written");
	{
		uint8_t *big = malloc(8192);

		length = ncfg_snmp_pdu_encode(pdu, big, 8192u, &start);
		check(length != 0u && ncfg_snmp_pdu_decode(big + start, length, back, err, sizeof(err)),
		    "a PDU of every type at its edges is written and read");
		check(back->varbind_count == pdu->varbind_count && back->request_id == INT32_MAX,
		    "  every binding comes back");
		{
			size_t at;
			int    same = 1;

			for (at = 0; at < pdu->varbind_count; at++) {
				const ncfg_snmp_varbind_t *a = &pdu->varbinds[at];
				const ncfg_snmp_varbind_t *b = &back->varbinds[at];

				same &= ncfg_snmp_oid_compare(&a->name, &b->name) == 0 && a->type == b->type &&
				    a->integer == b->integer && a->counter == b->counter &&
				    a->bytes_length == b->bytes_length &&
				    memcmp(a->bytes, b->bytes, a->bytes_length) == 0 &&
				    ncfg_snmp_oid_compare(&a->oid, &b->oid) == 0;
			}
			check(same, "  with its value as it was");
		}
		free(big);
	}
	free(pdu);
	free(back);
}

static int refused(const uint8_t *bytes, size_t length)
{
	ncfg_snmp_pdu_t *pdu = calloc(1, sizeof(*pdu));
	char             err[160];
	int              ok = ncfg_snmp_pdu_decode(bytes, length, pdu, err, sizeof(err));

	free(pdu);
	return !ok;
}

/* A Response of COUNT bindings 1.3 = NULL; whether it is refused. */
static int many_bindings(size_t count)
{
	const size_t list = count * 7u;
	uint8_t     *buf = malloc(17u + list);
	size_t       at = 0;
	size_t       b;
	int          out;

	buf[at++] = 0xa2;
	buf[at++] = 0x82;
	buf[at++] = (uint8_t)((9u + 4u + list) >> 8);
	buf[at++] = (uint8_t)(9u + 4u + list);
	memcpy(buf + at, "\x02\x01\x01\x02\x01\x00\x02\x01\x00", 9u);
	at += 9;
	buf[at++] = 0x30;
	buf[at++] = 0x82;
	buf[at++] = (uint8_t)(list >> 8);
	buf[at++] = (uint8_t)list;
	for (b = 0; b < count; b++) {
		memcpy(buf + at, "\x30\x05\x06\x01\x2b\x05\x00", 7u);
		at += 7;
	}
	out = refused(buf, at);
	free(buf);
	return out;
}

static void refusals(void)
{
	/* The PDU of get_sysdescr, edited. */
	uint8_t pdu[27];

	memcpy(pdu, get_sysdescr + 13, sizeof(pdu));
	check(!refused(pdu, sizeof(pdu)), "the PDU itself is read (the control)");
	{
		uint8_t bad[27];

		memcpy(bad, pdu, sizeof(bad));
		bad[1] = 0x80;
		check(refused(bad, sizeof(bad)), "an indefinite length is refused");
		memcpy(bad, pdu, sizeof(bad));
		bad[1] = 0x7f;
		check(refused(bad, sizeof(bad)), "a length past the datagram is refused");
		memcpy(bad, pdu, sizeof(bad));
		bad[1] = 0x84;
		check(refused(bad, sizeof(bad)), "a length of four octets is refused");
		memcpy(bad, pdu, sizeof(bad));
		bad[0] = 0xbf;
		check(refused(bad, sizeof(bad)), "a multi-octet tag is refused");
		memcpy(bad, pdu, sizeof(bad));
		bad[25] = 0x07; /* NULL becomes an unknown universal type */
		check(refused(bad, sizeof(bad)), "a value of a type SNMP has none of is refused");
		check(refused(pdu, sizeof(pdu) - 1u), "a PDU cut short is refused");
	}
	{
		uint8_t longer[28];

		memcpy(longer, pdu, sizeof(pdu));
		longer[27] = 0;
		check(refused(longer, sizeof(longer)), "a byte after the PDU is refused");
	}
	{
		/* A request-id of five octets: past 32 bits. */
		static const uint8_t wide[] = { 0xa0, 0x11, 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02,
			0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00 };
		/* An IpAddress of five octets. */
		static const uint8_t ip5[] = { 0xa2, 0x18, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01,
			0x00, 0x30, 0x0d, 0x30, 0x0b, 0x06, 0x02, 0x2b, 0x06, 0x40, 0x05, 1, 2, 3, 4, 5 };
		/* A subidentifier of five 7-bit groups past 32 bits. */
		static const uint8_t sub33[] = { 0xa2, 0x17, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01,
			0x00, 0x30, 0x0c, 0x30, 0x0a, 0x06, 0x06, 0x2b, 0x9f, 0xff, 0xff, 0xff, 0x7f, 0x05, 0x00 };
		/* A Counter32 that is negative. */
		static const uint8_t negative[] = { 0xa2, 0x15, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02,
			0x01, 0x00, 0x30, 0x0a, 0x30, 0x08, 0x06, 0x02, 0x2b, 0x06, 0x41, 0x02, 0xff, 0xff };
		/* A subidentifier with a leading 0x80. */
		static const uint8_t padded[] = { 0xa2, 0x14, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01,
			0x00, 0x30, 0x09, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x80, 0x01, 0x05, 0x00 };

		check(refused(wide, sizeof(wide)), "an INTEGER past 32 bits is refused");
		check(refused(ip5, sizeof(ip5)), "an IpAddress of five octets is refused");
		check(refused(sub33, sizeof(sub33)), "a subidentifier past 32 bits is refused");
		check(refused(negative, sizeof(negative)), "a negative Counter32 is refused");
		check(refused(padded, sizeof(padded)), "a subidentifier with a leading zero group is refused");
	}
	{
		/* What the fuzzer found: a datagram whose first TLV is not a SEQUENCE
		 * was read as a message of version 0 with no data. */
		static const uint8_t not_a_message[] = { 0x00, 0x00, 0x00, 0x00, 0x30, 0x03, 0x02, 0x01, 0x01 };
		ncfg_snmp_message_t  message;
		char                 err[160];

		check(!ncfg_snmp_message_decode(not_a_message, sizeof(not_a_message), &message, err,
		          sizeof(err)),
		    "a datagram that does not begin with a SEQUENCE is not a message");
		check(ncfg_snmp_message_decode(get_sysdescr, sizeof(get_sysdescr), &message, err, sizeof(err)) &&
		        message.version == 1 && message.data_length == 27u,
		    "  and one that does is (the control)");
	}
	check(!many_bindings(64u), "64 bindings are read (the control)");
	check(many_bindings(65u), "and 65 are refused");
}

/* RFC 3414 A.3.2: "maplesyrup", engine 00..02, SHA. */
static void keys(void)
{
	static const uint8_t engine[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
	static const uint8_t ku_sha[20] = { 0x9f, 0xb5, 0xcc, 0x03, 0x81, 0x49, 0x7b, 0x37, 0x93, 0x52,
		0x89, 0x39, 0xff, 0x78, 0x8d, 0x5d, 0x79, 0x14, 0x52, 0x11 };
	static const uint8_t kul_sha[20] = { 0x66, 0x95, 0xfe, 0xbc, 0x92, 0x88, 0xe3, 0x62, 0x82, 0x23,
		0x5f, 0xc7, 0x15, 0x1f, 0x12, 0x84, 0x97, 0xb3, 0x8f, 0x3f };
	uint8_t key[64];
	char    err[200];
	ncfg_snmp_auth_t auth;
	ncfg_snmp_priv_t priv;

	check(ncfg_snmp_crypto_password_hash(NCFG_SNMP_AUTH_SHA1, (const uint8_t *)"maplesyrup", 10u, key) &&
	        memcmp(key, ku_sha, 20u) == 0,
	    "RFC 3414 A.3.2: the password's SHA key");
	check(ncfg_snmp_localize_key(NCFG_SNMP_AUTH_SHA1, (const uint8_t *)"maplesyrup", 10u, engine,
	          sizeof(engine), key, err, sizeof(err)) &&
	        memcmp(key, kul_sha, 20u) == 0,
	    "  and localized to engine 00...02");
	check(!ncfg_snmp_localize_key(NCFG_SNMP_AUTH_SHA256, (const uint8_t *)"short", 5u, engine,
	          sizeof(engine), key, err, sizeof(err)) && strstr(err, "at least 8"),
	    "a password under 8 bytes is refused, saying why");
	check(!ncfg_snmp_auth_parse("MD5", &auth, err, sizeof(err)) && strstr(err, "MD5"),
	    "MD5 is refused by name");
	check(!ncfg_snmp_priv_parse("DES", &priv, err, sizeof(err)) && strstr(err, "DES"),
	    "DES is refused by name");
	check(ncfg_snmp_auth_parse("sha-256", &auth, err, sizeof(err)) && auth == NCFG_SNMP_AUTH_SHA256 &&
	        ncfg_snmp_auth_mac_length(auth) == 24u,
	    "SHA-256 is read, and its MAC is 192 bits (RFC 7860)");
	check(ncfg_snmp_priv_parse("AES", &priv, err, sizeof(err)) && priv == NCFG_SNMP_PRIV_AES128,
	    "AES is AES-128 (RFC 3826)");
}

static int contains(const uint8_t *data, size_t length, const char *what, size_t what_length)
{
	size_t at;

	for (at = 0; at + what_length <= length; at++) {
		if (memcmp(data + at, what, what_length) == 0) {
			return 1;
		}
	}
	return 0;
}

/* A v3 message we wrap, read back through the unwrap an answer takes. */
static void usm(void)
{
	ncfg_snmp_usm_t     state;
	ncfg_snmp_pdu_t    *pdu = calloc(1, sizeof(*pdu));
	ncfg_snmp_pdu_t    *back = calloc(1, sizeof(*back));
	uint8_t            *scratch = malloc(NCFG_SNMP_DATAGRAM_MAX);
	uint8_t            *out = malloc(NCFG_SNMP_MESSAGE_MAX);
	ncfg_snmp_message_t message;
	size_t              start = 0;
	size_t              length;
	char                err[200];
	int                 level;

	memset(&state, 0, sizeof(state));
	snprintf(state.user, sizeof(state.user), "ncfg");
	state.auth = NCFG_SNMP_AUTH_SHA256;
	state.priv = NCFG_SNMP_PRIV_AES128;
	memcpy(state.engine_id, "\x80\x00\x1f\x88\x80\x01\x02\x03\x04", 9u);
	state.engine_id_length = 9;
	memset(state.auth_key, 0x11, sizeof(state.auth_key));
	memset(state.priv_key, 0x22, sizeof(state.priv_key));
	pdu->type = NCFG_SNMP_RESPONSE;
	pdu->request_id = 77;
	pdu->varbind_count = 1;
	pdu->varbinds[0].name = oid("1.3.6.1.2.1.1.4.0");
	pdu->varbinds[0].type = NCFG_SNMP_OCTET_STRING;
	memcpy(pdu->varbinds[0].bytes, "admin@example", 13u);
	pdu->varbinds[0].bytes_length = 13;

	for (level = 0; level < 3; level++) {
		const uint8_t flags = level == 0 ? 0u : level == 1 ? NCFG_SNMP_FLAG_AUTH :
		                                                     NCFG_SNMP_FLAG_AUTH | NCFG_SNMP_FLAG_PRIV;
		const char   *name = level == 0 ? "noAuthNoPriv" : level == 1 ? "authNoPriv" : "authPriv";
		char          what[96];
		int           ok;

		length = ncfg_snmp_usm_wrap(&state, 5, flags, 3, 1000, pdu, scratch, NCFG_SNMP_DATAGRAM_MAX, out,
		    NCFG_SNMP_MESSAGE_MAX, &start, err, sizeof(err));
		ok = length && ncfg_snmp_message_decode(out + start, length, &message, err, sizeof(err)) &&
		    message.msg_flags == flags && message.engine_boots == 3 && message.engine_time == 1000 &&
		    ncfg_snmp_usm_unwrap(&state, out + start, length, &message, scratch, NCFG_SNMP_DATAGRAM_MAX,
		        back, err, sizeof(err)) &&
		    back->request_id == 77 && back->varbinds[0].bytes_length == 13u &&
		    memcmp(back->varbinds[0].bytes, "admin@example", 13u) == 0;
		if (!ok) {
			printf("  (%s: %s)\n", name, err);
		}
		snprintf(what, sizeof(what), "a%s %s message is wrapped and read back", level ? "n" : "", name);
		check(ok, what);
		if (level == 2) {
			check(!contains(out + start, length, "admin@example", 13u),
			    "  and under authPriv its value is not in the datagram");
		}
		if (level >= 1) {
			/* One bit of the value changed after signing. */
			uint8_t *flip = out + start + length - 3u;

			*flip ^= 0x01u;
			ok = ncfg_snmp_message_decode(out + start, length, &message, err, sizeof(err)) &&
			    !ncfg_snmp_usm_unwrap(&state, out + start, length, &message, scratch,
			        NCFG_SNMP_DATAGRAM_MAX, back, err, sizeof(err)) &&
			    strstr(err, "digest is wrong");
			snprintf(what, sizeof(what), "  an %s message with one bit changed is refused", name);
			check(ok, what);
			*flip ^= 0x01u;
		}
	}
	{
		/* Another key: refused as not ours. */
		ncfg_snmp_usm_t other = state;

		length = ncfg_snmp_usm_wrap(&state, 6, NCFG_SNMP_FLAG_AUTH, 3, 1000, pdu, scratch,
		    NCFG_SNMP_DATAGRAM_MAX, out, NCFG_SNMP_MESSAGE_MAX, &start, err, sizeof(err));
		memset(other.auth_key, 0x12, sizeof(other.auth_key));
		check(length && ncfg_snmp_message_decode(out + start, length, &message, err, sizeof(err)) &&
		        !ncfg_snmp_usm_unwrap(&other, out + start, length, &message, scratch,
		            NCFG_SNMP_DATAGRAM_MAX, back, err, sizeof(err)),
		    "a message signed under another key is refused");
	}
	{
		/* Two encryptions of one PDU differ: the salt moves. */
		uint8_t first[NCFG_SNMP_MESSAGE_MAX];
		size_t  first_length;

		length = ncfg_snmp_usm_wrap(&state, 7, NCFG_SNMP_FLAG_AUTH | NCFG_SNMP_FLAG_PRIV, 3, 1000, pdu,
		    scratch, NCFG_SNMP_DATAGRAM_MAX, out, NCFG_SNMP_MESSAGE_MAX, &start, err, sizeof(err));
		memcpy(first, out + start, length);
		first_length = length;
		length = ncfg_snmp_usm_wrap(&state, 7, NCFG_SNMP_FLAG_AUTH | NCFG_SNMP_FLAG_PRIV, 3, 1000, pdu,
		    scratch, NCFG_SNMP_DATAGRAM_MAX, out, NCFG_SNMP_MESSAGE_MAX, &start, err, sizeof(err));
		check(length == first_length && memcmp(first, out + start, length) != 0,
		    "two encryptions of one PDU at one time differ (the salt moved)");
	}
	{
		/* Privacy flagged without authentication is refused at the frame. */
		length = ncfg_snmp_usm_wrap(&state, 8, NCFG_SNMP_FLAG_AUTH | NCFG_SNMP_FLAG_PRIV, 3, 1000, pdu,
		    scratch, NCFG_SNMP_DATAGRAM_MAX, out, NCFG_SNMP_MESSAGE_MAX, &start, err, sizeof(err));
		{
			size_t at;

			/* msgFlags, 04 01 03 (authPriv), said as 02: privacy alone. */
			for (at = start; at + 2u < start + length; at++) {
				if (out[at] == 0x04 && out[at + 1] == 0x01 && out[at + 2] == 0x03) {
					out[at + 2] = 0x02;
					break;
				}
			}
			check(!ncfg_snmp_message_decode(out + start, length, &message, err, sizeof(err)) &&
			        strstr(err, "privacy without authentication"),
			    "a message saying privacy without authentication is refused");
		}
	}
	free(pdu);
	free(back);
	free(scratch);
	free(out);
}

/*
 * An agent whose table under 1.3.6.1.4.1.99999 never ends: each get-bulk is
 * answered with as many bindings as were asked, each one past the last. The
 * child answers until nobody has asked for two seconds, so it ends by itself
 * whatever the parent does; the parent ends it too.
 */
static void endless_agent(int fd)
{
	uint8_t         *in = malloc(NCFG_SNMP_DATAGRAM_MAX);
	uint8_t         *out = malloc(NCFG_SNMP_MESSAGE_MAX);
	ncfg_snmp_pdu_t *pdu = malloc(sizeof(*pdu));

	for (;;) {
		struct pollfd       poller = { fd, POLLIN, 0 };
		struct sockaddr_in  from;
		socklen_t           from_length = sizeof(from);
		ncfg_snmp_message_t message;
		ncfg_snmp_oid_t     next;
		char                err[128];
		size_t              start = 0;
		size_t              length;
		ssize_t             got;
		int32_t             count;
		int32_t             at;

		if (!in || !out || !pdu || poll(&poller, 1, 2000) <= 0) {
			break;
		}
		got = recvfrom(fd, in, NCFG_SNMP_DATAGRAM_MAX, 0, (struct sockaddr *)&from, &from_length);
		if (got <= 0 || !ncfg_snmp_message_decode(in, (size_t)got, &message, err, sizeof(err)) ||
		    !ncfg_snmp_pdu_decode(message.data, message.data_length, pdu, err, sizeof(err)) ||
		    pdu->varbind_count != 1u) {
			continue;
		}
		next = pdu->varbinds[0].name;
		count = pdu->type == NCFG_SNMP_GET_BULK ? pdu->error_index : 1;
		if (count < 1 || count > (int32_t)NCFG_SNMP_VARBINDS_MAX) {
			count = 1;
		}
		if (next.length < 9u) {
			next.sub[next.length++] = 1u; /* the column */
			next.sub[next.length++] = 0u; /* and a row before the first */
		}
		pdu->type = NCFG_SNMP_RESPONSE;
		pdu->error_status = 0;
		pdu->error_index = 0;
		pdu->varbind_count = (size_t)count;
		for (at = 0; at < count; at++) {
			ncfg_snmp_varbind_t *one = &pdu->varbinds[at];

			next.sub[next.length - 1u]++;
			memset(one, 0, sizeof(*one));
			one->name = next;
			one->type = NCFG_SNMP_INTEGER;
			one->integer = 1;
		}
		length = ncfg_snmp_v2c_encode(message.community, message.community_length, pdu, out,
		    NCFG_SNMP_MESSAGE_MAX, &start);
		if (length) {
			(void)sendto(fd, out + start, length, 0, (struct sockaddr *)&from, from_length);
		}
	}
	free(in);
	free(out);
	free(pdu);
}

static int count_each(void *context, const ncfg_snmp_varbind_t *varbind)
{
	size_t *count = context;

	(void)varbind;
	/* Twice the walk's ceiling, and the walk is not bounded: stop it here
	 * rather than wait for an agent that will not end. */
	return ++*count < 2u * NCFG_SNMP_WALK_MAX;
}

static void endless_walk(void)
{
	struct sockaddr_in   address;
	socklen_t            address_length = sizeof(address);
	ncfg_snmp_config_t   config;
	ncfg_snmp_session_t *session;
	ncfg_snmp_oid_t      root = oid("1.3.6.1.4.1.99999");
	char                 err[256] = "";
	size_t               count = 0;
	int                  fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int                  walked;
	pid_t                child;

	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    getsockname(fd, (struct sockaddr *)&address, &address_length) != 0) {
		check(0, "a loopback socket for an agent");
		return;
	}
	child = fork();
	if (child == 0) {
		endless_agent(fd);
		_exit(0);
	}
	close(fd);
	if (child < 0) {
		check(0, "an agent forked");
		return;
	}
	memset(&config, 0, sizeof(config));
	config.host = "127.0.0.1";
	config.port = ntohs(address.sin_port);
	config.version = 2;
	config.community = (const uint8_t *)"public";
	config.community_length = 6u;
	config.timeout_ms = 2000;
	config.retries = -1;
	session = ncfg_snmp_open(&config, err, sizeof(err));
	walked = session && ncfg_snmp_walk(session, &root, count_each, &count, err, sizeof(err));
	check(session && !walked && count == NCFG_SNMP_WALK_MAX && strstr(err, "does not end"),
	    "a walk of a table that never ends is refused at its ceiling");
	if (!session || walked || count != NCFG_SNMP_WALK_MAX) {
		printf("  read %zu bindings: %s\n", count, err);
	}
	ncfg_snmp_close(session);
	kill(child, SIGTERM);
	(void)waitpid(child, NULL, 0);
}

/* RFC 3414 3.2 step 7b's rule alone, at its edges. */
static void timeliness_rule(void)
{
	static const struct {
		int32_t     boots, latest, time_now;   /* what we know */
		int32_t     message_boots, message_time;
		int         timely, updated;
		int32_t     after_boots, after_latest;
		const char *what;
	} cases[] = {
		{ 5, 1000, 1000, 5, 850, 1, 0, 5, 1000, "a time 150 s behind is in the window" },
		{ 5, 1000, 1000, 5, 849, 0, 0, 5, 1000, "a time 151 s behind is not" },
		{ 5, 1000, 1000, 5, 1001, 1, 1, 5, 1001, "a later time is learned" },
		{ 5, 1000, 1300, 5, 1100, 1, 1, 5, 1100,
		    "a time past the latest received is learned, though behind our reckoning" },
		{ 5, 1000, 1300, 5, 999, 0, 0, 5, 1000,
		    "a time 301 s behind our reckoning is out, though 1 s behind the latest" },
		{ 5, 1000, 1000, 6, 0, 1, 1, 6, 0, "a later boots is learned, its time with it" },
		{ 5, 1000, 1000, 4, 5000, 0, 0, 5, 1000, "a lower boots is out, whatever its time" },
		{ 5, 1000, 1000, INT32_MAX, 0, 0, 1, INT32_MAX, 0,
		    "boots 2147483647 is learned, and is out" },
		{ INT32_MAX, 10, 10, INT32_MAX, 20, 0, 1, INT32_MAX, 20,
		    "at boots 2147483647 nothing is in the window" },
		{ 5, 1000, 1000, -1, 1000, 0, 0, 5, 1000, "a negative boots is out, and taught nothing" },
		{ 5, 1000, 1000, 6, -1, 0, 0, 5, 1000, "a negative time is out, and taught nothing" },
	};
	size_t at;

	for (at = 0; at < sizeof(cases) / sizeof(cases[0]); at++) {
		ncfg_snmp_engine_clock_t clock;
		const char              *why = "";
		int                      updated = -1;
		int                      timely;
		char                     what[96];

		clock.boots = cases[at].boots;
		clock.latest = cases[at].latest;
		clock.time_now = cases[at].time_now;
		timely = ncfg_snmp_usm_timely(&clock, cases[at].message_boots, cases[at].message_time,
		    &updated, &why);
		snprintf(what, sizeof(what), "RFC 3414 3.2 7b: %s", cases[at].what);
		check(timely == cases[at].timely && updated == cases[at].updated &&
		        clock.boots == cases[at].after_boots && clock.latest == cases[at].after_latest &&
		        (timely ? why == NULL : why != NULL),
		    what);
	}
}

/*
 * RFC 3414 3.2 step 7b on our side: an agent on loopback that answers each
 * authenticated request from a script, under the boots and time the script
 * gives, so that each of the rule's cases can be put to a real session. A
 * Response's value says the boots and time the request carried, which is how
 * a test sees what the session believes of the agent's clock. Discovery says
 * boots 5, time 1000. The child ends by itself two seconds after the last
 * request, and the parent ends it too.
 */
#define TIMELY_PASSWORD "timeliness-pass"

typedef struct {
	int         report;   /* a usmStatsNotInTimeWindows Report, else a Response */
	int32_t     boots;
	int32_t     time;
	const char *tag;
} timely_reply_t;

typedef struct {
	size_t         count;
	timely_reply_t replies[2];
} timely_step_t;

static const uint8_t timely_engine[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x0a, 0x0b, 0x0c, 0x0d };

static void timely_agent(int fd, const timely_step_t *steps, size_t step_count)
{
	uint8_t         *in = malloc(NCFG_SNMP_DATAGRAM_MAX);
	uint8_t         *out = malloc(NCFG_SNMP_MESSAGE_MAX);
	uint8_t         *scratch = malloc(NCFG_SNMP_DATAGRAM_MAX);
	ncfg_snmp_pdu_t *pdu = malloc(sizeof(*pdu));
	ncfg_snmp_usm_t  state;
	ncfg_snmp_usm_t  discovery;
	size_t           asked = 0;
	char             err[200];

	memset(&state, 0, sizeof(state));
	snprintf(state.user, sizeof(state.user), "ncfg");
	state.auth = NCFG_SNMP_AUTH_SHA256;
	memcpy(state.engine_id, timely_engine, sizeof(timely_engine));
	state.engine_id_length = sizeof(timely_engine);
	discovery = state;
	discovery.user[0] = '\0';
	discovery.auth = NCFG_SNMP_AUTH_NONE;
	if (!ncfg_snmp_localize_key(state.auth, (const uint8_t *)TIMELY_PASSWORD,
	        sizeof(TIMELY_PASSWORD) - 1u, state.engine_id, state.engine_id_length, state.auth_key, err,
	        sizeof(err))) {
		goto out;
	}
	for (;;) {
		struct pollfd       poller = { fd, POLLIN, 0 };
		struct sockaddr_in  from;
		socklen_t           from_length = sizeof(from);
		ncfg_snmp_message_t message;
		size_t              start = 0;
		size_t              length;
		ssize_t             got;
		size_t              at;

		if (!in || !out || !scratch || !pdu || poll(&poller, 1, 2000) <= 0) {
			break;
		}
		got = recvfrom(fd, in, NCFG_SNMP_DATAGRAM_MAX, 0, (struct sockaddr *)&from, &from_length);
		if (got <= 0 || !ncfg_snmp_message_decode(in, (size_t)got, &message, err, sizeof(err))) {
			continue;
		}
		if (message.engine_id_length == 0u) {
			/* Discovery: usmStatsUnknownEngineIDs.0, in clear, with our clock. */
			const uint8_t *context;
			size_t         context_length;

			if (!ncfg_snmp_scoped_pdu_decode(message.data, message.data_length, &context,
			        &context_length, pdu, err, sizeof(err))) {
				continue;
			}
			pdu->type = NCFG_SNMP_REPORT;
			pdu->varbind_count = 1;
			memset(&pdu->varbinds[0], 0, sizeof(pdu->varbinds[0]));
			pdu->varbinds[0].name = oid("1.3.6.1.6.3.15.1.1.4.0");
			pdu->varbinds[0].type = NCFG_SNMP_COUNTER32;
			pdu->varbinds[0].counter = 1;
			length = ncfg_snmp_usm_wrap(&discovery, message.msg_id, 0u, 5, 1000, pdu, scratch,
			    NCFG_SNMP_DATAGRAM_MAX, out, NCFG_SNMP_MESSAGE_MAX, &start, err, sizeof(err));
			if (length) {
				(void)sendto(fd, out + start, length, 0, (struct sockaddr *)&from, from_length);
			}
			continue;
		}
		if (!ncfg_snmp_usm_unwrap(&state, in, (size_t)got, &message, scratch, NCFG_SNMP_DATAGRAM_MAX,
		        pdu, err, sizeof(err)) ||
		    pdu->varbind_count != 1u || asked >= step_count) {
			continue;
		}
		for (at = 0; at < steps[asked].count; at++) {
			const timely_reply_t *reply = &steps[asked].replies[at];
			ncfg_snmp_varbind_t  *one = &pdu->varbinds[0];
			const ncfg_snmp_oid_t name = one->name;

			memset(one, 0, sizeof(*one));
			if (reply->report) {
				pdu->type = NCFG_SNMP_REPORT;
				one->name = oid("1.3.6.1.6.3.15.1.1.2.0");
				one->type = NCFG_SNMP_COUNTER32;
				one->counter = 1;
			} else {
				pdu->type = NCFG_SNMP_RESPONSE;
				one->name = name;
				one->type = NCFG_SNMP_OCTET_STRING;
				one->bytes_length = (size_t)snprintf((char *)one->bytes, sizeof(one->bytes),
				    "%s b=%d t=%d", reply->tag, message.engine_boots, message.engine_time);
			}
			pdu->error_status = 0;
			pdu->error_index = 0;
			length = ncfg_snmp_usm_wrap(&state, message.msg_id, NCFG_SNMP_FLAG_AUTH, reply->boots,
			    reply->time, pdu, scratch, NCFG_SNMP_DATAGRAM_MAX, out, NCFG_SNMP_MESSAGE_MAX, &start,
			    err, sizeof(err));
			if (length) {
				(void)sendto(fd, out + start, length, 0, (struct sockaddr *)&from, from_length);
			}
		}
		asked++;
	}
out:
	free(in);
	free(out);
	free(scratch);
	free(pdu);
}

/* A session with an agent forked to follow STEPS, the first of which answers
 * the session's own first request. NULL with ERR. */
static ncfg_snmp_session_t *timely_open(const timely_step_t *steps, size_t count, pid_t *child,
    char *err, size_t err_size)
{
	struct sockaddr_in  address;
	socklen_t           address_length = sizeof(address);
	ncfg_snmp_config_t  config;
	int                 fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	*child = -1;
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    getsockname(fd, (struct sockaddr *)&address, &address_length) != 0) {
		snprintf(err, err_size, "no loopback socket for an agent");
		return NULL;
	}
	*child = fork();
	if (*child == 0) {
		timely_agent(fd, steps, count);
		_exit(0);
	}
	close(fd);
	if (*child < 0) {
		snprintf(err, err_size, "no agent forked");
		return NULL;
	}
	memset(&config, 0, sizeof(config));
	config.host = "127.0.0.1";
	config.port = ntohs(address.sin_port);
	config.version = 3;
	config.user = "ncfg";
	config.auth = NCFG_SNMP_AUTH_SHA256;
	config.auth_password = (const uint8_t *)TIMELY_PASSWORD;
	config.auth_password_length = sizeof(TIMELY_PASSWORD) - 1u;
	config.timeout_ms = 400;
	config.retries = -1;
	return ncfg_snmp_open(&config, err, err_size);
}

static void timely_close(ncfg_snmp_session_t *session, pid_t child)
{
	ncfg_snmp_close(session);
	if (child > 0) {
		kill(child, SIGTERM);
		(void)waitpid(child, NULL, 0);
	}
}

/* One get of sysDescr.0: 1 with the answer's text in VALUE, or 0 with ERR. */
static int timely_get(ncfg_snmp_session_t *session, char *value, size_t value_size, char *err,
    size_t err_size)
{
	ncfg_snmp_oid_t  name = oid("1.3.6.1.2.1.1.1.0");
	ncfg_snmp_pdu_t *answer = malloc(sizeof(*answer));
	int              ok = answer && ncfg_snmp_get(session, &name, 1u, answer, err, err_size) &&
	    answer->varbind_count == 1u && answer->varbinds[0].type == NCFG_SNMP_OCTET_STRING;

	value[0] = '\0';
	if (ok) {
		snprintf(value, value_size, "%.*s", (int)answer->varbinds[0].bytes_length,
		    (const char *)answer->varbinds[0].bytes);
	}
	free(answer);
	return ok;
}

/* The time a value of timely_agent's says the request carried, or -1. */
static long timely_time(const char *value, int32_t boots)
{
	char  want[32];
	const char *at;

	snprintf(want, sizeof(want), " b=%d t=", boots);
	at = strstr(value, want);
	return at ? strtol(at + strlen(want), NULL, 10) : -1L;
}

static void timeliness(void)
{
	static const timely_reply_t opened = { 0, 5, 1000, "open" };
	ncfg_snmp_session_t *session;
	pid_t                child;
	char                 err[300] = "";
	char                 value[200] = "";
	int                  ok;
	long                 seen;

	{
		/* A lower boots is an old message: waited past, the right one read. */
		const timely_step_t steps[] = {
			{ 1, { opened } },
			{ 2, { { 0, 4, 1000, "stale" }, { 0, 5, 1000, "fresh" } } },
		};

		session = timely_open(steps, 2, &child, err, sizeof(err));
		ok = session && timely_get(session, value, sizeof(value), err, sizeof(err));
		check(ok && strncmp(value, "fresh", 5) == 0,
		    "an answer of a lower boots than the agent's is refused, the next read");
		if (!ok || strncmp(value, "fresh", 5) != 0) {
			printf("  (read `%s`: %s)\n", value, err);
		}
		timely_close(session, child);
	}
	{
		/* The same boots and a time over 150 s behind: refused. */
		const timely_step_t steps[] = {
			{ 1, { opened } },
			{ 2, { { 0, 5, 800, "stale" }, { 0, 5, 1000, "fresh" } } },
		};

		session = timely_open(steps, 2, &child, err, sizeof(err));
		ok = session && timely_get(session, value, sizeof(value), err, sizeof(err));
		check(ok && strncmp(value, "fresh", 5) == 0,
		    "an answer 200 s behind the agent's time is refused, the next read");
		if (!ok || strncmp(value, "fresh", 5) != 0) {
			printf("  (read `%s`: %s)\n", value, err);
		}
		timely_close(session, child);
	}
	{
		/* Boots at its ceiling: the agent's clock is latched, nothing is timely. */
		const timely_step_t steps[] = {
			{ 1, { opened } },
			{ 1, { { 0, INT32_MAX, 1000, "latched" } } },
		};

		session = timely_open(steps, 2, &child, err, sizeof(err));
		ok = session && timely_get(session, value, sizeof(value), err, sizeof(err));
		check(session && !ok && strstr(err, "time window"),
		    "an answer of boots 2147483647 is refused, and the failure says why");
		if (ok || !strstr(err, "time window")) {
			printf("  (read `%s`: %s)\n", value, err);
		}
		timely_close(session, child);
	}
	{
		/* An older answer in the window is read and teaches nothing; a newer
		 * one moves our reckoning. */
		const timely_step_t steps[] = {
			{ 1, { opened } },
			{ 1, { { 0, 5, 900, "older" } } },
			{ 1, { { 0, 5, 1200, "echo" } } },
			{ 1, { { 0, 5, 1200, "echo" } } },
		};

		session = timely_open(steps, 4, &child, err, sizeof(err));
		ok = session && timely_get(session, value, sizeof(value), err, sizeof(err));
		check(ok && strncmp(value, "older", 5) == 0, "an answer 100 s behind is in the window");
		ok = ok && timely_get(session, value, sizeof(value), err, sizeof(err));
		seen = timely_time(value, 5);
		check(ok && seen >= 1000 && seen <= 1003,
		    "  and does not set our reckoning of the agent's time back");
		if (!ok || seen < 1000 || seen > 1003) {
			printf("  (read `%s`: %s)\n", value, err);
		}
		ok = ok && timely_get(session, value, sizeof(value), err, sizeof(err));
		seen = timely_time(value, 5);
		check(ok && seen >= 1200 && seen <= 1203, "an answer 200 s ahead sets our reckoning forward");
		if (!ok || seen < 1200 || seen > 1203) {
			printf("  (read `%s`: %s)\n", value, err);
		}
		timely_close(session, child);
	}
	{
		/* notInTimeWindow from an agent that rebooted: resync from it, send again. */
		const timely_step_t steps[] = {
			{ 1, { opened } },
			{ 1, { { 1, 6, 50, NULL } } },
			{ 1, { { 0, 6, 50, "echo" } } },
		};

		session = timely_open(steps, 3, &child, err, sizeof(err));
		ok = session && timely_get(session, value, sizeof(value), err, sizeof(err));
		seen = timely_time(value, 6);
		check(ok && seen >= 50 && seen <= 53,
		    "a notInTimeWindow Report of a newer boots resyncs, and the request goes again");
		if (!ok || seen < 50 || seen > 53) {
			printf("  (read `%s`: %s)\n", value, err);
		}
		timely_close(session, child);
	}
	{
		/* notInTimeWindow of an older boots is itself out of the window: no resync. */
		const timely_step_t steps[] = {
			{ 1, { opened } },
			{ 1, { { 1, 4, 50, NULL } } },
			{ 1, { { 0, 4, 50, "resent" } } },
		};

		session = timely_open(steps, 3, &child, err, sizeof(err));
		ok = session && timely_get(session, value, sizeof(value), err, sizeof(err));
		check(session && !ok && strstr(err, "time window"),
		    "a notInTimeWindow Report of a lower boots is refused, not resynced from");
		if (ok || !strstr(err, "time window")) {
			printf("  (read `%s`: %s)\n", value, err);
		}
		timely_close(session, child);
	}
}

int main(void)
{
	oids();
	encoding();
	netsnmp_bytes();
	refusals();
	keys();
	usm();
	endless_walk();
	timeliness_rule();
	timeliness();
	if (failures) {
		printf("snmp_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("snmp_test: all checks passed\n");
	return 0;
}
