/*
 * SNMP as a manager (RFC 3416, 3412, 3414, 3826, 7860), the engine netcfgd
 * configures switches through (project.md 10.1116).
 *
 * WHAT IS HERE
 *   The BER of SNMP's subset of ASN.1 and its PDUs; the v2c message (a
 *   community) and the v3 message under the User-based Security Model: engine
 *   discovery, password-to-key and key localization, HMAC-SHA-96 and RFC 7860's
 *   SHA-2 authentication, RFC 3826's AES-128-CFB privacy; and a client over UDP
 *   that gets, walks and sets.
 * WHAT IS NOT
 *   Any MIB. What a switch's tables mean is the switch model's, above this.
 *   Nor MD5 or DES, which USM still names: refused by name, as a configuration
 *   asking for them is asking for no security worth the word. Nor an agent,
 *   traps or informs.
 * THE ATTACKS IT IS WRITTEN AGAINST
 *   **Every length is the datagram's, bounded**: definite lengths only, a
 *   nesting depth, an OID of at most NCFG_SNMP_OID_MAX subidentifiers, a value of
 *   at most NCFG_SNMP_VALUE_MAX bytes, at most NCFG_SNMP_VARBINDS_MAX bindings,
 *   and nothing allocated by what a length claims. **A v3 answer is believed
 *   only at the security level asked for**: its digest checked in constant
 *   time over the message as it arrived, its msgID and request-id ours, its
 *   engine the one discovered; an unauthenticated Report is read for the error
 *   it names and never as data.
 */
#ifndef NCFG_SNMP_H
#define NCFG_SNMP_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_SNMP_OID_MAX      128u
#define NCFG_SNMP_VALUE_MAX    2048u
#define NCFG_SNMP_VARBINDS_MAX 64u
/* The largest message this manager sends, and the msgMaxSize it says. */
#define NCFG_SNMP_MESSAGE_MAX  16384u
/* The largest datagram it reads: UDP's own ceiling over IPv4. */
#define NCFG_SNMP_DATAGRAM_MAX 65507u
#define NCFG_SNMP_ENGINE_ID_MAX 32u
#define NCFG_SNMP_NAME_MAX      32u
#define NCFG_SNMP_DIGEST_MAX    64u
/* The most bindings one walk reads. The largest table netcfgd walks is a
 * switch's dot1qVlanStaticTable, 4094 VLANs by five columns; an agent whose
 * table never ends (a broken one, or one lying) is refused here rather than
 * walked for ever on the apply that asked (10.1132). */
#define NCFG_SNMP_WALK_MAX      65536u

/* The types a binding may carry (RFC 2578, RFC 3416 3). */
#define NCFG_SNMP_INTEGER          0x02u
#define NCFG_SNMP_OCTET_STRING     0x04u
#define NCFG_SNMP_NULL             0x05u
#define NCFG_SNMP_OBJECT_ID        0x06u
#define NCFG_SNMP_IP_ADDRESS       0x40u
#define NCFG_SNMP_COUNTER32        0x41u
#define NCFG_SNMP_GAUGE32          0x42u
#define NCFG_SNMP_TIMETICKS        0x43u
#define NCFG_SNMP_OPAQUE           0x44u
#define NCFG_SNMP_COUNTER64        0x46u
#define NCFG_SNMP_NO_SUCH_OBJECT   0x80u
#define NCFG_SNMP_NO_SUCH_INSTANCE 0x81u
#define NCFG_SNMP_END_OF_MIB_VIEW  0x82u

/* The PDUs. */
#define NCFG_SNMP_GET      0xa0u
#define NCFG_SNMP_GET_NEXT 0xa1u
#define NCFG_SNMP_RESPONSE 0xa2u
#define NCFG_SNMP_SET      0xa3u
#define NCFG_SNMP_GET_BULK 0xa5u
#define NCFG_SNMP_REPORT   0xa8u

/* errorStatus (RFC 3416 3). */
#define NCFG_SNMP_NO_ERROR    0
#define NCFG_SNMP_NOT_WRITABLE 17

typedef struct {
	uint32_t sub[NCFG_SNMP_OID_MAX];
	size_t   length;
} ncfg_snmp_oid_t;

/* One binding: a name and a value of `type`. An INTEGER is in `integer`; a
 * Counter32, Gauge32, TimeTicks or Counter64 in `counter`; an OCTET STRING,
 * IpAddress or Opaque in `bytes`; an OBJECT IDENTIFIER in `oid`. NULL and the
 * three exceptions carry nothing. */
typedef struct {
	ncfg_snmp_oid_t name;
	uint8_t         type;
	int64_t         integer;
	uint64_t        counter;
	uint8_t         bytes[NCFG_SNMP_VALUE_MAX];
	size_t          bytes_length;
	ncfg_snmp_oid_t oid;
} ncfg_snmp_varbind_t;

/* A PDU. In a GetBulkRequest `error_status` is non-repeaters and
 * `error_index` max-repetitions, as on the wire. Large: on the heap. */
typedef struct {
	uint8_t             type;
	int32_t             request_id;
	int32_t             error_status;
	int32_t             error_index;
	size_t              varbind_count;
	ncfg_snmp_varbind_t varbinds[NCFG_SNMP_VARBINDS_MAX];
} ncfg_snmp_pdu_t;

/* ---- OIDs ---- */

/* "1.3.6.1.2.1.1.1.0", with or without a leading dot. 1, or 0 with ERR. */
int  ncfg_snmp_oid_parse(const char *text, ncfg_snmp_oid_t *out, char *err, size_t err_size);
/* Dotted, into OUT; truncated with "..." where it does not fit. */
void ncfg_snmp_oid_format(const ncfg_snmp_oid_t *oid, char *out, size_t out_size);
/* Whether OID is ROOT or below it. */
int  ncfg_snmp_oid_under(const ncfg_snmp_oid_t *oid, const ncfg_snmp_oid_t *root);
/* -1, 0 or 1, in the lexicographic order a walk goes in. */
int  ncfg_snmp_oid_compare(const ncfg_snmp_oid_t *a, const ncfg_snmp_oid_t *b);

/* A binding's value as text, for logs and the CLI: a string as itself where it
 * is printable, else hex. */
void ncfg_snmp_value_format(const ncfg_snmp_varbind_t *varbind, char *out, size_t out_size);
/* errorStatus by its RFC 3416 name, "genErr" style; "error N" beyond them. */
const char *ncfg_snmp_error_name(int32_t error_status);

/* ---- BER (the engine's own; public for the tests and the fuzz target) ---- */

/* A PDU in BER. Returns the length written at the END of OUT (BER is written
 * from the back), and sets *START to where it begins; 0 where it does not fit. */
size_t ncfg_snmp_pdu_encode(const ncfg_snmp_pdu_t *pdu, uint8_t *out, size_t out_size, size_t *start);
/* A PDU from BER, all of DATA. 1, or 0 with ERR. */
int ncfg_snmp_pdu_decode(const uint8_t *data, size_t length, ncfg_snmp_pdu_t *out, char *err,
    size_t err_size);

/* A v2c message: version 1, COMMUNITY, PDU. As ncfg_snmp_pdu_encode. */
size_t ncfg_snmp_v2c_encode(const uint8_t *community, size_t community_length,
    const ncfg_snmp_pdu_t *pdu, uint8_t *out, size_t out_size, size_t *start);

/* The parts of a received message, before any security is applied. Pointers
 * into the datagram, which must outlive this. */
typedef struct {
	int32_t        version;          /* 1 for v2c, 3 */
	/* v2c */
	const uint8_t *community;
	size_t         community_length;
	/* v3's header and USM's parameters */
	int32_t        msg_id;
	int32_t        msg_max_size;
	uint8_t        msg_flags;
	int32_t        security_model;
	const uint8_t *engine_id;
	size_t         engine_id_length;
	int32_t        engine_boots;
	int32_t        engine_time;
	const uint8_t *user;
	size_t         user_length;
	const uint8_t *auth_params;      /* where in the datagram, for the digest */
	size_t         auth_params_length;
	const uint8_t *priv_params;
	size_t         priv_params_length;
	/* The scoped PDU's BER where it is in clear, or the encrypted octets. */
	const uint8_t *data;
	size_t         data_length;
	int            data_encrypted;
} ncfg_snmp_message_t;

#define NCFG_SNMP_FLAG_AUTH       0x01u
#define NCFG_SNMP_FLAG_PRIV       0x02u
#define NCFG_SNMP_FLAG_REPORTABLE 0x04u

/* A message's frame. For v2c `data` is the PDU's BER; for v3 the scoped PDU's
 * or its ciphertext. 1, or 0 with ERR. */
int ncfg_snmp_message_decode(const uint8_t *data, size_t length, ncfg_snmp_message_t *out, char *err,
    size_t err_size);
/* A scoped PDU's three parts: the context engine and name (pointers into
 * DATA) and the PDU. 1, or 0 with ERR. */
int ncfg_snmp_scoped_pdu_decode(const uint8_t *data, size_t length, const uint8_t **context_engine,
    size_t *context_engine_length, ncfg_snmp_pdu_t *pdu, char *err, size_t err_size);

/* ---- USM ---- */

typedef enum {
	NCFG_SNMP_AUTH_NONE = 0,
	NCFG_SNMP_AUTH_SHA1,   /* usmHMACSHAAuthProtocol, 96 bits of HMAC-SHA-1 */
	NCFG_SNMP_AUTH_SHA224, /* RFC 7860's, 128 bits */
	NCFG_SNMP_AUTH_SHA256, /* 192 bits */
	NCFG_SNMP_AUTH_SHA384, /* 256 bits */
	NCFG_SNMP_AUTH_SHA512  /* 384 bits */
} ncfg_snmp_auth_t;

typedef enum {
	NCFG_SNMP_PRIV_NONE = 0,
	NCFG_SNMP_PRIV_AES128 /* usmAesCfb128Protocol, RFC 3826 */
} ncfg_snmp_priv_t;

/* "SHA", "SHA-1", "SHA-224", ... as net-snmp's options name them, case
 * ignored; "MD5" refused by name. 1, or 0 with ERR. */
int ncfg_snmp_auth_parse(const char *name, ncfg_snmp_auth_t *out, char *err, size_t err_size);
/* "AES" or "AES-128"; "DES", "3DES" and the 192/256 drafts refused. */
int ncfg_snmp_priv_parse(const char *name, ncfg_snmp_priv_t *out, char *err, size_t err_size);
const char *ncfg_snmp_auth_name(ncfg_snmp_auth_t auth);
/* The digest's full length, and the truncated length USM puts on the wire. */
size_t ncfg_snmp_auth_digest_length(ncfg_snmp_auth_t auth);
size_t ncfg_snmp_auth_mac_length(ncfg_snmp_auth_t auth);

/* RFC 3414 A.2's password-to-key, then its localization to ENGINE_ID: the
 * key a user's password is for one engine. OUT holds
 * ncfg_snmp_auth_digest_length(AUTH) bytes. A password under 8 bytes is
 * refused, as RFC 3414 11.2 has it. 1, or 0 with ERR. */
int ncfg_snmp_localize_key(ncfg_snmp_auth_t auth, const uint8_t *password, size_t password_length,
    const uint8_t *engine_id, size_t engine_id_length, uint8_t *out, char *err, size_t err_size);

/* ---- The client ---- */

typedef struct {
	const char       *host;           /* an address or a name */
	uint16_t          port;           /* 0 for 161 */
	int               version;        /* 2 (v2c) or 3 */
	/* v2c */
	const uint8_t    *community;
	size_t            community_length;
	/* v3: a user and, for authNoPriv and authPriv, its passwords' bytes, as
	 * the caller read them from its secrets. Copied; the copies are zeroed on
	 * close. */
	const char       *user;
	ncfg_snmp_auth_t  auth;
	const uint8_t    *auth_password;
	size_t            auth_password_length;
	ncfg_snmp_priv_t  priv;
	const uint8_t    *priv_password;
	size_t            priv_password_length;
	/* Each request waits timeout_ms (0: 2000), and is sent at most
	 * 1 + retries times (0: 2 retries; negative: none, at most 10). */
	int               timeout_ms;
	int               retries;
} ncfg_snmp_config_t;

typedef struct ncfg_snmp_session ncfg_snmp_session_t;

/* A session to one agent. For v3 this discovers the engine and localizes the
 * keys, so it is where a wrong user or password is first said. NULL with ERR. */
ncfg_snmp_session_t *ncfg_snmp_open(const ncfg_snmp_config_t *config, char *err, size_t err_size);
void                 ncfg_snmp_close(ncfg_snmp_session_t *session);

/* Each returns 1 with the agent's Response in *OUT, or 0 with ERR. A Response
 * with an errorStatus is returned as 1 and its status left in OUT for the
 * caller: a set's "inconsistentValue at binding 2" is the answer, not a
 * failure to get one. ncfg_snmp_response_error renders it. */
int ncfg_snmp_get(ncfg_snmp_session_t *session, const ncfg_snmp_oid_t *names, size_t count,
    ncfg_snmp_pdu_t *out, char *err, size_t err_size);
int ncfg_snmp_get_next(ncfg_snmp_session_t *session, const ncfg_snmp_oid_t *names, size_t count,
    ncfg_snmp_pdu_t *out, char *err, size_t err_size);
int ncfg_snmp_get_bulk(ncfg_snmp_session_t *session, int32_t non_repeaters, int32_t max_repetitions,
    const ncfg_snmp_oid_t *names, size_t count, ncfg_snmp_pdu_t *out, char *err, size_t err_size);
/* One SetRequest with every binding in it: the agent applies all or none
 * (RFC 3416 4.2.5). */
int ncfg_snmp_set(ncfg_snmp_session_t *session, const ncfg_snmp_varbind_t *bindings, size_t count,
    ncfg_snmp_pdu_t *out, char *err, size_t err_size);

/* A Response's errorStatus as "notWritable at binding 2 (1.3.6.1...)", into
 * ERR; 0 where there is none, 1 where there is. */
int ncfg_snmp_response_error(const ncfg_snmp_pdu_t *response, char *err, size_t err_size);

/* Every binding under ROOT, in order, to EACH; it returns 0 to stop early.
 * GetBulk, or GetNext where the agent refuses it. A walk that goes backwards
 * or stands still, or runs past NCFG_SNMP_WALK_MAX bindings, is refused
 * rather than followed. 1 at the end of the subtree, or 0 with ERR. */
typedef int (*ncfg_snmp_each_t)(void *context, const ncfg_snmp_varbind_t *varbind);
int ncfg_snmp_walk(ncfg_snmp_session_t *session, const ncfg_snmp_oid_t *root, ncfg_snmp_each_t each,
    void *context, char *err, size_t err_size);

/* What the session discovered, for logs and tests: the engine's ID, its boots
 * and time when last heard. */
size_t ncfg_snmp_engine_id(const ncfg_snmp_session_t *session, uint8_t *out, size_t out_size);

#endif /* NCFG_SNMP_H */
