/*
 * usm_internal.h -- USM's state for one user at one engine, and its two steps.
 */
#ifndef NCFG_SNMP_USM_INTERNAL_H
#define NCFG_SNMP_USM_INTERNAL_H

#include "ncfg/snmp.h"

typedef struct {
	char             user[NCFG_SNMP_NAME_MAX + 1];
	ncfg_snmp_auth_t auth;
	ncfg_snmp_priv_t priv;
	uint8_t          engine_id[NCFG_SNMP_ENGINE_ID_MAX];
	size_t           engine_id_length;
	/* Localized to engine_id; the privacy key's first 16 octets are AES's. */
	uint8_t          auth_key[NCFG_SNMP_DIGEST_MAX];
	uint8_t          priv_key[NCFG_SNMP_DIGEST_MAX];
	uint64_t         salt;
} ncfg_snmp_usm_t;

/* A v3 message of PDU under FLAGS' security, into OUT from *START. SCRATCH
 * holds the scoped PDU on the way, and its ciphertext: twice the largest
 * message. Its length, or 0 with ERR. */
size_t ncfg_snmp_usm_wrap(ncfg_snmp_usm_t *usm, int32_t msg_id, uint8_t flags, int32_t boots,
    int32_t time_now, const ncfg_snmp_pdu_t *pdu, uint8_t *scratch, size_t scratch_size,
    uint8_t *out, size_t out_size, size_t *start, char *err, size_t err_size);

/* MESSAGE's PDU, decoded from DATAGRAM: its digest checked where its flags say
 * it has one, then decrypted where they say so. DATAGRAM is written to and
 * restored while the digest is computed. 1, or 0 with ERR. */
int ncfg_snmp_usm_unwrap(ncfg_snmp_usm_t *usm, uint8_t *datagram, size_t length,
    const ncfg_snmp_message_t *message, uint8_t *scratch, size_t scratch_size,
    ncfg_snmp_pdu_t *pdu, char *err, size_t err_size);

/* What a command generator knows of an authoritative engine's clock (RFC 3414
 * 2.3): its snmpEngineBoots, latestReceivedEngineTime, and snmpEngineTime as
 * reckoned at this moment from the latter. */
typedef struct {
	int32_t boots;
	int32_t latest;
	int32_t time_now;
} ncfg_snmp_engine_clock_t;

/* RFC 3414 3.2 step 7b, for an authenticated message of BOOTS and TIME_SAID
 * whose digest has been checked: CLOCK takes them where they are newer
 * (*UPDATED says so), then whether the message is in the time window. 1, or 0
 * with *WHY naming the condition that put it outside. */
int ncfg_snmp_usm_timely(ncfg_snmp_engine_clock_t *clock, int32_t boots, int32_t time_said,
    int *updated, const char **why);

#endif
