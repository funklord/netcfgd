/*
 * ber.c -- SNMP's BER, its PDUs and its two message frames (`ncfg/snmp.h`).
 *
 * WRITTEN FROM THE BACK
 *   A TLV's length is known only once its content is, so everything is written
 *   from the end of the buffer towards the front: the content, then its length,
 *   then its tag. Nothing is written twice and no length is guessed.
 *
 * READ STRICTLY
 *   Definite lengths only, of at most three length octets and never past what
 *   encloses them; a constructed value read only by the reader that expects it;
 *   integers in range for their type; an OID's subidentifiers in 32 bits and at
 *   most NCFG_SNMP_OID_MAX of them. Anything else is refused with what it was
 *   and where, since a switch answering garbage is something an operator has to
 *   be told about rather than have read as a value.
 */
#include "snmp_internal.h"

#include "ncfg/base.h"

#include <stddef.h>

#include <stdio.h>
#include <string.h>

#define TAG_SEQUENCE 0x30u
/* A PDU nests a message, a PDU, a list and a binding: 4, and the slack of a
 * scoped PDU and USM's parameters. */
#define DEPTH_MAX 8

/* ---------------------------------------------------------------- writer */

typedef struct {
	uint8_t *buf;
	size_t   pos;  /* the first byte written; writing moves it down */
	int      ok;
} writer_t;

static void put(writer_t *w, const void *bytes, size_t length)
{
	if (!w->ok || length > w->pos) {
		w->ok = 0;
		return;
	}
	w->pos -= length;
	if (length) {
		memcpy(w->buf + w->pos, bytes, length);
	}
}

static void put_byte(writer_t *w, uint8_t byte)
{
	put(w, &byte, 1u);
}

/* The tag and length of what was written since END. */
static void wrap(writer_t *w, uint8_t tag, size_t end)
{
	const size_t length = end - w->pos;

	if (length < 0x80u) {
		put_byte(w, (uint8_t)length);
	} else if (length <= 0xffu) {
		put_byte(w, (uint8_t)length);
		put_byte(w, 0x81u);
	} else if (length <= 0xffffu) {
		put_byte(w, (uint8_t)length);
		put_byte(w, (uint8_t)(length >> 8));
		put_byte(w, 0x82u);
	} else {
		put_byte(w, (uint8_t)length);
		put_byte(w, (uint8_t)(length >> 8));
		put_byte(w, (uint8_t)(length >> 16));
		put_byte(w, 0x83u);
	}
	put_byte(w, tag);
}

static void put_octets(writer_t *w, uint8_t tag, const uint8_t *bytes, size_t length)
{
	const size_t end = w->pos;

	put(w, bytes, length);
	wrap(w, tag, end);
}

/* An INTEGER, in its fewest two's-complement octets: stop once what is left
 * is only the sign the last octet written already carries. */
static void put_signed(writer_t *w, uint8_t tag, int64_t value)
{
	const size_t end = w->pos;
	uint64_t     rest = (uint64_t)value;
	const int    negative = value < 0;
	uint8_t      byte;

	for (;;) {
		byte = (uint8_t)(rest & 0xffu);
		put_byte(w, byte);
		rest = negative ? (rest >> 8) | (UINT64_C(0xff) << 56) : rest >> 8;
		if (!w->ok || (!negative && rest == 0u && !(byte & 0x80u)) ||
		    (negative && rest == UINT64_MAX && (byte & 0x80u))) {
			break;
		}
	}
	wrap(w, tag, end);
}

/* An unsigned value: a leading zero where its top bit is set. */
static void put_unsigned(writer_t *w, uint8_t tag, uint64_t value)
{
	const size_t end = w->pos;
	uint64_t     rest = value;

	do {
		put_byte(w, (uint8_t)(rest & 0xffu));
		rest >>= 8;
	} while (rest != 0u && w->ok);
	if (w->ok && (w->buf[w->pos] & 0x80u)) {
		put_byte(w, 0u);
	}
	wrap(w, tag, end);
}

static void put_oid(writer_t *w, const ncfg_snmp_oid_t *oid)
{
	const size_t end = w->pos;
	size_t       at;

	if (oid->length < 2u || oid->sub[0] > 2u || (oid->sub[0] < 2u && oid->sub[1] > 39u)) {
		w->ok = 0;
		return;
	}
	for (at = oid->length; at-- > 1u;) {
		uint32_t value = at == 1u ? oid->sub[0] * 40u + oid->sub[1] : oid->sub[at];
		uint8_t  low = 1;

		if (at == 1u && oid->sub[0] == 2u && oid->sub[1] > UINT32_MAX - 80u) {
			w->ok = 0;
			return;
		}
		do {
			put_byte(w, (uint8_t)((value & 0x7fu) | (low ? 0u : 0x80u)));
			value >>= 7;
			low = 0;
		} while (value != 0u);
	}
	wrap(w, NCFG_SNMP_OBJECT_ID, end);
}

static void put_varbind(writer_t *w, const ncfg_snmp_varbind_t *varbind)
{
	const size_t end = w->pos;

	switch (varbind->type) {
	case NCFG_SNMP_INTEGER:
		put_signed(w, NCFG_SNMP_INTEGER, varbind->integer);
		break;
	case NCFG_SNMP_OCTET_STRING:
	case NCFG_SNMP_IP_ADDRESS:
	case NCFG_SNMP_OPAQUE:
		if (varbind->bytes_length > NCFG_SNMP_VALUE_MAX ||
		    (varbind->type == NCFG_SNMP_IP_ADDRESS && varbind->bytes_length != 4u)) {
			w->ok = 0;
			return;
		}
		put_octets(w, varbind->type, varbind->bytes, varbind->bytes_length);
		break;
	case NCFG_SNMP_OBJECT_ID:
		put_oid(w, &varbind->oid);
		break;
	case NCFG_SNMP_COUNTER32:
	case NCFG_SNMP_GAUGE32:
	case NCFG_SNMP_TIMETICKS:
		if (varbind->counter > UINT32_MAX) {
			w->ok = 0;
			return;
		}
		put_unsigned(w, varbind->type, varbind->counter);
		break;
	case NCFG_SNMP_COUNTER64:
		put_unsigned(w, varbind->type, varbind->counter);
		break;
	case NCFG_SNMP_NULL:
	case NCFG_SNMP_NO_SUCH_OBJECT:
	case NCFG_SNMP_NO_SUCH_INSTANCE:
	case NCFG_SNMP_END_OF_MIB_VIEW:
		put_octets(w, varbind->type, NULL, 0u);
		break;
	default:
		w->ok = 0;
		return;
	}
	put_oid(w, &varbind->name);
	wrap(w, TAG_SEQUENCE, end);
}

static void put_pdu(writer_t *w, const ncfg_snmp_pdu_t *pdu)
{
	const size_t end = w->pos;
	size_t       list_end;
	size_t       at;

	if (pdu->varbind_count > NCFG_SNMP_VARBINDS_MAX) {
		w->ok = 0;
		return;
	}
	list_end = w->pos;
	for (at = pdu->varbind_count; at-- > 0u;) {
		put_varbind(w, &pdu->varbinds[at]);
	}
	wrap(w, TAG_SEQUENCE, list_end);
	put_signed(w, NCFG_SNMP_INTEGER, pdu->error_index);
	put_signed(w, NCFG_SNMP_INTEGER, pdu->error_status);
	put_signed(w, NCFG_SNMP_INTEGER, pdu->request_id);
	wrap(w, pdu->type, end);
}

size_t ncfg_snmp_pdu_encode(const ncfg_snmp_pdu_t *pdu, uint8_t *out, size_t out_size, size_t *start)
{
	writer_t w = { out, out_size, 1 };

	put_pdu(&w, pdu);
	if (!w.ok) {
		return 0u;
	}
	*start = w.pos;
	return out_size - w.pos;
}

size_t ncfg_snmp_v2c_encode(const uint8_t *community, size_t community_length,
    const ncfg_snmp_pdu_t *pdu, uint8_t *out, size_t out_size, size_t *start)
{
	writer_t     w = { out, out_size, 1 };
	const size_t end = w.pos;

	put_pdu(&w, pdu);
	put_octets(&w, NCFG_SNMP_OCTET_STRING, community, community_length);
	put_signed(&w, NCFG_SNMP_INTEGER, 1); /* version-2c is 1 (RFC 3416's SNMPv2-PDU in RFC 1901) */
	wrap(&w, TAG_SEQUENCE, end);
	if (!w.ok) {
		return 0u;
	}
	*start = w.pos;
	return out_size - w.pos;
}

/* The engine's v3 writer, for usm.c: the message whose scoped PDU (or its
 * ciphertext) is DATA, and where its auth parameters' zeroed octets landed. */
size_t ncfg_snmp_v3_encode(int32_t msg_id, uint8_t flags, const uint8_t *engine_id,
    size_t engine_id_length, int32_t boots, int32_t time_now, const char *user,
    size_t mac_length, const uint8_t *priv_params, size_t priv_params_length,
    const uint8_t *data, size_t data_length, int data_encrypted, uint8_t *out, size_t out_size,
    size_t *start, size_t *auth_at)
{
	static const uint8_t zeros[NCFG_SNMP_DIGEST_MAX];
	writer_t             w = { out, out_size, 1 };
	const size_t         end = w.pos;
	size_t               params_end;
	size_t               usm_end;
	size_t               global_end;
	size_t               auth_pos;

	if (mac_length > sizeof(zeros)) {
		return 0u;
	}
	if (data_encrypted) {
		put_octets(&w, NCFG_SNMP_OCTET_STRING, data, data_length);
	} else {
		put(&w, data, data_length);
	}
	/* msgSecurityParameters: an OCTET STRING whose content is USM's SEQUENCE. */
	params_end = w.pos;
	usm_end = w.pos;
	put_octets(&w, NCFG_SNMP_OCTET_STRING, priv_params, priv_params_length);
	{
		const size_t mac_end = w.pos;

		put(&w, zeros, mac_length);
		auth_pos = w.pos;
		wrap(&w, NCFG_SNMP_OCTET_STRING, mac_end);
	}
	put_octets(&w, NCFG_SNMP_OCTET_STRING, (const uint8_t *)user, user ? strlen(user) : 0u);
	put_signed(&w, NCFG_SNMP_INTEGER, time_now);
	put_signed(&w, NCFG_SNMP_INTEGER, boots);
	put_octets(&w, NCFG_SNMP_OCTET_STRING, engine_id, engine_id_length);
	wrap(&w, TAG_SEQUENCE, usm_end);
	wrap(&w, NCFG_SNMP_OCTET_STRING, params_end);
	/* msgGlobalData */
	global_end = w.pos;
	put_signed(&w, NCFG_SNMP_INTEGER, 3); /* USM */
	put_octets(&w, NCFG_SNMP_OCTET_STRING, &flags, 1u);
	put_signed(&w, NCFG_SNMP_INTEGER, (int64_t)NCFG_SNMP_MESSAGE_MAX);
	put_signed(&w, NCFG_SNMP_INTEGER, msg_id);
	wrap(&w, TAG_SEQUENCE, global_end);
	put_signed(&w, NCFG_SNMP_INTEGER, 3);
	wrap(&w, TAG_SEQUENCE, end);
	if (!w.ok) {
		return 0u;
	}
	*start = w.pos;
	*auth_at = auth_pos - w.pos;
	return out_size - w.pos;
}

/* A scoped PDU: the context engine and an empty context name, then the PDU. */
size_t ncfg_snmp_scoped_pdu_encode(const uint8_t *context_engine, size_t context_engine_length,
    const ncfg_snmp_pdu_t *pdu, uint8_t *out, size_t out_size, size_t *start)
{
	writer_t     w = { out, out_size, 1 };
	const size_t end = w.pos;

	put_pdu(&w, pdu);
	put_octets(&w, NCFG_SNMP_OCTET_STRING, NULL, 0u);
	put_octets(&w, NCFG_SNMP_OCTET_STRING, context_engine, context_engine_length);
	wrap(&w, TAG_SEQUENCE, end);
	if (!w.ok) {
		return 0u;
	}
	*start = w.pos;
	return out_size - w.pos;
}

/* ---------------------------------------------------------------- reader */

typedef struct {
	const uint8_t *data;
	size_t         at;
	size_t         end;
	char          *err;
	size_t         err_size;
	int            ok;
} reader_t;

static int fail(reader_t *r, const char *what)
{
	if (r->ok) {
		ncfg_error_set(r->err, r->err_size, "%s at byte %zu", what, r->at);
	}
	r->ok = 0;
	return 0;
}

/* A TLV's header: its tag, and a reader over its content. */
static int take(reader_t *r, uint8_t *tag, reader_t *content)
{
	size_t length;
	size_t octets;

	/* CONTENT is a failed reader until this succeeds, so a caller that
	 * carries its verdict after a failure reads a value this set. */
	*content = *r;
	content->end = r->at;
	content->ok = 0;
	if (!r->ok) {
		return 0;
	}
	if (r->end - r->at < 2u) {
		return fail(r, "a value is cut short");
	}
	*tag = r->data[r->at++];
	if ((*tag & 0x1fu) == 0x1fu) {
		return fail(r, "a multi-octet tag, which SNMP has none of");
	}
	length = r->data[r->at++];
	if (length == 0x80u) {
		return fail(r, "an indefinite length, which BER for SNMP forbids");
	}
	if (length & 0x80u) {
		octets = length & 0x7fu;
		if (octets > 3u) {
			return fail(r, "a length of more than three octets");
		}
		if (r->end - r->at < octets) {
			return fail(r, "a length is cut short");
		}
		length = 0;
		while (octets--) {
			length = length << 8 | r->data[r->at++];
		}
	}
	if (length > r->end - r->at) {
		return fail(r, "a length past what encloses it");
	}
	*content = *r;
	content->end = r->at + length;
	content->ok = 1;
	r->at += length;
	return 1;
}

static int expect(reader_t *r, uint8_t want, reader_t *content, const char *what)
{
	uint8_t tag;
	char    text[96];

	if (!take(r, &tag, content)) {
		return 0;
	}
	if (tag != want) {
		snprintf(text, sizeof(text), "%s has tag 0x%02x, not 0x%02x", what, tag, want);
		return fail(r, text);
	}
	return 1;
}

/* Where a nested reader failed, its parent has; the parent's verdict. Found by
 * the fuzzer: this once returned the child's, and a child `take` had not set,
 * after its parent failed, read as success. */
static int carry(reader_t *parent, const reader_t *child)
{
	if (!child->ok) {
		parent->ok = 0;
	}
	return parent->ok;
}

static int read_signed(reader_t *r, reader_t *content, int64_t low, int64_t high, int64_t *out,
    const char *what)
{
	size_t   length = content->end - content->at;
	uint64_t value;
	size_t   at;

	if (length == 0u || length > 8u) {
		return fail(r, what);
	}
	value = (content->data[content->at] & 0x80u) ? UINT64_MAX : 0u;
	for (at = content->at; at < content->end; at++) {
		value = value << 8 | content->data[at];
	}
	*out = (int64_t)value;
	if (*out < low || *out > high) {
		return fail(r, what);
	}
	return 1;
}

static int read_integer(reader_t *r, int32_t *out, const char *what)
{
	reader_t content;
	int64_t  value;

	if (!expect(r, NCFG_SNMP_INTEGER, &content, what) ||
	    !read_signed(r, &content, INT32_MIN, INT32_MAX, &value, what)) {
		return 0;
	}
	*out = (int32_t)value;
	return 1;
}

static int read_unsigned(reader_t *r, reader_t *content, uint64_t high, uint64_t *out)
{
	size_t   length = content->end - content->at;
	size_t   at = content->at;
	uint64_t value = 0;

	if (length == 0u || length > 9u || (content->data[at] & 0x80u)) {
		return fail(r, "an unsigned value that is empty, negative or too long");
	}
	if (length == 9u) {
		if (content->data[at] != 0u) {
			return fail(r, "an unsigned value past 64 bits");
		}
		at++;
	}
	for (; at < content->end; at++) {
		value = value << 8 | content->data[at];
	}
	if (value > high) {
		return fail(r, "an unsigned value past its type's range");
	}
	*out = value;
	return 1;
}

static int read_oid_content(reader_t *r, reader_t *content, ncfg_snmp_oid_t *out)
{
	uint64_t value = 0;
	size_t   digits = 0;

	out->length = 0;
	if (content->at == content->end) {
		return fail(r, "an empty OBJECT IDENTIFIER");
	}
	while (content->at < content->end) {
		const uint8_t byte = content->data[content->at++];

		if (digits == 0u && byte == 0x80u) {
			return fail(r, "a subidentifier with a leading zero octet");
		}
		value = value << 7 | (byte & 0x7fu);
		if (value > UINT32_MAX + 80ull) {
			return fail(r, "a subidentifier past 32 bits");
		}
		digits++;
		if (byte & 0x80u) {
			continue;
		}
		if (out->length == 0u) {
			const uint64_t first = value < 40u ? 0u : value < 80u ? 1u : 2u;

			if (value - first * 40u > UINT32_MAX) {
				return fail(r, "a subidentifier past 32 bits");
			}
			out->sub[0] = (uint32_t)first;
			out->sub[1] = (uint32_t)(value - first * 40u);
			out->length = 2;
		} else {
			if (value > UINT32_MAX) {
				return fail(r, "a subidentifier past 32 bits");
			}
			if (out->length >= NCFG_SNMP_OID_MAX) {
				return fail(r, "an OBJECT IDENTIFIER of more than 128 subidentifiers");
			}
			out->sub[out->length++] = (uint32_t)value;
		}
		value = 0;
		digits = 0;
	}
	if (digits != 0u) {
		return fail(r, "an OBJECT IDENTIFIER whose last subidentifier is cut short");
	}
	return 1;
}

static int read_varbind(reader_t *r, ncfg_snmp_varbind_t *out)
{
	reader_t binding;
	reader_t name;
	reader_t value;
	uint8_t  tag;

	memset(out, 0, sizeof(*out));
	if (!expect(r, TAG_SEQUENCE, &binding, "a binding") ||
	    !expect(&binding, NCFG_SNMP_OBJECT_ID, &name, "a binding's name") ||
	    !read_oid_content(&binding, &name, &out->name) || !take(&binding, &tag, &value)) {
		carry(r, &binding);
		return 0;
	}
	out->type = tag;
	switch (tag) {
	case NCFG_SNMP_INTEGER:
		if (!read_signed(&binding, &value, INT32_MIN, INT32_MAX, &out->integer,
		        "an INTEGER out of range")) {
			return carry(r, &binding);
		}
		break;
	case NCFG_SNMP_OCTET_STRING:
	case NCFG_SNMP_IP_ADDRESS:
	case NCFG_SNMP_OPAQUE:
		out->bytes_length = value.end - value.at;
		if (out->bytes_length > NCFG_SNMP_VALUE_MAX) {
			fail(&binding, "a value of more than 2048 bytes");
			return carry(r, &binding);
		}
		if (tag == NCFG_SNMP_IP_ADDRESS && out->bytes_length != 4u) {
			fail(&binding, "an IpAddress that is not four octets");
			return carry(r, &binding);
		}
		memcpy(out->bytes, value.data + value.at, out->bytes_length);
		break;
	case NCFG_SNMP_OBJECT_ID:
		if (!read_oid_content(&binding, &value, &out->oid)) {
			return carry(r, &binding);
		}
		break;
	case NCFG_SNMP_COUNTER32:
	case NCFG_SNMP_GAUGE32:
	case NCFG_SNMP_TIMETICKS:
		if (!read_unsigned(&binding, &value, UINT32_MAX, &out->counter)) {
			return carry(r, &binding);
		}
		break;
	case NCFG_SNMP_COUNTER64:
		if (!read_unsigned(&binding, &value, UINT64_MAX, &out->counter)) {
			return carry(r, &binding);
		}
		break;
	case NCFG_SNMP_NULL:
	case NCFG_SNMP_NO_SUCH_OBJECT:
	case NCFG_SNMP_NO_SUCH_INSTANCE:
	case NCFG_SNMP_END_OF_MIB_VIEW:
		if (value.at != value.end) {
			fail(&binding, "a NULL or exception with content");
			return carry(r, &binding);
		}
		break;
	default: {
		char text[64];

		snprintf(text, sizeof(text), "a value of type 0x%02x, which SNMP has none of", tag);
		fail(&binding, text);
		return carry(r, &binding);
	}
	}
	if (binding.at != binding.end) {
		fail(&binding, "a binding with more than a name and a value");
	}
	return carry(r, &binding);
}

static int read_pdu(reader_t *r, ncfg_snmp_pdu_t *out)
{
	reader_t pdu;
	reader_t list;
	uint8_t  tag;

	memset(out, 0, offsetof(ncfg_snmp_pdu_t, varbinds));
	out->varbind_count = 0;
	if (!take(r, &tag, &pdu)) {
		return 0;
	}
	switch (tag) {
	case NCFG_SNMP_GET:
	case NCFG_SNMP_GET_NEXT:
	case NCFG_SNMP_RESPONSE:
	case NCFG_SNMP_SET:
	case NCFG_SNMP_GET_BULK:
	case NCFG_SNMP_REPORT:
		break;
	default: {
		char text[64];

		snprintf(text, sizeof(text), "a PDU of type 0x%02x, which this manager does not read", tag);
		return fail(r, text);
	}
	}
	out->type = tag;
	if (!read_integer(&pdu, &out->request_id, "a request-id") ||
	    !read_integer(&pdu, &out->error_status, "an error-status") ||
	    !read_integer(&pdu, &out->error_index, "an error-index") ||
	    !expect(&pdu, TAG_SEQUENCE, &list, "a binding list")) {
		return carry(r, &pdu);
	}
	while (list.ok && list.at < list.end) {
		if (out->varbind_count >= NCFG_SNMP_VARBINDS_MAX) {
			fail(&list, "more than 64 bindings");
			break;
		}
		if (!read_varbind(&list, &out->varbinds[out->varbind_count])) {
			break;
		}
		out->varbind_count++;
	}
	if (!carry(&pdu, &list)) {
		return carry(r, &pdu);
	}
	if (pdu.at != pdu.end) {
		fail(&pdu, "a PDU with something after its bindings");
	}
	return carry(r, &pdu);
}

int ncfg_snmp_pdu_decode(const uint8_t *data, size_t length, ncfg_snmp_pdu_t *out, char *err,
    size_t err_size)
{
	reader_t r = { data, 0, length, err, err_size, 1 };

	if (!read_pdu(&r, out)) {
		return 0;
	}
	if (r.at != r.end) {
		return fail(&r, "bytes after the PDU");
	}
	return 1;
}

static int read_octets(reader_t *r, const uint8_t **out, size_t *length, size_t max, const char *what)
{
	reader_t content;
	char     text[96];

	if (!expect(r, NCFG_SNMP_OCTET_STRING, &content, what)) {
		return 0;
	}
	*out = content.data + content.at;
	*length = content.end - content.at;
	if (*length > max) {
		snprintf(text, sizeof(text), "%s of %zu bytes, past %zu", what, *length, max);
		return fail(r, text);
	}
	return 1;
}

int ncfg_snmp_message_decode(const uint8_t *data, size_t length, ncfg_snmp_message_t *out, char *err,
    size_t err_size)
{
	reader_t r = { data, 0, length, err, err_size, 1 };
	reader_t message;
	reader_t global;
	reader_t params;
	reader_t usm;

	memset(out, 0, sizeof(*out));
	if (!expect(&r, TAG_SEQUENCE, &message, "the message") ||
	    !read_integer(&message, &out->version, "the version")) {
		return carry(&r, &message);
	}
	if (out->version == 1) {
		if (!read_octets(&message, &out->community, &out->community_length, 255u,
		        "the community")) {
			return carry(&r, &message);
		}
		out->data = message.data + message.at;
		out->data_length = message.end - message.at;
	} else if (out->version == 3) {
		const uint8_t *flags;
		size_t         flags_length;

		if (!expect(&message, TAG_SEQUENCE, &global, "msgGlobalData") ||
		    !read_integer(&global, &out->msg_id, "msgID") ||
		    !read_integer(&global, &out->msg_max_size, "msgMaxSize") ||
		    !read_octets(&global, &flags, &flags_length, 1u, "msgFlags") ||
		    !read_integer(&global, &out->security_model, "msgSecurityModel")) {
			carry(&message, &global);
			return carry(&r, &message);
		}
		if (flags_length != 1u) {
			fail(&message, "msgFlags that are not one octet");
			return carry(&r, &message);
		}
		out->msg_flags = flags[0];
		if (out->msg_id < 0 || out->msg_max_size < 484 || out->security_model != 3) {
			fail(&message, "a header outside RFC 3412's ranges, or not USM's");
			return carry(&r, &message);
		}
		if ((out->msg_flags & NCFG_SNMP_FLAG_PRIV) && !(out->msg_flags & NCFG_SNMP_FLAG_AUTH)) {
			fail(&message, "privacy without authentication, which RFC 3412 forbids");
			return carry(&r, &message);
		}
		if (!expect(&message, NCFG_SNMP_OCTET_STRING, &params, "msgSecurityParameters") ||
		    !expect(&params, TAG_SEQUENCE, &usm, "USM's parameters") ||
		    !read_octets(&usm, &out->engine_id, &out->engine_id_length, NCFG_SNMP_ENGINE_ID_MAX,
		        "msgAuthoritativeEngineID") ||
		    !read_integer(&usm, &out->engine_boots, "msgAuthoritativeEngineBoots") ||
		    !read_integer(&usm, &out->engine_time, "msgAuthoritativeEngineTime") ||
		    !read_octets(&usm, &out->user, &out->user_length, NCFG_SNMP_NAME_MAX, "msgUserName") ||
		    !read_octets(&usm, &out->auth_params, &out->auth_params_length, NCFG_SNMP_DIGEST_MAX,
		        "msgAuthenticationParameters") ||
		    !read_octets(&usm, &out->priv_params, &out->priv_params_length, 32u,
		        "msgPrivacyParameters")) {
			carry(&params, &usm);
			carry(&message, &params);
			return carry(&r, &message);
		}
		if (out->engine_boots < 0 || out->engine_time < 0 || usm.at != usm.end ||
		    params.at != params.end) {
			fail(&message, "USM's parameters out of range or with more after them");
			return carry(&r, &message);
		}
		{
			const size_t tlv_start = message.at;
			uint8_t      tag;
			reader_t     body;

			if (!take(&message, &tag, &body)) {
				return carry(&r, &message);
			}
			if (tag == NCFG_SNMP_OCTET_STRING) {
				out->data_encrypted = 1;
				out->data = body.data + body.at;
				out->data_length = body.end - body.at;
			} else if (tag == TAG_SEQUENCE) {
				/* The scoped PDU whole, tag and all, for its own reader. */
				out->data = data + tlv_start;
				out->data_length = body.end - tlv_start;
			} else {
				fail(&message, "msgData that is neither a scoped PDU nor its ciphertext");
				return carry(&r, &message);
			}
			if (message.at != message.end) {
				fail(&message, "a message with something after its data");
				return carry(&r, &message);
			}
		}
	} else {
		char text[64];

		snprintf(text, sizeof(text), "SNMP version %d, which this manager does not speak",
		    out->version + 1);
		fail(&message, text);
		return carry(&r, &message);
	}
	if (!carry(&r, &message)) {
		return 0;
	}
	if (r.at != r.end) {
		return fail(&r, "bytes after the message");
	}
	return 1;
}

int ncfg_snmp_scoped_pdu_decode(const uint8_t *data, size_t length, const uint8_t **context_engine,
    size_t *context_engine_length, ncfg_snmp_pdu_t *pdu, char *err, size_t err_size)
{
	reader_t       r = { data, 0, length, err, err_size, 1 };
	reader_t       scoped;
	const uint8_t *name;
	size_t         name_length;

	if (!expect(&r, TAG_SEQUENCE, &scoped, "the scoped PDU") ||
	    !read_octets(&scoped, context_engine, context_engine_length, NCFG_SNMP_ENGINE_ID_MAX,
	        "contextEngineID") ||
	    !read_octets(&scoped, &name, &name_length, NCFG_SNMP_NAME_MAX, "contextName") ||
	    !read_pdu(&scoped, pdu)) {
		return carry(&r, &scoped);
	}
	if (scoped.at != scoped.end) {
		fail(&scoped, "a scoped PDU with something after its PDU");
		return carry(&r, &scoped);
	}
	/* What follows the scoped PDU in a decrypted message is CFB's own length
	 * of it, nothing more: AES-CFB pads nothing, so anything after is an error
	 * too. */
	if (r.at != r.end) {
		return fail(&r, "bytes after the scoped PDU");
	}
	return 1;
}

/* ---------------------------------------------------------------- text */

int ncfg_snmp_oid_parse(const char *text, ncfg_snmp_oid_t *out, char *err, size_t err_size)
{
	const char *at = text;

	out->length = 0;
	if (!text || !*text) {
		ncfg_error_set(err, err_size, "an empty OBJECT IDENTIFIER");
		return 0;
	}
	if (*at == '.') {
		at++;
	}
	while (*at) {
		uint64_t value = 0;
		int      digits = 0;

		while (*at >= '0' && *at <= '9') {
			value = value * 10u + (uint64_t)(*at - '0');
			if (value > UINT32_MAX) {
				ncfg_error_set(err, err_size, "`%s` has a subidentifier past 32 bits", text);
				return 0;
			}
			at++;
			digits++;
		}
		if (!digits || (*at && *at != '.') || (*at == '.' && !at[1])) {
			ncfg_error_set(err, err_size, "`%s` is not a dotted OBJECT IDENTIFIER", text);
			return 0;
		}
		if (out->length >= NCFG_SNMP_OID_MAX) {
			ncfg_error_set(err, err_size, "`%s` has more than 128 subidentifiers", text);
			return 0;
		}
		out->sub[out->length++] = (uint32_t)value;
		if (*at == '.') {
			at++;
		}
	}
	if (out->length < 2u || out->sub[0] > 2u || (out->sub[0] < 2u && out->sub[1] > 39u)) {
		ncfg_error_set(err, err_size, "`%s` does not begin as an OBJECT IDENTIFIER can", text);
		return 0;
	}
	return 1;
}

void ncfg_snmp_oid_format(const ncfg_snmp_oid_t *oid, char *out, size_t out_size)
{
	size_t used = 0;
	size_t at;

	if (!out_size) {
		return;
	}
	out[0] = '\0';
	for (at = 0; at < oid->length; at++) {
		const int n = snprintf(out + used, out_size - used, at ? ".%u" : "%u", oid->sub[at]);

		if (n < 0 || (size_t)n >= out_size - used) {
			if (out_size >= 4u) {
				memcpy(out + out_size - 4u, "...", 4u);
			}
			return;
		}
		used += (size_t)n;
	}
}

int ncfg_snmp_oid_compare(const ncfg_snmp_oid_t *a, const ncfg_snmp_oid_t *b)
{
	size_t at;

	for (at = 0; at < a->length && at < b->length; at++) {
		if (a->sub[at] != b->sub[at]) {
			return a->sub[at] < b->sub[at] ? -1 : 1;
		}
	}
	return a->length == b->length ? 0 : a->length < b->length ? -1 : 1;
}

int ncfg_snmp_oid_under(const ncfg_snmp_oid_t *oid, const ncfg_snmp_oid_t *root)
{
	return oid->length >= root->length &&
	    memcmp(oid->sub, root->sub, root->length * sizeof(root->sub[0])) == 0;
}

void ncfg_snmp_value_format(const ncfg_snmp_varbind_t *varbind, char *out, size_t out_size)
{
	size_t at;
	int    printable = 1;

	if (!out_size) {
		return;
	}
	switch (varbind->type) {
	case NCFG_SNMP_INTEGER:
		snprintf(out, out_size, "INTEGER %lld", (long long)varbind->integer);
		return;
	case NCFG_SNMP_COUNTER32:
	case NCFG_SNMP_GAUGE32:
	case NCFG_SNMP_TIMETICKS:
	case NCFG_SNMP_COUNTER64:
		snprintf(out, out_size, "%s %llu",
		    varbind->type == NCFG_SNMP_COUNTER32   ? "Counter32" :
		    varbind->type == NCFG_SNMP_GAUGE32     ? "Gauge32" :
		    varbind->type == NCFG_SNMP_TIMETICKS   ? "Timeticks" : "Counter64",
		    (unsigned long long)varbind->counter);
		return;
	case NCFG_SNMP_IP_ADDRESS:
		snprintf(out, out_size, "IpAddress %u.%u.%u.%u", varbind->bytes[0], varbind->bytes[1],
		    varbind->bytes[2], varbind->bytes[3]);
		return;
	case NCFG_SNMP_OBJECT_ID: {
		size_t used;

		snprintf(out, out_size, "OID ");
		used = strlen(out);
		ncfg_snmp_oid_format(&varbind->oid, out + used, out_size - used);
		return;
	}
	case NCFG_SNMP_NULL:
		snprintf(out, out_size, "NULL");
		return;
	case NCFG_SNMP_NO_SUCH_OBJECT:
		snprintf(out, out_size, "noSuchObject");
		return;
	case NCFG_SNMP_NO_SUCH_INSTANCE:
		snprintf(out, out_size, "noSuchInstance");
		return;
	case NCFG_SNMP_END_OF_MIB_VIEW:
		snprintf(out, out_size, "endOfMibView");
		return;
	default:
		break;
	}
	for (at = 0; at < varbind->bytes_length; at++) {
		if (varbind->bytes[at] < 0x20u || varbind->bytes[at] > 0x7eu) {
			printable = 0;
			break;
		}
	}
	if (printable && varbind->type == NCFG_SNMP_OCTET_STRING) {
		snprintf(out, out_size, "\"%.*s\"", (int)varbind->bytes_length, (const char *)varbind->bytes);
		return;
	}
	{
		size_t used = (size_t)snprintf(out, out_size, "%s ",
		    varbind->type == NCFG_SNMP_OPAQUE ? "Opaque" : "Hex");

		for (at = 0; at < varbind->bytes_length && used + 3u < out_size; at++) {
			used += (size_t)snprintf(out + used, out_size - used, "%02x", varbind->bytes[at]);
		}
	}
}

const char *ncfg_snmp_error_name(int32_t error_status)
{
	static const char *const names[] = {
		"noError", "tooBig", "noSuchName", "badValue", "readOnly", "genErr", "noAccess",
		"wrongType", "wrongLength", "wrongEncoding", "wrongValue", "noCreation",
		"inconsistentValue", "resourceUnavailable", "commitFailed", "undoFailed",
		"authorizationError", "notWritable", "inconsistentName",
	};

	if (error_status >= 0 && (size_t)error_status < sizeof(names) / sizeof(names[0])) {
		return names[error_status];
	}
	return "an errorStatus RFC 3416 does not name";
}

int ncfg_snmp_response_error(const ncfg_snmp_pdu_t *response, char *err, size_t err_size)
{
	char name[256] = "";

	if (response->error_status == NCFG_SNMP_NO_ERROR) {
		return 0;
	}
	if (response->error_index >= 1 && (size_t)response->error_index <= response->varbind_count) {
		ncfg_snmp_oid_format(&response->varbinds[response->error_index - 1].name, name,
		    sizeof(name));
		ncfg_error_set(err, err_size, "%s at binding %d (%s)",
		    ncfg_snmp_error_name(response->error_status), response->error_index, name);
	} else {
		ncfg_error_set(err, err_size, "%s (error-index %d)",
		    ncfg_snmp_error_name(response->error_status), response->error_index);
	}
	return 1;
}
