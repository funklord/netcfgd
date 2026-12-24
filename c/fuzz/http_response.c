/*
 * A UniFi controller's answer read as HTTP/1.1 (`ncfg/unifi.h`, project.md
 * 10.1114): the bytes a TLS connection handed up, whatever they are. The
 * invariants are what the connection relies on: nothing read past the bytes
 * given, a body never past the ceiling, a status a whole answer has, and
 * the head and the chunk reader each held to the same, called on their own
 * as the connection calls them while an answer is still coming.
 *
 * Input: the first byte picks how the rest is read -- even, as a whole
 * answer; odd, as a chunked body alone.
 */
#include "fuzz.h"

#include "ncfg/buf.h"
#include "ncfg/unifi.h"

#include <stdlib.h>

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	ncfg_buf_t       body;
	ncfg_http_head_t head;
	char             err[256];
	const char      *text = (const char *)data + 1;
	size_t           consumed = 0;
	size_t           rest;
	int              status = 0;
	int              got;

	if (length == 0u) {
		return 0;
	}
	rest = length - 1u;
	ncfg_buf_init(&body, 0);
	if (data[0] & 1u) {
		got = ncfg_http_chunked_decode(text, rest, &body, &consumed, err, sizeof(err));
		if (got == 1 && (consumed > rest || body.length > NCFG_HTTP_BODY_MAX)) {
			abort(); /* a chunked body read past what it was given */
		}
		ncfg_buf_free(&body);
		return 0;
	}
	got = ncfg_http_head_parse(text, rest, &head, err, sizeof(err));
	if (got == 1 && (head.length > rest || head.length > NCFG_HTTP_HEAD_MAX ||
	                    head.status < 100 || head.status > 999 ||
	                    head.content_length > (int64_t)NCFG_HTTP_BODY_MAX)) {
		abort(); /* a head that says more than it was */
	}
	got = ncfg_http_response_parse(text, rest, &status, &body, &consumed, err, sizeof(err));
	if (got == 1 && (consumed > rest || body.length > NCFG_HTTP_BODY_MAX || status < 100)) {
		abort(); /* an answer that claims bytes it was not given */
	}
	ncfg_buf_free(&body);
	return 0;
}
