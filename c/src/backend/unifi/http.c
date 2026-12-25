/*
 * http.c -- an HTTP/1.1 response read out of bytes (project.md 10.1114): the
 * head, a body by its length, by chunks, or to the end.
 *
 * WHAT IT IS FOR, AND WHAT IT IS NOT
 *   One peer, a UniFi controller, answering requests this program wrote. So
 *   it is strict where that costs nothing -- a head is CRLF-terminated lines,
 *   a length is digits, a transfer coding is `chunked` or nothing -- and it
 *   reads no more than it needs: no header is kept but the three that say
 *   how long the body is and whether the connection stays. Everything is
 *   bounded by `unifi.h`'s two ceilings before it is allocated, since a
 *   length is what the other side says rather than what it sent.
 *
 *   Pure: no socket, no allocation but the body's buffer. The connection in
 *   `tls.c` feeds it, and the fuzz target `http_response` feeds it the rest.
 */
#include "ncfg/unifi.h"

#include "ncfg/base.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* A chunk's size line: at most eight hex digits, past which it is larger
 * than any body this takes. */
#define CHUNK_DIGITS_MAX 8u
#define CHUNK_LINE_MAX   256u

/* Where "\r\n" is at or after `from`, or `length` where it is not. */
static size_t line_end(const char *bytes, size_t length, size_t from)
{
	size_t at;

	for (at = from; at + 1u < length; at++) {
		if (bytes[at] == '\r' && bytes[at + 1u] == '\n') {
			return at;
		}
	}
	return length;
}

/* A header's name, compared without case, as HTTP says names are. */
static int named(const char *line, size_t length, const char *name)
{
	const size_t want = strlen(name);

	return length > want && line[want] == ':' && strncasecmp(line, name, want) == 0;
}

/* The value after the colon, its spaces and tabs taken off both ends. */
static void value_of(const char *line, size_t length, const char **value, size_t *value_length)
{
	const char *colon = memchr(line, ':', length);
	const char *start = colon ? colon + 1 : line + length;
	const char *end = line + length;

	while (start < end && (*start == ' ' || *start == '\t')) {
		start++;
	}
	while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
		end--;
	}
	*value = start;
	*value_length = (size_t)(end - start);
}

/* Whether a comma-separated header value holds `token`, without case. */
static int holds_token(const char *value, size_t length, const char *token)
{
	const size_t want = strlen(token);
	size_t       at = 0;

	while (at < length) {
		size_t start;
		size_t end;

		while (at < length && (value[at] == ' ' || value[at] == '\t' || value[at] == ',')) {
			at++;
		}
		start = at;
		while (at < length && value[at] != ',') {
			at++;
		}
		end = at;
		while (end > start && (value[end - 1u] == ' ' || value[end - 1u] == '\t')) {
			end--;
		}
		if (end - start == want && strncasecmp(value + start, token, want) == 0) {
			return 1;
		}
	}
	return 0;
}

int ncfg_http_head_parse(const char *bytes, size_t length, ncfg_http_head_t *head, char *err,
    size_t err_size)
{
	size_t at;
	size_t end;
	int    minor;
	int    keep_alive = 0;
	int    has_length = 0;

	memset(head, 0, sizeof(*head));
	head->content_length = -1;
	end = line_end(bytes, length, 0);
	if (end == length) {
		if (length > NCFG_HTTP_HEAD_MAX) {
			ncfg_error_set(err, err_size, "the answer's first line runs past %u bytes",
			    NCFG_HTTP_HEAD_MAX);
			return -1;
		}
		return 0;
	}
	/* "HTTP/1.1 200 OK": the version, a space, three digits, and the
	 * reason, which is free text and not read. */
	if (end < 12u || memcmp(bytes, "HTTP/1.", 7) != 0 || (bytes[7] != '0' && bytes[7] != '1') ||
	    bytes[8] != ' ' || !isdigit((unsigned char)bytes[9]) ||
	    !isdigit((unsigned char)bytes[10]) || !isdigit((unsigned char)bytes[11]) ||
	    (end > 12u && bytes[12] != ' ')) {
		ncfg_error_set(err, err_size, "the answer does not begin with an HTTP/1.x status line");
		return -1;
	}
	minor = bytes[7] - '0';
	head->status = (bytes[9] - '0') * 100 + (bytes[10] - '0') * 10 + (bytes[11] - '0');
	if (head->status < 100) {
		ncfg_error_set(err, err_size, "the answer's status %d is not one HTTP has",
		    head->status);
		return -1;
	}
	at = end + 2u;
	for (;;) {
		const char *line;
		const char *value;
		size_t      line_length;
		size_t      value_length;
		size_t      i;

		end = line_end(bytes, length, at);
		if (end == length) {
			if (length > NCFG_HTTP_HEAD_MAX) {
				ncfg_error_set(err, err_size, "the answer's head runs past %u bytes",
				    NCFG_HTTP_HEAD_MAX);
				return -1;
			}
			return 0;
		}
		if (end + 2u > NCFG_HTTP_HEAD_MAX) {
			ncfg_error_set(err, err_size, "the answer's head runs past %u bytes",
			    NCFG_HTTP_HEAD_MAX);
			return -1;
		}
		if (end == at) {
			head->length = end + 2u;
			break;
		}
		line = bytes + at;
		line_length = end - at;
		for (i = 0; i < line_length; i++) {
			const unsigned char c = (unsigned char)line[i];

			if ((c < 0x20u && c != '\t') || c == 0x7fu) {
				ncfg_error_set(err, err_size, "a header of the answer holds a control byte");
				return -1;
			}
		}
		if (!memchr(line, ':', line_length) || line[0] == ' ' || line[0] == '\t') {
			ncfg_error_set(err, err_size, "a line of the answer's head is not a header");
			return -1;
		}
		value_of(line, line_length, &value, &value_length);
		if (named(line, line_length, "Content-Length")) {
			int64_t number = 0;

			if (value_length == 0u || value_length > 10u) {
				ncfg_error_set(err, err_size, "the answer's Content-Length is not a length");
				return -1;
			}
			for (i = 0; i < value_length; i++) {
				if (!isdigit((unsigned char)value[i])) {
					ncfg_error_set(err, err_size, "the answer's Content-Length is not a "
					    "length");
					return -1;
				}
				number = number * 10 + (value[i] - '0');
			}
			if (number > (int64_t)NCFG_HTTP_BODY_MAX) {
				ncfg_error_set(err, err_size, "the answer says a body of %lld bytes, past the "
				    "%u this reads", (long long)number, NCFG_HTTP_BODY_MAX);
				return -1;
			}
			if (has_length && number != head->content_length) {
				ncfg_error_set(err, err_size, "the answer gives two Content-Lengths");
				return -1;
			}
			has_length = 1;
			head->content_length = number;
		} else if (named(line, line_length, "Transfer-Encoding")) {
			if (value_length != 7u || strncasecmp(value, "chunked", 7) != 0) {
				ncfg_error_set(err, err_size, "the answer's Transfer-Encoding is `%.*s`, and "
				    "only `chunked` is read", (int)(value_length > 40u ? 40u : value_length),
				    value);
				return -1;
			}
			head->chunked = 1;
		} else if (named(line, line_length, "Connection")) {
			if (holds_token(value, value_length, "close")) {
				head->closes = 1;
			}
			if (holds_token(value, value_length, "keep-alive")) {
				keep_alive = 1;
			}
		}
		at = end + 2u;
	}
	/* RFC 9112 6.3: with both, the length is to be ignored, and a server
	 * sending both is one a response could be smuggled past. */
	if (head->chunked && has_length) {
		ncfg_error_set(err, err_size, "the answer gives both a length and chunks");
		return -1;
	}
	if (minor == 0 && !keep_alive) {
		head->closes = 1;
	}
	return 1;
}

static int chunks(const char *bytes, size_t length, ncfg_buf_t *out, size_t *consumed, char *err,
    size_t err_size)
{
	size_t at = 0;

	*consumed = 0;
	for (;;) {
		size_t   end = line_end(bytes, length, at);
		size_t   digits = 0;
		uint64_t size = 0;
		size_t   i;

		if (end == length) {
			if (length - at > CHUNK_LINE_MAX) {
				ncfg_error_set(err, err_size, "a chunk's size line runs past %u bytes",
				    CHUNK_LINE_MAX);
				return -1;
			}
			return 0;
		}
		for (i = at; i < end && isxdigit((unsigned char)bytes[i]); i++) {
			const char c = (char)tolower((unsigned char)bytes[i]);

			if (++digits > CHUNK_DIGITS_MAX) {
				ncfg_error_set(err, err_size, "a chunk's size has more than %u digits",
				    CHUNK_DIGITS_MAX);
				return -1;
			}
			size = size * 16u + (uint64_t)(c <= '9' ? c - '0' : c - 'a' + 10);
		}
		/* An extension after `;` is allowed and not read; anything else on
		 * the line is not a size. */
		if (digits == 0u || (i < end && bytes[i] != ';' && bytes[i] != ' ' && bytes[i] != '\t')) {
			ncfg_error_set(err, err_size, "a chunk's size line is not a size");
			return -1;
		}
		if (end - at > CHUNK_LINE_MAX) {
			ncfg_error_set(err, err_size, "a chunk's size line runs past %u bytes",
			    CHUNK_LINE_MAX);
			return -1;
		}
		at = end + 2u;
		if (size == 0u) {
			/* The trailer: header lines until an empty one, none of
			 * them read. */
			for (;;) {
				end = line_end(bytes, length, at);
				if (end == length) {
					if (length - at > NCFG_HTTP_HEAD_MAX) {
						ncfg_error_set(err, err_size, "a chunked body's trailer runs past %u "
						    "bytes", NCFG_HTTP_HEAD_MAX);
						return -1;
					}
					return 0;
				}
				if (end == at) {
					*consumed = end + 2u;
					return 1;
				}
				at = end + 2u;
			}
		}
		if (size > (uint64_t)NCFG_HTTP_BODY_MAX || out->length + size > NCFG_HTTP_BODY_MAX) {
			ncfg_error_set(err, err_size, "a chunked body runs past the %u bytes this reads",
			    NCFG_HTTP_BODY_MAX);
			return -1;
		}
		if (length - at < size + 2u) {
			return 0;
		}
		if (bytes[at + size] != '\r' || bytes[at + size + 1u] != '\n') {
			ncfg_error_set(err, err_size, "a chunk does not end where its size said");
			return -1;
		}
		ncfg_buf_add(out, bytes + at, (size_t)size);
		if (ncfg_buf_failed(out)) {
			ncfg_error_set(err, err_size, "out of memory reading a chunked body");
			return -1;
		}
		at += (size_t)size + 2u;
	}
}

int ncfg_http_chunked_decode(const char *bytes, size_t length, ncfg_buf_t *out, size_t *consumed,
    char *err, size_t err_size)
{
	const size_t had = out->length;
	const int    got = chunks(bytes, length, out, consumed, err, err_size);

	/* Not yet whole, or not a body: the chunks this call added are taken
	 * back. The connection reads again from the first chunk once more has
	 * come, so every chunk before a cut was otherwise in the body twice
	 * (10.1132). */
	if (got <= 0 && out->length > had) {
		out->length = had;
		out->data[had] = '\0';
	}
	return got;
}

int ncfg_http_response_parse(const char *bytes, size_t length, int *status, ncfg_buf_t *body,
    size_t *consumed, char *err, size_t err_size)
{
	ncfg_http_head_t head;
	int              got;
	size_t           used = 0;

	*consumed = 0;
	*status = 0;
	got = ncfg_http_head_parse(bytes, length, &head, err, err_size);
	if (got <= 0) {
		return got;
	}
	*status = head.status;
	/* 1xx, 204 and 304 carry no body (RFC 9112 6.3). */
	if ((head.status >= 100 && head.status < 200) || head.status == 204 || head.status == 304) {
		*consumed = head.length;
		return 1;
	}
	if (head.chunked) {
		got = ncfg_http_chunked_decode(bytes + head.length, length - head.length, body, &used,
		    err, err_size);
		if (got <= 0) {
			return got;
		}
		*consumed = head.length + used;
		return 1;
	}
	if (head.content_length >= 0) {
		if (length - head.length < (size_t)head.content_length) {
			return 0;
		}
		ncfg_buf_add(body, bytes + head.length, (size_t)head.content_length);
		*consumed = head.length + (size_t)head.content_length;
	} else {
		/* Neither: the body is the rest of the connection, which is all of
		 * `bytes` by this function's contract. */
		if (length - head.length > NCFG_HTTP_BODY_MAX) {
			ncfg_error_set(err, err_size, "the answer's body runs past the %u bytes this reads",
			    NCFG_HTTP_BODY_MAX);
			return -1;
		}
		ncfg_buf_add(body, bytes + head.length, length - head.length);
		*consumed = length;
	}
	if (ncfg_buf_failed(body)) {
		ncfg_error_set(err, err_size, "out of memory reading the answer's body");
		return -1;
	}
	return 1;
}
