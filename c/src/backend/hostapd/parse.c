/*
 * parse.c -- what hostapd says back, read the way its own source says it writes.
 *
 * Both formats here were read out of hostapd 2.10's `hostapd/ctrl_iface.c` and
 * `src/ap/ctrl_iface_ap.c` rather than guessed from its documentation, and each
 * changed a plausible parser:
 *
 *   * **An empty reply is an answer, not a failure.** `hostapd_ctrl_iface_
 *     acl_show_mac` prints zero bytes for an empty list, and
 *     `hostapd_ctrl_iface_sta_mib` returns zero bytes for a null station -- so
 *     "denies nobody" and "the end of the walk" are both the empty string.
 *   * **Everything except a station's address is optional.**
 *     `hostapd_get_sta_info` writes nothing at all when the driver read fails.
 *
 * The round trip that would carry a reply here is the supplicant module's
 * `wpa_ctrl` client, which is not this build's; these are the halves that are
 * pure, and they are where being wrong is silent.
 */
#include "ncfg/hostapd.h"

#include "../backend_internal.h"
#include "ncfg/base.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int compare_addresses(const void *one, const void *two)
{
	return strcmp(*(char *const *)one, *(char *const *)two);
}

int ncfg_hostapd_parse_acl_show(const char *reply, char ***out, size_t *count_out, char *err,
    size_t err_size)
{
	char **found = NULL;
	size_t count = 0;
	size_t capacity = 0;
	size_t at;
	size_t kept;

	if (!out || !count_out) {
		ncfg_error_set(err, err_size, "an acl reply was parsed with nowhere to put it");
		return 0;
	}
	*out = NULL;
	*count_out = 0;
	while (reply != NULL && *reply != '\0') {
		const char *end = strchr(reply, '\n');
		size_t      length = end ? (size_t)(end - reply) : strlen(reply);
		char        word[64];
		char        address[18];
		size_t      word_length = 0;

		while (word_length < length && word_length < sizeof(word) - 1u &&
		    !isspace((unsigned char)reply[word_length])) {
			word[word_length] = reply[word_length];
			word_length++;
		}
		word[word_length] = '\0';
		reply = end ? end + 1u : NULL;
		/* **What is not an address is not a station.** `FAIL`, `UNKNOWN
		 * COMMAND` and a truncated line all reach here as text, and none of
		 * them may become an entry netcfgd then tries to delete. */
		if (word_length == 0u ||
		    !ncfg_station_address_normalize(word, address, sizeof(address), NULL, 0)) {
			continue;
		}
		if (count == capacity) {
			size_t wanted = capacity ? capacity * 2u : 8u;
			char **grown = realloc(found, wanted * sizeof(*grown));

			if (!grown) {
				ncfg_hostapd_stations_free(found, count);
				ncfg_error_set(err, err_size, "out of memory reading an acl reply");
				return 0;
			}
			found = grown;
			capacity = wanted;
		}
		found[count] = ncfg_backend_strdup(address);
		if (!found[count]) {
			ncfg_hostapd_stations_free(found, count);
			ncfg_error_set(err, err_size, "out of memory reading an acl reply");
			return 0;
		}
		count++;
	}

	/* Sorted and deduplicated, so a comparison against the document's stations
	 * -- which the compiler sorts and deduplicates (0039) -- is a comparison of
	 * two lists rather than of two sets pretending to be lists. */
	if (count > 1u) {
		qsort(found, count, sizeof(*found), compare_addresses);
	}
	kept = count ? 1u : 0u;
	for (at = 1u; at < count; at++) {
		if (strcmp(found[kept - 1u], found[at]) == 0) {
			free(found[at]);
			continue;
		}
		found[kept++] = found[at];
	}
	*out = found;
	*count_out = kept;
	return 1;
}

void ncfg_hostapd_stations_free(char **stations, size_t count)
{
	size_t at;

	if (!stations) {
		return;
	}
	for (at = 0u; at < count; at++) {
		free(stations[at]);
	}
	free(stations);
}

/* One `key=value` line's value as an integer, where it is one. Anything that is
 * not a number leaves the field absent, which is what the Rust's `parse().ok()`
 * does -- a field hostapd wrote in a form this does not understand is not a
 * reason to drop a station that is really there. */
static void take_number(ncfg_optint_t *field, const char *value)
{
	char      *end = NULL;
	long long  parsed;

	while (*value == ' ' || *value == '\t') {
		value++;
	}
	parsed = strtoll(value, &end, 10);
	if (end == value) {
		return;
	}
	while (end && (*end == ' ' || *end == '\t' || *end == '\r')) {
		end++;
	}
	if (end && *end != '\0') {
		return;
	}
	field->has = 1;
	field->value = parsed;
}

int ncfg_hostapd_parse_station(const char *reply, ncfg_hostapd_station_t *out)
{
	const char *walk = reply;
	const char *end;
	char        first[64];
	size_t      length;

	if (!out) {
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!reply) {
		return 0;
	}
	end = strchr(walk, '\n');
	length = end ? (size_t)(end - walk) : strlen(walk);
	/* The first token of the first line, which is what the Rust's `.trim()`
	 * amounts to here: a reply that arrived with a carriage return or padding
	 * still names the same station. */
	while (length > 0u && isspace((unsigned char)*walk)) {
		walk++;
		length--;
	}
	while (length > 0u && isspace((unsigned char)walk[length - 1u])) {
		length--;
	}
	if (length >= sizeof(first)) {
		return 0;
	}
	memcpy(first, walk, length);
	first[length] = '\0';
	/* `FAIL` and an empty reply mean "no more", and neither is an error worth
	 * showing somebody; `UNKNOWN COMMAND` means no walk at all, which the caller
	 * has already taken (10.749). A first line that is not an address is not
	 * trusted into the list either. */
	if (!ncfg_station_address_normalize(first, out->address, sizeof(out->address), NULL, 0)) {
		return 0;
	}

	walk = end ? end + 1u : NULL;
	while (walk != NULL && *walk != '\0') {
		char        line[512];
		char       *split;
		const char *value;

		end = strchr(walk, '\n');
		length = end ? (size_t)(end - walk) : strlen(walk);
		if (length >= sizeof(line)) {
			length = sizeof(line) - 1u;
		}
		memcpy(line, walk, length);
		line[length] = '\0';
		walk = end ? end + 1u : NULL;

		split = strchr(line, '=');
		if (!split) {
			continue;
		}
		*split = '\0';
		value = split + 1u;
		if (strcmp(line, "keyid") == 0) {
			/* 10.935: the key it used, kept only when it is a name netcfgd
			 * writes -- a letter, then letters, digits, - and _. */
			size_t span = strspn(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
			                            "0123456789-_");

			if (span == strlen(value) && span > 0u && span < sizeof(out->keyid) &&
			    isalpha((unsigned char)value[0])) {
				memcpy(out->keyid, value, span + 1u);
			}
		} else if (strcmp(line, "dot1xAuthSessionUserName") == 0) {
			/* 10.948: printable ASCII and whole, or nothing -- the name
			 * goes into a table and a json reply, and half a name is a
			 * different person's. */
			size_t size = strlen(value);
			size_t at;
			int    plain = size > 0u && size < sizeof(out->user);

			for (at = 0u; plain && at < size; at++) {
				plain = (unsigned char)value[at] >= 0x20u && (unsigned char)value[at] < 0x7fu;
			}
			if (plain) {
				memcpy(out->user, value, size + 1u);
			}
		} else if (strcmp(line, "flags") == 0) {
			/* The flag that separates a station that completed authentication
			 * from one part way through it. An unauthorized station is
			 * associated and cannot pass traffic, which is worth showing
			 * differently rather than not at all. */
			out->authorized = strstr(value, "[AUTHORIZED]") != NULL;
		} else if (strcmp(line, "signal") == 0) {
			take_number(&out->signal_dbm, value);
		} else if (strcmp(line, "connected_time") == 0) {
			take_number(&out->connected_seconds, value);
		} else if (strcmp(line, "inactive_msec") == 0) {
			take_number(&out->inactive_msec, value);
		} else if (strcmp(line, "rx_bytes") == 0) {
			take_number(&out->rx_bytes, value);
		} else if (strcmp(line, "tx_bytes") == 0) {
			take_number(&out->tx_bytes, value);
		} else if (strcmp(line, "ext_capab") == 0 && strlen(value) >= 6u &&
		    isxdigit((unsigned char)value[4]) && isxdigit((unsigned char)value[5])) {
			char octet[3] = { value[4], value[5], '\0' };

			out->bss_transition = (strtol(octet, NULL, 16) & 0x08) != 0;
		}
	}
	return 1;
}

/* The value of `name: ` on a line of its own, or "" -- hostapd's own format here. */
static void line_value(const char *reply, const char *name, char *out, size_t out_size)
{
	const char *at = reply;
	size_t      length = strlen(name);

	out[0] = '\0';
	while (at && *at) {
		if (strncmp(at, name, length) == 0) {
			(void)snprintf(out, out_size, "%.*s", (int)strcspn(at + length, "\r\n"), at + length);
			return;
		}
		at = strchr(at, '\n');
		at = at ? at + 1 : NULL;
	}
}

ncfg_hostapd_button_t ncfg_hostapd_parse_button(const char *reply,
    char station[NCFG_STATION_ADDRESS_SIZE])
{
	char button[32];
	char last[32];

	line_value(reply ? reply : "", "PBC Status: ", button, sizeof(button));
	line_value(reply ? reply : "", "Last WPS result: ", last, sizeof(last));
	line_value(reply ? reply : "", "Peer Address: ", station, NCFG_STATION_ADDRESS_SIZE);
	/* The button first: `Last WPS result` stays of the time before while it waits. */
	if (strcmp(button, "Active") == 0) {
		station[0] = '\0';
		return NCFG_HOSTAPD_BUTTON_WAITING;
	}
	if (strcmp(button, "Overlap") == 0) {
		station[0] = '\0';
		return NCFG_HOSTAPD_BUTTON_OVERLAP;
	}
	if (strcmp(button, "Timed-out") == 0) {
		station[0] = '\0';
		return NCFG_HOSTAPD_BUTTON_EXPIRED;
	}
	return strcmp(last, "Success") == 0  ? NCFG_HOSTAPD_BUTTON_JOINED
	       : strcmp(last, "Failed") == 0 ? NCFG_HOSTAPD_BUTTON_FAILED
	                                     : NCFG_HOSTAPD_BUTTON_IDLE;
}

const char *ncfg_hostapd_button_word(ncfg_hostapd_button_t button)
{
	switch (button) {
	case NCFG_HOSTAPD_BUTTON_WAITING:
		return "waiting";
	case NCFG_HOSTAPD_BUTTON_JOINED:
		return "joined";
	case NCFG_HOSTAPD_BUTTON_EXPIRED:
		return "expired";
	case NCFG_HOSTAPD_BUTTON_OVERLAP:
		return "overlap";
	case NCFG_HOSTAPD_BUTTON_FAILED:
		return "failed";
	case NCFG_HOSTAPD_BUTTON_IDLE:
	default:
		return "idle";
	}
}
