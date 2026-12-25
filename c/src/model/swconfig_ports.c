/*
 * swconfig_ports.c -- a switch's port list as text: read, written, compared.
 * Nothing here reaches the kernel; sys/swconfig.c carries the result there.
 */
#include "ncfg/swconfig_ports.h"

#include "ncfg/base.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static int has_port(const ncfg_swconfig_ports_t *ports, uint32_t id)
{
	size_t i;

	for (i = 0; i < ports->count; i++) {
		if (ports->ports[i].id == id) {
			return 1;
		}
	}
	return 0;
}

int ncfg_swconfig_ports_parse(const char *text, ncfg_swconfig_ports_t *out, char *err,
    size_t err_size)
{
	const char *at = text;

	if (!out) {
		ncfg_error_set(err, err_size, "a port list needs somewhere to be written");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!text) {
		return 1;
	}
	for (;;) {
		unsigned long id = 0;
		int           digits = 0;
		int           tagged = 0;

		while (*at == ' ' || *at == '\t') {
			at++;
		}
		if (*at == '\0') {
			return 1;
		}
		while (isdigit((unsigned char)*at) && digits < 3) {
			id = id * 10u + (unsigned long)(*at - '0');
			at++;
			digits++;
		}
		if (*at == 't') {
			tagged = 1;
			at++;
		}
		if (digits == 0 || (*at != '\0' && *at != ' ' && *at != '\t')) {
			ncfg_error_set(err, err_size, "`%s` is not a list of switch ports: each is a "
			    "number, `t` after one that is tagged, apart by spaces, as \"0 2 3 4 6t\"",
			    text);
			return 0;
		}
		if (id >= NCFG_SWCONFIG_PORTS_MAX) {
			ncfg_error_set(err, err_size, "port %lu in `%s` is past any switch this drives "
			    "(below %u)", id, text, (unsigned)NCFG_SWCONFIG_PORTS_MAX);
			return 0;
		}
		if (has_port(out, (uint32_t)id)) {
			ncfg_error_set(err, err_size, "port %lu is named twice in `%s`", id, text);
			return 0;
		}
		out->ports[out->count].id = (uint32_t)id;
		out->ports[out->count].tagged = tagged;
		out->count++;
	}
}

void ncfg_swconfig_ports_format(const ncfg_swconfig_ports_t *ports, char *out, size_t out_size)
{
	size_t used = 0;
	size_t i;

	if (!out || out_size == 0u) {
		return;
	}
	out[0] = '\0';
	for (i = 0; ports && i < ports->count; i++) {
		int wrote = snprintf(out + used, out_size - used, "%s%u%s", i ? " " : "",
		    (unsigned)ports->ports[i].id, ports->ports[i].tagged ? "t" : "");

		if (wrote < 0 || (size_t)wrote >= out_size - used) {
			return;
		}
		used += (size_t)wrote;
	}
}

int ncfg_swconfig_ports_equal(const ncfg_swconfig_ports_t *a, const ncfg_swconfig_ports_t *b)
{
	size_t i;
	size_t j;

	if (a->count != b->count) {
		return 0;
	}
	for (i = 0; i < a->count; i++) {
		for (j = 0; j < b->count; j++) {
			if (a->ports[i].id == b->ports[j].id) {
				break;
			}
		}
		if (j == b->count || !a->ports[i].tagged != !b->ports[j].tagged) {
			return 0;
		}
	}
	return 1;
}
