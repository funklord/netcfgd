/*
 * unifi.c -- `ncfg unifi`: what a UniFi controller a block names says about
 * itself, read on this machine (project.md 10.1114).
 *
 *   ncfg unifi fingerprint URL   the SHA-256 of the certificate the controller
 *                                at URL presents, for a block's `certificate`
 *   ncfg unifi devices NAME      the devices of the site block NAME names:
 *                                their model, state, firmware, radios and
 *                                uplink
 *
 * **The fingerprint is to be checked, not merely pasted.** It is what this
 * machine was shown, and a machine in the middle would show its own; the
 * controller's own pages show the certificate it holds, and the two are to
 * be the same before the line goes into a block.
 */
#include "cli_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/unifi.h"
#include "ncfg_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int ncfg_cli_unifi_fingerprint(const char *url)
{
	char pin[NCFG_UNIFI_PIN_SIZE];
	char err[NCFG_ERROR_MAX];

	if (!url || strncmp(url, "https://", 8) != 0) {
		(void)fprintf(stderr, "ncfg: usage: ncfg unifi fingerprint https://HOST[:PORT]\n");
		return NCFG_CLI_EXIT_USAGE;
	}
	err[0] = '\0';
	if (!ncfg_unifi_fingerprint(url, pin, err, sizeof(err))) {
		(void)fprintf(stderr, "ncfg: %s\n", err);
		return NCFG_CLI_EXIT_FAILED;
	}
	ncfg_out_writef("%s\n", pin);
	(void)fprintf(stderr, "ncfg: that is the certificate this machine was shown at %s. Compare "
	    "it with the one the controller's own pages show before it goes into a block's "
	    "`certificate`: a machine in between would show its own\n", url);
	return NCFG_CLI_EXIT_OK;
}

/* One device's details, as a line and its radios. */
static void print_device(const ncfg_json_doc_t *doc, const char *names_by_id)
{
	uint32_t root = ncfg_json_root(doc);
	uint32_t radios = ncfg_json_member(doc, ncfg_json_member(doc, root, "interfaces"), "radios");
	char     name[128];
	char     model[64];
	char     state[48];
	char     firmware[64];
	char     address[64];
	char     uplink[64];
	uint32_t at;

	name[0] = model[0] = state[0] = firmware[0] = address[0] = uplink[0] = '\0';
	(void)ncfg_json_copy_member(doc, root, "name", name, sizeof(name));
	(void)ncfg_json_copy_member(doc, root, "model", model, sizeof(model));
	(void)ncfg_json_copy_member(doc, root, "state", state, sizeof(state));
	(void)ncfg_json_copy_member(doc, root, "firmwareVersion", firmware, sizeof(firmware));
	(void)ncfg_json_copy_member(doc, root, "ipAddress", address, sizeof(address));
	(void)ncfg_json_copy_member(doc, ncfg_json_member(doc, root, "uplink"), "deviceId", uplink,
	    sizeof(uplink));
	ncfg_out_writef("%-24s %-12s %-10s %-14s%s %s\n", name, model, state, firmware,
	    ncfg_json_bool(doc, ncfg_json_member(doc, root, "firmwareUpdatable"), 0) ? " (update)" : "",
	    address);
	if (uplink[0]) {
		const char *found = names_by_id ? strstr(names_by_id, uplink) : NULL;
		const char *end = found ? strchr(found, '\n') : NULL;
		const char *tab = found ? strchr(found, '\t') : NULL;

		if (found && tab && end && tab < end) {
			ncfg_out_writef("    uplink %.*s\n", (int)(end - tab - 1), tab + 1);
		} else {
			ncfg_out_writef("    uplink %s\n", uplink);
		}
	}
	for (at = 0; at < ncfg_json_count(doc, radios); at++) {
		uint32_t    radio = ncfg_json_at(doc, radios, at);
		size_t      length = 0;
		const char *band = ncfg_json_number_text(doc, ncfg_json_member(doc, radio, "frequencyGHz"),
		    &length);
		char        standard[24];

		standard[0] = '\0';
		(void)ncfg_json_copy_member(doc, radio, "wlanStandard", standard, sizeof(standard));
		ncfg_out_writef("    radio %.*s GHz, channel %lld, %lld MHz, %s\n", (int)length,
		    band ? band : "?",
		    (long long)ncfg_json_int(doc, ncfg_json_member(doc, radio, "channel"), 0),
		    (long long)ncfg_json_int(doc, ncfg_json_member(doc, radio, "channelWidthMHz"), 0),
		    standard[0] ? standard : "?");
	}
}

int ncfg_cli_unifi_devices(const ncfg_document_t *document, const ncfg_secret_resolver_t *secrets,
    const char *name, int json)
{
	const ncfg_unifi_t *block = NULL;
	ncfg_unifi_client_t client;
	char                err[NCFG_ERROR_MAX];
	char                path[256];
	char              **items = NULL;
	size_t              count = 0;
	size_t              at;
	ncfg_buf_t          names;
	ncfg_buf_t          out;
	int                 code = NCFG_CLI_EXIT_OK;

	for (at = 0; document && at < document->unifi_count; at++) {
		if (strcmp(document->unifis[at].name, name) == 0) {
			block = &document->unifis[at];
		}
	}
	if (!block) {
		(void)fprintf(stderr, "ncfg: the configuration has no `unifi \"%s\"` block\n", name);
		return NCFG_CLI_EXIT_FAILED;
	}
	err[0] = '\0';
	if (!ncfg_unifi_connect(block, secrets, &client, err, sizeof(err))) {
		(void)fprintf(stderr, "ncfg: %s\n", err);
		return NCFG_CLI_EXIT_FAILED;
	}
	(void)snprintf(path, sizeof(path), "sites/%s/devices", client.site_id);
	if (!ncfg_unifi_list(&client, path, &items, &count, err, sizeof(err))) {
		(void)fprintf(stderr, "ncfg: %s\n", err);
		ncfg_unifi_disconnect(&client);
		return NCFG_CLI_EXIT_FAILED;
	}
	/* "ID\tNAME\n" for each, so an uplink is said by its name. */
	ncfg_buf_init(&names, 0);
	for (at = 0; at < count; at++) {
		ncfg_json_doc_t *doc = ncfg_json_parse(items[at], strlen(items[at]), NULL, 0);
		char             id[64];
		char             device[128];

		if (!doc) {
			continue;
		}
		id[0] = device[0] = '\0';
		(void)ncfg_json_copy_member(doc, ncfg_json_root(doc), "id", id, sizeof(id));
		(void)ncfg_json_copy_member(doc, ncfg_json_root(doc), "name", device, sizeof(device));
		ncfg_buf_addf(&names, "%s\t%s\n", id, device);
		ncfg_json_free(doc);
	}
	ncfg_buf_init(&out, 0);
	if (json) {
		ncfg_buf_add_char(&out, '[');
	} else {
		ncfg_out_writef("unifi %s: Network %s, site %s, %zu device(s)\n", block->name,
		    client.version, block->site, count);
	}
	for (at = 0; at < count; at++) {
		ncfg_json_doc_t *doc = ncfg_json_parse(items[at], strlen(items[at]), NULL, 0);
		char             id[64];
		ncfg_buf_t       detail;
		ncfg_buf_t       detail_text;

		if (!doc) {
			continue;
		}
		id[0] = '\0';
		(void)ncfg_json_copy_member(doc, ncfg_json_root(doc), "id", id, sizeof(id));
		ncfg_json_free(doc);
		if (strspn(id, "0123456789abcdefABCDEF-") != strlen(id) || !id[0]) {
			continue;
		}
		(void)snprintf(path, sizeof(path), "sites/%s/devices/%s", client.site_id, id);
		ncfg_buf_init(&detail, NCFG_HTTP_BODY_MAX);
		if (!ncfg_unifi_call(&client, "GET", path, NULL, &detail, err, sizeof(err))) {
			(void)fprintf(stderr, "ncfg: %s\n", err);
			code = NCFG_CLI_EXIT_FAILED;
			ncfg_buf_free(&detail);
			continue;
		}
		doc = ncfg_json_parse(detail.data ? detail.data : "", detail.length, err, sizeof(err));
		detail_text = detail;
		if (!doc) {
			ncfg_buf_free(&detail_text);
			(void)fprintf(stderr, "ncfg: device %s: %s\n", id, err);
			code = NCFG_CLI_EXIT_FAILED;
			continue;
		}
		if (json) {
			/* As the controller answered: nothing in a device is secret. */
			ncfg_buf_add_text(&out, out.length > 1u ? "," : "");
			ncfg_buf_add_text(&out, ncfg_buf_text(&detail_text));
		} else {
			print_device(doc, ncfg_buf_text(&names));
		}
		ncfg_buf_free(&detail_text);
		ncfg_json_free(doc);
	}
	if (json) {
		ncfg_buf_t pretty;

		ncfg_buf_add_char(&out, ']');
		ncfg_buf_init(&pretty, 0);
		ncfg_out_writef("%s\n", ncfg_json_pretty(ncfg_buf_text(&out), &pretty)
		    ? ncfg_buf_text(&pretty) : ncfg_buf_text(&out));
		ncfg_buf_free(&pretty);
	}
	ncfg_buf_free(&out);
	ncfg_buf_free(&names);
	for (at = 0; at < count; at++) {
		free(items[at]);
	}
	free(items);
	ncfg_unifi_disconnect(&client);
	return code;
}
