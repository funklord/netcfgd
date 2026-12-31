/*
 * wifi_button.c -- a device without a keyboard joins by its button (project.md 10.1183).
 *
 * THE BUTTON
 *   Wi-Fi Protected Setup's, which hostapd carries out: pressed here, the access point hands
 *   its passphrase to the one device whose own button is pressed within two minutes, and to
 *   none where two are. Nothing here waits: a press answers at once, and a client asks again
 *   what came of it.
 */
#include "ncfg/daemon.h"

#include "ncfg/hostapd.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/supplicant.h"

#include <stdio.h>
#include <string.h>

/* One access point asked; more than hostapd answers `WPS_GET_STATUS` with. */
#define REPLY_MAX 1024u

static const ncfg_access_point_t *point_on(const ncfg_document_t *document, const char *interface,
    char *err, size_t err_size)
{
	size_t at;

	for (at = 0; document && at < document->access_point_count; at++) {
		const ncfg_access_point_t *point = &document->access_points[at];

		if (!point->device || strcmp(point->device, interface) != 0) {
			continue;
		}
		if (!point->join_button) {
			ncfg_error_set(err, err_size,
			    "the access point `%s` lets nobody join by a button: `join_button = true` in its "
			    "`access_point` block is what turns that on", point->id);
			return NULL;
		}
		return point;
	}
	ncfg_error_set(err, err_size, "`%s` runs no access point, so there is none to join", interface);
	return NULL;
}

int ncfg_wifi_button_encode(const char *interface, const char *access_point, const char *state,
    const char *station, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_json_writer_t writer;

	ncfg_json_write_init(&writer, out);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_member_string(&writer, "response", "wifi_button");
	ncfg_json_write_member_string(&writer, "interface", interface);
	ncfg_json_write_member_string(&writer, "access_point", access_point ? access_point : "");
	ncfg_json_write_member_string(&writer, "state", state);
	if (station && station[0]) {
		ncfg_json_write_member_string(&writer, "station", station);
	}
	ncfg_json_write_object_end(&writer);
	if (!ncfg_json_write_done(&writer)) {
		out->failed = 1;
		ncfg_error_set(err, err_size, "out of memory answering the button press");
		return 0;
	}
	return 1;
}

int ncfg_wifi_button(const ncfg_wifi_where_t *where, const ncfg_document_t *document,
    const char *interface, int press, ncfg_buf_t *out, char *err, size_t err_size)
{
	const ncfg_access_point_t *point;
	ncfg_supplicant_client_t  *client;
	ncfg_hostapd_button_t      state;
	char                       ctrl_dir[512];
	char                       reply[REPLY_MAX] = "";
	char                       station[NCFG_STATION_ADDRESS_SIZE];
	char                       why[NCFG_ERROR_MAX] = "";
	char                       refused[NCFG_ERROR_MAX] = "";
	int                        pressed;
	int                        ok;

	if (!where || !where->run_dir || !interface || !out) {
		ncfg_error_set(err, err_size, "a button press is missing what it names");
		return 0;
	}
	point = point_on(document, interface, err, err_size);
	if (!point || !ncfg_hostapd_ctrl_dir(where->run_dir, ctrl_dir, sizeof(ctrl_dir), err, err_size)) {
		return 0;
	}
	client = ncfg_supplicant_connect(ctrl_dir, interface, why, sizeof(why));
	if (!client) {
		ncfg_error_set(err, err_size, "the access point on %s does not answer: %s", interface, why);
		return 0;
	}
	pressed = press && ncfg_supplicant_command(client, "WPS_PBC", why, sizeof(why));
	ok = ncfg_supplicant_ask(client, "WPS_GET_STATUS", reply, sizeof(reply),
	    refused, sizeof(refused));
	ncfg_supplicant_client_free(client);
	state = ncfg_hostapd_parse_button(ok ? reply : "", station);
	/* A press while two devices ask is answered `FAIL` and nothing else, and why is in the
	 * status: that is what to tell, not that hostapd would not. */
	if (ok && press && !pressed && state != NCFG_HOSTAPD_BUTTON_OVERLAP) {
		ok = 0;
	} else if (!ok) {
		(void)snprintf(why, sizeof(why), "%s", refused);
	}
	if (!ok) {
		ncfg_error_set(err, err_size, "the access point on %s would not take the button: %s",
		    interface, why);
		return 0;
	}
	if (press && !pressed) {
		ncfg_log_emitf("wifi", NCFG_LOG_NOTE,
		    "the button of `%s` on %s is not pressed: two devices ask to be let in at once",
		    point->id, interface);
	} else if (press) {
		ncfg_log_emitf("wifi", NCFG_LOG_NOTE,
		    "the button is pressed for `%s` on %s: the one device whose own button is pressed "
		    "within two minutes is given its passphrase", point->id, interface);
	}
	return ncfg_wifi_button_encode(interface, point->id, ncfg_hostapd_button_word(state), station,
	    out, err, err_size);
}
