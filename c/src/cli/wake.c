/*
 * wake.c -- `ncfg wake DEVICE [IFACE]`: a device on a network of this machine's, or with
 * `--at` of another's, switched on (project.md 10.1189).
 */
#include "subcommand_internal.h"

#include "ncfg/base.h"

#include <string.h>

int ncfg_cli_wake(const ncfg_cli_options_t *options, const char **positional, size_t count, char *err,
    size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 socket[NCFG_CLI_PATH_MAX];
	size_t               at;
	int                  ok = 0;

	if (count < 1u || count > 2u) {
		ncfg_error_set(err, err_size, "`ncfg wake DEVICE [IFACE]` takes the name, the address or the "
		    "hardware address of one device");
		return 0;
	}
	if (!ncfg_cli_daemon_socket(options, socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "the run directory makes a socket path too long to connect to");
		return 0;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WAKE;
	request.u.wake.device = ncfg_proto_str(positional[0]);
	if (count == 2u) {
		request.u.wake.interface = ncfg_proto_str(positional[1]);
	}
	if (!ncfg_cli_ask(socket, &request, &message, err, err_size)) {
		return 0;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_WAKE) {
		(void)ncfg_cli_describe_answer(&message.u.response, err, err_size);
	} else {
		const ncfg_proto_str_t  device = message.u.response.u.wake.device;
		const ncfg_proto_strs_t called = message.u.response.u.wake.interfaces;

		ok = 1;
		if (options->json) {
			ncfg_out_writef("{\"device\":\"%.*s\",\"interfaces\":[", (int)device.length, device.bytes);
			for (at = 0; at < called.count; at++) {
				ncfg_out_writef("%s\"%.*s\"", at ? "," : "", (int)called.items[at].length,
				    called.items[at].bytes);
			}
			ncfg_out_line("]}");
		} else {
			ncfg_out_writef("called %.*s to wake on", (int)device.length, device.bytes);
			for (at = 0; at < called.count; at++) {
				ncfg_out_writef("%s %.*s", at ? "," : "", (int)called.items[at].length,
				    called.items[at].bytes);
			}
			ncfg_out_line(". It wakes only where its own settings let it, often `Wake on LAN` in its "
			    "BIOS, and says nothing back");
		}
	}
	ncfg_proto_message_free(&message);
	return ok;
}
