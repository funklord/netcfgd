/*
 * traffic.c -- `ncfg traffic`: which device uses the internet now (project.md 10.1177).
 *
 * The daemon compares two looks at the kernel's connections, so it is asked twice, two
 * seconds apart, unless somebody else's look is there to compare with.
 */
#include "cli_internal.h"
#include "subcommand_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/cli.h"
#include "ncfg/json_write.h"
#include "ncfg/proto.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#define BETWEEN_SECONDS 2

static const char *plain(ncfg_proto_str_t text, char *out, size_t out_size)
{
	(void)ncfg_cli_text(text, out, out_size);
	return ncfg_cli_plain(out);
}

/* Bits a second, in the unit a connection is sold by. */
static void rate(int64_t bytes, int64_t over_ms, char *out, size_t out_size)
{
	const double bits = over_ms > 0 ? (double)bytes * 8000.0 / (double)over_ms : 0.0;

	if (bits >= 1e6) {
		(void)snprintf(out, out_size, "%.1f Mbit/s", bits / 1e6);
	} else {
		(void)snprintf(out, out_size, "%.0f kbit/s", bits / 1e3);
	}
}

static int say_json(const ncfg_proto_response_t *answer, char *err, size_t err_size)
{
	ncfg_json_writer_t writer;
	ncfg_buf_t         out;
	size_t             at;
	int                ok;

	ncfg_buf_init(&out, 0);
	ncfg_json_write_init(&writer, &out);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_member_int(&writer, "over_ms", answer->u.traffic.over_ms);
	ncfg_json_write_member_int(&writer, "uncounted", answer->u.traffic.uncounted);
	ncfg_json_write_key(&writer, "devices");
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < answer->u.traffic.count; at++) {
		const ncfg_proto_traffic_t *row = &answer->u.traffic.items[at];

		ncfg_json_write_object_begin(&writer);
		if (row->address.bytes) {
			ncfg_json_write_key(&writer, "address");
			ncfg_json_write_string_bytes(&writer, row->address.bytes, row->address.length);
		}
		if (row->mac.bytes) {
			ncfg_json_write_key(&writer, "mac");
			ncfg_json_write_string_bytes(&writer, row->mac.bytes, row->mac.length);
		}
		if (row->name.bytes) {
			ncfg_json_write_key(&writer, "name");
			ncfg_json_write_string_bytes(&writer, row->name.bytes, row->name.length);
		}
		ncfg_json_write_member_int(&writer, "down", row->down);
		ncfg_json_write_member_int(&writer, "up", row->up);
		ncfg_json_write_member_int(&writer, "connections", row->connections);
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_object_end(&writer);
	ok = ncfg_cli_say_json(&writer, "the traffic", err, err_size);
	ncfg_buf_free(&out);
	return ok;
}

static void say(const ncfg_proto_response_t *answer)
{
	size_t at;

	if (answer->u.traffic.count == 0u) {
		ncfg_out_line("no device has a connection to the internet now");
	} else {
		ncfg_out_writef("%-24s %-28s %14s %14s %6s\n", "DEVICE", "ADDRESS", "DOWN", "UP", "OPEN");
	}
	for (at = 0; at < answer->u.traffic.count; at++) {
		const ncfg_proto_traffic_t *row = &answer->u.traffic.items[at];
		char                        name[96];
		char                        address[96];
		char                        down[32];
		char                        up[32];

		rate(row->down, answer->u.traffic.over_ms, down, sizeof(down));
		rate(row->up, answer->u.traffic.over_ms, up, sizeof(up));
		ncfg_out_writef("%-24s %-28s %14s %14s %6lld\n",
		    !row->address.bytes ? "this machine"
		        : row->name.bytes ? plain(row->name, name, sizeof(name))
		        : row->mac.bytes  ? plain(row->mac, name, sizeof(name)) : "-",
		    row->address.bytes ? plain(row->address, address, sizeof(address)) : "-", down, up,
		    (long long)row->connections);
	}
	if (answer->u.traffic.uncounted > 0) {
		ncfg_out_writef("%lld connection(s) from before counting began show as idle until they are "
		    "opened again\n", (long long)answer->u.traffic.uncounted);
	}
}

int ncfg_cli_traffic(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 socket[NCFG_CLI_TEXT_MAX];
	int                  asked;
	int                  ok = 1;

	(void)positional;
	if (count != 0u) {
		ncfg_error_set(err, err_size, "`ncfg traffic` takes no words, only options: `--at HOST` "
		    "for another machine's, `--json` for a program");
		return 0;
	}
	if (!ncfg_cli_daemon_socket(options, socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "the run directory makes a socket path too long to "
		    "connect to");
		return 0;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_TRAFFIC;
	for (asked = 0;; asked++) {
		const struct timespec between = { BETWEEN_SECONDS, 0 };

		if (!ncfg_cli_ask(socket, &request, &message, err, err_size)) {
			return 0;
		}
		if (message.u.response.kind != NCFG_PROTO_RESP_TRAFFIC) {
			(void)ncfg_cli_describe_answer(&message.u.response, err, err_size);
			ncfg_proto_message_free(&message);
			return 0;
		}
		if (asked == 1 || message.u.response.u.traffic.over_ms > 0) {
			break;
		}
		ncfg_proto_message_free(&message);
		(void)nanosleep(&between, NULL);
	}
	if (options->json) {
		ok = say_json(&message.u.response, err, err_size);
	} else {
		say(&message.u.response);
	}
	ncfg_proto_message_free(&message);
	return ok;
}
