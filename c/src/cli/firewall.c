/*
 * firewall.c -- `ncfg firewall import`: the firewall this machine runs in
 * iptables or nftables, as netcfgd's (project.md 10.1057).
 *
 *   ncfg firewall import                what it would be, and what it would not
 *   ncfg firewall import take [anyway]  switch to it, undone unless confirmed
 *
 * **The daemon reads, converts and writes; this shows and asks** (0127). What
 * `take` sends is the text it was given, under the name the window's firewall
 * tab saves by, so that what was imported is edited like anything written
 * there.
 *
 * **Never without a window.** A firewall is the one change that can end the
 * connection it was asked over, and whoever takes one over has not read every
 * rule of it; `config_put` refuses where the window could not be opened.
 */
#include "cli_internal.h"
#include "subcommand_internal.h"

#include "ncfg/base.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DROP_IN      "firewall"
#define WINDOW_S     120
#define USAGE \
	"`ncfg firewall import` shows what this machine's firewall would be here, and " \
	"`ncfg firewall import take` switches to it"

static int say_json(const ncfg_proto_response_t *answer, char *err, size_t err_size)
{
	ncfg_json_writer_t writer;
	ncfg_buf_t         out;
	size_t             at;
	int                ok;

	ncfg_buf_init(&out, 0);
	ncfg_json_write_init(&writer, &out);
	ncfg_json_write_object_begin(&writer);
	if (answer->u.firewall_import.text.bytes) {
		ncfg_json_write_key(&writer, "text");
		ncfg_json_write_string_bytes(&writer, answer->u.firewall_import.text.bytes,
		    answer->u.firewall_import.text.length);
	}
	if (answer->u.firewall_import.name.bytes) {
		ncfg_json_write_key(&writer, "name");
		ncfg_json_write_string_bytes(&writer, answer->u.firewall_import.name.bytes,
		    answer->u.firewall_import.name.length);
	}
	ncfg_json_write_key(&writer, "remarks");
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < answer->u.firewall_import.remark_count; at++) {
		const ncfg_proto_remark_t *remark = &answer->u.firewall_import.remarks[at];

		ncfg_json_write_object_begin(&writer);
		if (remark->line.bytes) {
			ncfg_json_write_key(&writer, "line");
			ncfg_json_write_string_bytes(&writer, remark->line.bytes, remark->line.length);
		}
		ncfg_json_write_key(&writer, "why");
		ncfg_json_write_string_bytes(&writer, remark->why.bytes, remark->why.length);
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_object_end(&writer);
	ok = ncfg_cli_say_json(&writer, "the firewall", err, err_size);
	ncfg_buf_free(&out);
	return ok;
}

/* The rules left out, and then what there is to know. How many were left out. */
static size_t say_remarks(const ncfg_proto_response_t *answer)
{
	size_t left = 0;
	size_t at;

	for (at = 0; at < answer->u.firewall_import.remark_count; at++) {
		const ncfg_proto_remark_t *remark = &answer->u.firewall_import.remarks[at];

		if (remark->line.bytes) {
			if (left++ == 0u) {
				ncfg_out_writef("\nNOT CONVERTED, and gone after a switch:\n");
			}
			ncfg_out_writef("  %.*s\n    %.*s\n", (int)remark->line.length, remark->line.bytes,
			    (int)remark->why.length, remark->why.bytes);
		}
	}
	for (at = 0; at < answer->u.firewall_import.remark_count; at++) {
		const ncfg_proto_remark_t *remark = &answer->u.firewall_import.remarks[at];

		if (!remark->line.bytes) {
			ncfg_out_writef("\nnote: %.*s\n", (int)remark->why.length, remark->why.bytes);
		}
	}
	return left;
}

int ncfg_cli_firewall(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 socket[NCFG_CLI_TEXT_MAX];
	char                 at[NCFG_CLI_TEXT_MAX];
	const int            take = count >= 2u && strcmp(positional[1], "take") == 0;
	const int            anyway = take && count == 3u && strcmp(positional[2], "anyway") == 0;
	size_t               left;
	int                  ok = 0;

	if (count < 1u || strcmp(positional[0], "import") != 0 || (count >= 2u && !take) ||
	    (count == 3u && !anyway) || count > 3u) {
		ncfg_error_set(err, err_size, USAGE);
		return 0;
	}
	(void)ncfg_cli_at_words(options, at, sizeof(at));
	if (!ncfg_cli_daemon_socket(options, socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "the run directory makes a socket path too long to "
		    "connect to");
		return 0;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_FIREWALL_IMPORT;
	if (!ncfg_cli_ask(socket, &request, &message, err, err_size)) {
		return 0;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_FIREWALL_IMPORT) {
		(void)ncfg_cli_describe_answer(&message.u.response, err, err_size);
		ncfg_proto_message_free(&message);
		return 0;
	}
	if (!take) {
		if (options->json) {
			ok = say_json(&message.u.response, err, err_size);
		} else {
			if (message.u.response.u.firewall_import.text.bytes) {
				ncfg_out_writef("%.*s", (int)message.u.response.u.firewall_import.text.length,
				    message.u.response.u.firewall_import.text.bytes);
			} else {
				ncfg_out_line("nothing here filters or translates that could be taken over");
			}
			(void)say_remarks(&message.u.response);
			if (message.u.response.u.firewall_import.text.bytes) {
				ncfg_out_writef("\n`ncfg firewall import take%s` switches to it, and back again unless "
				    "`ncfg confirm%s` follows.\n", at, at);
			}
			ok = 1;
		}
		ncfg_proto_message_free(&message);
		return ok;
	}
	if (!message.u.response.u.firewall_import.text.bytes) {
		ncfg_error_set(err, err_size, "nothing here filters or translates that could be taken over");
		ncfg_proto_message_free(&message);
		return 0;
	}
	for (left = 0; left < message.u.response.u.firewall_import.remark_count &&
	    !message.u.response.u.firewall_import.remarks[left].line.bytes; left++) {
	}
	if (left < message.u.response.u.firewall_import.remark_count && !anyway) {
		(void)say_remarks(&message.u.response);
		ncfg_error_set(err, err_size, "nothing was changed: the rules above have no equal here. "
		    "`ncfg firewall import take anyway` switches without them");
		ncfg_proto_message_free(&message);
		return 0;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = message.u.response.u.firewall_import.name.bytes
	    ? message.u.response.u.firewall_import.name : ncfg_proto_str(DROP_IN);
	request.u.put.text = message.u.response.u.firewall_import.text;
	request.u.put.confirm.present = 1;
	request.u.put.confirm.value = options->confirm.has && options->confirm.value > 0
	    ? options->confirm.value : WINDOW_S;
	ok = ncfg_cli_ask_ok(socket, &request, err, err_size);
	if (ok && !options->json) {
		ncfg_out_writef("netcfgd is switching to it. See that you still reach %s machine and what "
		                "it serves, then\n\n  ncfg confirm%s\n\nwithin %lld seconds. Without that, "
		                "or on `ncfg revert%s`, the old rules are back as they were.\n",
		    options->at ? "that" : "this", at, (long long)request.u.put.confirm.value, at);
	} else if (ok) {
		ncfg_out_writef("{\"confirm_within\":%lld}\n", (long long)request.u.put.confirm.value);
	}
	ncfg_proto_message_free(&message);
	return ok;
}
