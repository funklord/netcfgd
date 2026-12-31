/*
 * log.c -- `ncfg log`: the daemon's latest log lines, asked of the daemon
 * (project.md 10.1167).
 *
 * The journal is the whole of it and stays the place for history. This is for
 * whoever is not at it: `--at HOST` on another machine, a system whose log is a
 * ring in memory shared with everything else, or none at all.
 */
#include "cli_internal.h"
#include "subcommand_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/cli.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/proto.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static int say_json(const ncfg_proto_response_t *answer, char *err, size_t err_size)
{
	ncfg_json_writer_t writer;
	ncfg_buf_t         out;
	size_t             at;
	int                ok;

	ncfg_buf_init(&out, 0);
	ncfg_json_write_init(&writer, &out);
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < answer->u.log.count; at++) {
		const ncfg_proto_log_line_t *line = &answer->u.log.items[at];

		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_int(&writer, "number", line->number);
		ncfg_json_write_member_int(&writer, "at_ms", line->at_ms);
		ncfg_json_write_key(&writer, "level");
		ncfg_json_write_string_bytes(&writer, line->level.bytes, line->level.length);
		ncfg_json_write_key(&writer, "subsystem");
		ncfg_json_write_string_bytes(&writer, line->subsystem.bytes, line->subsystem.length);
		ncfg_json_write_key(&writer, "text");
		ncfg_json_write_string_bytes(&writer, line->text.bytes, line->text.length);
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	ok = ncfg_cli_say_json(&writer, "the log", err, err_size);
	ncfg_buf_free(&out);
	return ok;
}

/* What another machine wrote moves nothing on this terminal. */
static const char *plain(ncfg_proto_str_t text, char *out, size_t out_size)
{
	char *at;

	(void)ncfg_cli_text(text, out, out_size);
	for (at = out; *at != '\0'; at++) {
		if ((unsigned char)*at < 0x20u || *at == 0x7f) {
			*at = ' ';
		}
	}
	return out;
}

/* One line as the journal has it, its time in front in this machine's own zone. */
static void say_line(const ncfg_proto_log_line_t *line)
{
	const time_t    when = (time_t)(line->at_ms / 1000);
	struct tm       local;
	char            stamp[32] = "?";
	char            level[16];
	char            subsystem[NCFG_LOG_SUBSYSTEM_MAX];
	char            text[NCFG_LOG_KEPT_TEXT * 2u];
	ncfg_severity_t severity;
	const char     *label = NULL;

	if (localtime_r(&when, &local)) {
		(void)strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &local);
	}
	(void)plain(line->level, level, sizeof(level));
	(void)plain(line->subsystem, subsystem, sizeof(subsystem));
	(void)plain(line->text, text, sizeof(text));
	if (ncfg_log_from_name(level, &severity)) {
		label = ncfg_log_label(severity);
	}
	ncfg_out_writef("%s [%s] %s%s%s\n", stamp, subsystem, label ? label : "", label ? ": " : "",
	    text);
}

int ncfg_cli_log(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 socket[NCFG_CLI_TEXT_MAX];
	size_t               at;
	int                  ok = 1;

	(void)positional;
	if (count != 0u) {
		ncfg_error_set(err, err_size, "`ncfg log` takes no words, only options: `--at HOST` "
		    "for another machine's, `--json` for a program");
		return 0;
	}
	if (!ncfg_cli_daemon_socket(options, socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "the run directory makes a socket path too long to "
		    "connect to");
		return 0;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_LOG;
	if (!ncfg_cli_ask(socket, &request, &message, err, err_size)) {
		return 0;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_LOG) {
		(void)ncfg_cli_describe_answer(&message.u.response, err, err_size);
		ncfg_proto_message_free(&message);
		return 0;
	}
	if (options->json) {
		ok = say_json(&message.u.response, err, err_size);
	} else {
		for (at = 0; at < message.u.response.u.log.count; at++) {
			say_line(&message.u.response.u.log.items[at]);
		}
	}
	ncfg_proto_message_free(&message);
	return ok;
}
