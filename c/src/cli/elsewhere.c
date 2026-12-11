/*
 * elsewhere.c -- another host's plan, explanation and configuration, read
 * before it is changed from here (project.md 10.968).
 *
 * `ncfg plan` and `ncfg explain` work without a daemon on purpose, reading
 * this machine themselves (design section 4.4). Another host's are its own
 * daemon's to say, so these ask it and print the answer in the same words.
 */
#include "cli_internal.h"
#include "subcommand_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/plan.h"

#include <stdio.h>
#include <string.h>

/* A member's text, or NULL where it is absent or not a string. */
static const char *text_at(const ncfg_json_doc_t *doc, uint32_t object, const char *name,
    char *out, size_t out_size)
{
	size_t      length = 0;
	const char *text = ncfg_json_string(doc, ncfg_json_member(doc, object, name), &length);

	if (!text) {
		return NULL;
	}
	(void)snprintf(out, out_size, "%.*s", (int)(length < out_size ? length : out_size - 1u), text);
	return out;
}

void ncfg_cli_print_plan_answer(const ncfg_json_doc_t *doc, uint32_t plan)
{
	static char    one[4][NCFG_DESCRIBE_MAX];
	const uint32_t actions = ncfg_json_member(doc, plan, "actions");
	const uint32_t warnings = ncfg_json_member(doc, plan, "warnings");
	const uint32_t refusals = ncfg_json_member(doc, plan, "refusals");
	uint32_t       at;

	if (ncfg_json_count(doc, actions) == 0u) {
		ncfg_out_line("nothing to do");
	}
	for (at = 0; at < ncfg_json_count(doc, actions); at++) {
		const uint32_t action = ncfg_json_at(doc, actions, at);
		const uint32_t why = ncfg_json_member(doc, action, "reason");
		const uint32_t tagged = ncfg_json_member(doc, action, "op");
		char           op[64], line[NCFG_DESCRIBE_MAX];
		ncfg_reason_t  reason;

		memset(&reason, 0, sizeof(reason));
		reason.interface = text_at(doc, why, "interface", one[0], sizeof(one[0]));
		reason.field = text_at(doc, why, "field", one[1], sizeof(one[1]));
		reason.desired = text_at(doc, why, "desired", one[2], sizeof(one[2]));
		reason.observed = text_at(doc, why, "observed", one[3], sizeof(one[3]));
		if (!text_at(doc, tagged, "op", op, sizeof(op)) &&
		    !text_at(doc, action, "op", op, sizeof(op))) {
			(void)snprintf(op, sizeof(op), "?");
		}
		ncfg_out_writef("%3u  %s\n", (unsigned)at,
		    ncfg_action_describe(op, &reason, line, sizeof(line)));
	}
	for (at = 0; at < ncfg_json_count(doc, warnings); at++) {
		const uint32_t warning = ncfg_json_at(doc, warnings, at);
		const char    *link = text_at(doc, warning, "interface", one[0], sizeof(one[0]));

		ncfg_out_writef("warning: %s%s%s\n", link ? link : "", link ? ": " : "",
		    text_at(doc, warning, "message", one[1], sizeof(one[1])) ? one[1] : "?");
	}
	for (at = 0; at < ncfg_json_count(doc, refusals); at++) {
		const uint32_t refusal = ncfg_json_at(doc, refusals, at);

		ncfg_out_writef("refused %s on %s: %s depends on it\n",
		    text_at(doc, refusal, "op", one[0], sizeof(one[0])) ? one[0] : "?",
		    text_at(doc, refusal, "interface", one[1], sizeof(one[1])) ? one[1] : "?",
		    text_at(doc, refusal, "guard", one[2], sizeof(one[2])) ? one[2] : "something");
	}
}

void ncfg_cli_print_explanation_answer(const ncfg_proto_explanation_t *answer)
{
	size_t at;

	ncfg_out_writef("%.*s\n", (int)answer->subject.length, answer->subject.bytes);
	for (at = 0; at < answer->fact_count; at++) {
		const ncfg_proto_fact_t *fact = &answer->facts[at];

		ncfg_out_writef("  %-10.*s %.*s\n", (int)fact->topic.length, fact->topic.bytes,
		    (int)fact->detail.length, fact->detail.bytes);
		if (fact->source.bytes) {
			ncfg_out_writef("  %-10s %.*s\n", "", (int)fact->source.length, fact->source.bytes);
		}
	}
}

int ncfg_cli_config_read(const ncfg_cli_options_t *options, const char *name, char *err,
    size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 run_dir[NCFG_CLI_TEXT_MAX];
	char                 socket[NCFG_CLI_TEXT_MAX];
	size_t               at;
	int                  found = !name;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_LIST;
	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (!ncfg_cli_socket_path(run_dir, socket, sizeof(socket)) ||
	    !ncfg_cli_ask(socket, &request, &message, err, err_size)) {
		return 0;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_CONFIGS) {
		(void)ncfg_cli_describe_answer(&message.u.response, err, err_size);
		ncfg_proto_message_free(&message);
		return 0;
	}
	for (at = 0; at < message.u.response.u.configs.count; at++) {
		const ncfg_proto_config_file_t *file = &message.u.response.u.configs.items[at];

		if (!name) {
			ncfg_out_writef("%-28.*s %.*s\n", (int)file->name.length,
			    file->name.bytes ? file->name.bytes : "", (int)file->file.length,
			    file->file.bytes ? file->file.bytes : "");
		} else if ((file->name.length == strlen(name) &&
		            strncmp(file->name.bytes, name, file->name.length) == 0) ||
		    (file->file.length == strlen(name) &&
		            strncmp(file->file.bytes, name, file->file.length) == 0)) {
			ncfg_out_writef("%.*s", (int)file->text.length, file->text.bytes);
			found = 1;
		}
	}
	ncfg_proto_message_free(&message);
	if (!found) {
		ncfg_error_set(err, err_size, "there is no `%s` there; `ncfg config list` has the names",
		    name);
	}
	return found;
}
