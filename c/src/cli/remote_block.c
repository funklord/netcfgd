/*
 * remote_block.c -- one key of `global { remote }`, set by the daemon where that
 * block stands (project.md 10.1061).
 *
 * `ncfg pair open` and `ncfg visitor let` each want one key of it, and a `remote`
 * block in two files does not compile: the second refused, or -- written over the
 * first one's file -- took the other's key away. So the block there is gains the
 * key, whichever file it is in, and a file of its own is for where there is none.
 */
#include "cli_internal.h"
#include "subcommand_internal.h"

#include "ncfg/ast.h"
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/parse.h"
#include "ncfg/proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* `KEY = VALUE` in the `remote` block of `text`, changed or added, into `out`.
 * 0 where the text has no such block; -1 where it does not parse. */
static int with_key(const char *text, const char *key, const char *value_text, ncfg_buf_t *out)
{
	ncfg_ast_file_t        *file = NULL;
	char                    err[NCFG_ERROR_MAX];
	const ncfg_ast_block_t *remote = NULL;
	const ncfg_ast_value_t *value = NULL;
	size_t                  at;
	size_t                  from;
	size_t                  to;

	if (!ncfg_parse(text, strlen(text), &file, NULL, err, sizeof(err))) {
		return -1;
	}
	for (at = 0; at < file->items.count && !remote; at++) {
		const ncfg_ast_item_t *item = file->items.at[at];
		size_t                 each;

		for (each = 0; item->kind == NCFG_AST_ITEM_BLOCK &&
		    strcmp(item->as.block.head, "global") == 0 && each < item->as.block.items.count; each++) {
			const ncfg_ast_item_t *inner = item->as.block.items.at[each];

			if (inner->kind == NCFG_AST_ITEM_BLOCK && strcmp(inner->as.block.head, "remote") == 0) {
				remote = &inner->as.block;
			}
		}
	}
	if (!remote) {
		ncfg_ast_file_free(file);
		return 0;
	}
	for (at = 0; at < remote->items.count; at++) {
		const ncfg_ast_item_t *item = remote->items.at[at];

		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT &&
		    strcmp(item->as.assignment.key, key) == 0) {
			value = item->as.assignment.value;
		}
	}
	if (value) {
		from = value->span.offset;
		to = from + value->span.length;
		ncfg_buf_addf(out, "%.*s%s%s", (int)from, text, value_text, text + to);
	} else {
		from = remote->span.offset + strcspn(text + remote->span.offset, "{") + 1u;
		ncfg_buf_addf(out, "%.*s\n\t\t%s = %s%s%s", (int)from, text, key, value_text,
		    text[from] == '\n' ? "" : "\n\t\t", text + from);
	}
	ncfg_ast_file_free(file);
	return 1;
}

int ncfg_cli_remote_set(const char *socket, const char *key, const char *value,
    const char *fresh_name, const char *fresh_text, char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	ncfg_buf_t           text;
	char                 name[NCFG_CLI_TEXT_MAX];
	int                  found = 0;
	int                  ok;
	size_t               at;

	(void)snprintf(name, sizeof(name), "%s", fresh_name);
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_LIST;
	if (!ncfg_cli_ask(socket, &request, &message, err, err_size)) {
		return 0;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_CONFIGS) {
		(void)ncfg_cli_describe_answer(&message.u.response, err, err_size);
		ncfg_proto_message_free(&message);
		return 0;
	}
	ncfg_buf_init(&text, 0);
	for (at = 0; !found && at < message.u.response.u.configs.count; at++) {
		const ncfg_proto_config_file_t *file = &message.u.response.u.configs.items[at];
		char                           *copy = strndup(file->text.bytes, file->text.length);

		found = copy && with_key(copy, key, value, &text) == 1;
		free(copy);
		if (found) {
			(void)snprintf(name, sizeof(name), "%.*s", (int)file->name.length,
			    file->name.bytes ? file->name.bytes : "");
		}
	}
	ncfg_proto_message_free(&message);
	if (!found) {
		ncfg_buf_addf(&text, "%s", fresh_text);
	}
	if (!name[0]) {
		ncfg_buf_free(&text);
		return 2;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = ncfg_proto_str(name);
	request.u.put.text = ncfg_proto_str(ncfg_buf_text(&text));
	request.u.put.replace = 1u;
	ok = !ncfg_buf_failed(&text) && ncfg_cli_ask_ok(socket, &request, err, err_size);
	ncfg_buf_free(&text);
	return ok;
}
