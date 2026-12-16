/*
 * visit.c -- visits, over fuzznet's typed client. `ncfg/visit.h` says what for.
 *
 * Nothing is decided here: who may visit, and what each may do, is fuzznet's to
 * keep and to judge (its secs 1835 to 1857), and netcfgd takes the lower of that
 * and its own `remote { visitors }`. What this adds is which procedures are
 * netcfgd's, so a grant covers all of them and nobody has to know their names.
 */
#include "ncfg/visit.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "local/rpc.h"
#include "local/rpc_err.h"

/* The logins a shut door opens for, which is fuzznet's name for them. */
#define DOOR_AUDIENCE "config"

/* A client of the node at SOCKET, on the heap: it holds a whole reply. */
static fzn_rpc_t *client_of(const char *socket, char *err, size_t err_size)
{
	fzn_rpc_t *c = malloc(sizeof(*c));

	if (!c) {
		ncfg_error_set(err, err_size, "out of memory");
		return NULL;
	}
	fzn_rpc_init(c);
	if (!socket || strlen(socket) >= sizeof(c->node_socket)) {
		ncfg_error_set(err, err_size, "the node's socket path is too long to connect to");
		free(c);
		return NULL;
	}
	(void)snprintf(c->node_socket, sizeof(c->node_socket), "%s", socket);
	return c;
}

/* The end of every call: the client let go, and what it said where it failed. */
static int finish(fzn_rpc_t *c, int rc, const char *doing, char *err, size_t err_size)
{
	if (rc != FZN_RPC_OK) {
		ncfg_error_set(err, err_size, "%s: %s", doing,
		    c->error[0] ? c->error : "the node did not say why not");
		ncfg_log_emitf("visit", NCFG_LOG_DEBUG, "%s did not go through: %s", doing,
		    c->error[0] ? c->error : "no reason given");
	}
	free(c);
	return rc == FZN_RPC_OK;
}

/* netcfgd's own procedures, as fuzznet's grants name them. */
static size_t subjects(fzn_rpc_door_subject_t *out, size_t cap)
{
	size_t count = 0;

	while (count < cap && ncfg_node_welcomed[count]) {
		(void)snprintf(out[count].name, sizeof(out[count].name), "%s",
		    ncfg_node_welcomed[count]);
		count++;
	}
	return count;
}

int ncfg_visitor_let(const char *socket, const char *principal, ncfg_visitors_t tier,
    ncfg_visitor_let_t *told, char *err, size_t err_size)
{
	static const int       levels[] = { FZN_RPC_LET_NOTHING, FZN_RPC_LET_LOOK,
		FZN_RPC_LET_CHANGE, FZN_RPC_LET_ALL };
	fzn_rpc_door_subject_t ours[16];
	fzn_rpc_let_t          let;
	fzn_rpc_t             *c;
	int                    rc;

	memset(told, 0, sizeof(*told));
	if ((size_t)tier >= sizeof(levels) / sizeof(levels[0])) {
		ncfg_error_set(err, err_size, "a visitor is let in to view, laptop or admin");
		return 0;
	}
	c = client_of(socket, err, err_size);
	if (!c) {
		return 0;
	}
	memset(&let, 0, sizeof(let));
	rc = fzn_rpc_visitor_let(c, principal, levels[tier], ours,
	    subjects(ours, sizeof(ours) / sizeof(ours[0])), &let);
	(void)snprintf(told->password, sizeof(told->password), "%s", let.password);
	explicit_bzero(let.password, sizeof(let.password));
	told->opened = let.opened && rc == FZN_RPC_OK;
	told->standing = let.password_state == FZN_RPC_PASSWORD_SHORT ? NCFG_VISIT_PASSWORD_SHORT
	    : let.password_state == FZN_RPC_PASSWORD_MANAGED          ? NCFG_VISIT_PASSWORD_MANAGED
	                                                              : NCFG_VISIT_PASSWORD_GOOD;
	return finish(c, rc, "letting them in", err, err_size);
}

int ncfg_visitor_forbid(const char *socket, const char *principal, char *err, size_t err_size)
{
	fzn_rpc_door_subject_t ours[16];
	fzn_rpc_t             *c = client_of(socket, err, err_size);
	int                    rc;

	if (!c) {
		return 0;
	}
	rc = fzn_rpc_visitor_forbid(c, principal, ours,
	    subjects(ours, sizeof(ours) / sizeof(ours[0])));
	return finish(c, rc, "taking their login away", err, err_size);
}

/* What one person has of netcfgd: everything, or the least that all of its
 * procedures grant them, by name or as anybody. A grant on some of them alone
 * is of no use to a client, which asks them all. */
static int tier_of(fzn_rpc_t *c, const char *principal, const fzn_rpc_door_admin_t *admins,
    size_t admin_count, ncfg_visitors_t *tier)
{
	fzn_rpc_door_subject_t ours[16];
	size_t                 count = subjects(ours, sizeof(ours) / sizeof(ours[0]));
	size_t                 at;

	for (at = 0; at < admin_count; at++) {
		if (strcmp(admins[at], principal) == 0) {
			*tier = NCFG_VISITORS_ADMIN;
			return FZN_RPC_OK;
		}
	}
	*tier = count ? NCFG_VISITORS_LAPTOP : NCFG_VISITORS_NONE;
	for (at = 0; at < count; at++) {
		fzn_rpc_door_grant_t rows[FZN_RPC_DOOR_ADMINS_MAX];
		ncfg_visitors_t      here = NCFG_VISITORS_NONE;
		size_t               found = 0;
		size_t               row;
		int                  rc = fzn_rpc_door_grants(c, ours[at].name, rows,
		                     sizeof(rows) / sizeof(rows[0]), &found);

		if (rc != FZN_RPC_OK) {
			return rc;
		}
		for (row = 0; row < found; row++) {
			ncfg_visitors_t this_one = strchr(rows[row].rights, 'w') ? NCFG_VISITORS_LAPTOP
			    : strchr(rows[row].rights, 'r')                      ? NCFG_VISITORS_VIEW
			                                                         : NCFG_VISITORS_NONE;

			if ((strcmp(rows[row].principal, principal) == 0 ||
			        strcmp(rows[row].principal, "any") == 0) && this_one > here) {
				here = this_one;
			}
		}
		if (here < *tier) {
			*tier = here;
		}
	}
	return FZN_RPC_OK;
}

int ncfg_visitor_list(const char *socket, ncfg_visitor_t *rows, size_t cap, size_t *count,
    int *open, char *err, size_t err_size)
{
	struct found {
		fzn_rpc_login_t      logins[NCFG_VISIT_MAX];
		fzn_rpc_visitor_t    in[NCFG_VISIT_MAX];
		fzn_rpc_door_admin_t admins[FZN_RPC_DOOR_ADMINS_MAX];
	}         *found = calloc(1, sizeof(*found));
	fzn_rpc_t *c = client_of(socket, err, err_size);
	char       audience[17] = "";
	size_t     logins = 0;
	size_t     in = 0;
	size_t     admins = 0;
	size_t     at;
	int        rc;

	*count = 0;
	*open = 0;
	if (!found || !c) {
		if (c) {
			ncfg_error_set(err, err_size, "out of memory");
		}
		free(found);
		free(c);
		return 0;
	}
	rc = fzn_rpc_door(c, audience);
	*open = audience[0] != '\0';
	if (rc == FZN_RPC_OK) {
		rc = fzn_rpc_login_list(c, *open ? audience : DOOR_AUDIENCE, found->logins,
		    NCFG_VISIT_MAX, &logins);
	}
	if (rc == FZN_RPC_OK) {
		rc = fzn_rpc_door_admins(c, found->admins, FZN_RPC_DOOR_ADMINS_MAX, &admins);
	}
	if (rc == FZN_RPC_OK) {
		rc = fzn_rpc_visitors(c, found->in, NCFG_VISIT_MAX, &in);
	}
	for (at = 0; rc == FZN_RPC_OK && at < logins && *count < cap; at++) {
		ncfg_visitor_t *row = &rows[*count];
		size_t          seen;

		(void)snprintf(row->principal, sizeof(row->principal), "%s",
		    found->logins[at].principal);
		row->in = 0;
		for (seen = 0; seen < in; seen++) {
			row->in |= strcmp(found->in[seen].principal, row->principal) == 0;
		}
		rc = tier_of(c, row->principal, (const fzn_rpc_door_admin_t *)found->admins, admins,
		    &row->tier);
		*count += rc == FZN_RPC_OK;
	}
	free(found);
	return finish(c, rc, "listing who may visit", err, err_size);
}

int ncfg_visit_door(const char *socket, int fresh, ncfg_visit_door_t *door, char *err,
    size_t err_size)
{
	fzn_rpc_t *c = client_of(socket, err, err_size);
	int        rc;

	memset(door, 0, sizeof(*door));
	if (!c) {
		return 0;
	}
	rc = fresh ? fzn_rpc_visit_code_new(c, door->code, sizeof(door->code))
	           : fzn_rpc_visit_code(c, door->code, sizeof(door->code));
	if (rc == FZN_RPC_OK) {
		rc = fzn_rpc_visit_where(c, door->where, &door->inside);
	}
	return finish(c, rc, "making this machine's code", err, err_size);
}

int ncfg_visit_address(const char *socket, const char *where, char *err, size_t err_size)
{
	fzn_rpc_t *c = client_of(socket, err, err_size);

	return c && finish(c, fzn_rpc_visit_outside_set(c, where),
	                "saying where people outside find this machine", err, err_size);
}

/* ---- the visitor's end ---- */

int ncfg_visited_by_key(const ncfg_visited_t *row)
{
	return strncmp(row->principal, "fuzznet:", 8) == 0;
}

int ncfg_visit_begin(const char *socket, const char *code, const char *principal,
    const char *password, char host[NCFG_VISIT_KEY_TEXT], char *err, size_t err_size)
{
	fzn_rpc_t *c = client_of(socket, err, err_size);

	return c && finish(c, fzn_rpc_visit(c, code, principal, password, host), "going there", err,
	                err_size);
}

int ncfg_visit_state(const char *socket, const char *host, ncfg_visit_state_t *state, char *err,
    size_t err_size)
{
	fzn_rpc_visit_t *rows = calloc(NCFG_VISIT_MAX, sizeof(*rows));
	fzn_rpc_t       *c = client_of(socket, err, err_size);
	const fzn_rpc_visit_t *newest = NULL;
	size_t           count = 0;
	size_t           at;
	int              asking = 0;
	int              rc;

	*state = NCFG_VISIT_OVER;
	if (!rows || !c) {
		if (c) {
			ncfg_error_set(err, err_size, "out of memory");
		}
		free(rows);
		free(c);
		return 0;
	}
	rc = fzn_rpc_visits(c, rows, NCFG_VISIT_MAX, &count);
	/* Two at one machine, one coming in and an older one: the one asking is
	 * not over, and after it the newest speaks for both. */
	for (at = 0; rc == FZN_RPC_OK && at < count; at++) {
		if (strcmp(rows[at].host, host) == 0) {
			asking |= rows[at].state == FZN_RPC_VISIT_ASKING;
			if (!newest || rows[at].in_s <= newest->in_s) {
				newest = &rows[at];
			}
		}
	}
	if (asking) {
		*state = NCFG_VISIT_ASKING;
	} else if (newest) {
		*state = newest->state == FZN_RPC_VISIT_IN ? NCFG_VISIT_IN
		    : newest->state == FZN_RPC_VISIT_REFUSED ? NCFG_VISIT_REFUSED
		    : newest->state == FZN_RPC_VISIT_BUSY    ? NCFG_VISIT_BUSY
		                                             : NCFG_VISIT_SILENT;
	}
	free(rows);
	return finish(c, rc, "asking how the visit goes", err, err_size);
}

int ncfg_visit_leave(const char *socket, const char *host, char *err, size_t err_size)
{
	fzn_rpc_t *c = client_of(socket, err, err_size);

	return c && finish(c, fzn_rpc_visit_leave(c, host), "leaving", err, err_size);
}

int ncfg_visited_list(const char *socket, ncfg_visited_t *rows, size_t cap, size_t *count,
    char *err, size_t err_size)
{
	fzn_rpc_visited_t *known = calloc(NCFG_VISIT_MAX, sizeof(*known));
	fzn_rpc_t         *c = client_of(socket, err, err_size);
	size_t             found = 0;
	int                rc;

	*count = 0;
	if (!known || !c) {
		if (c) {
			ncfg_error_set(err, err_size, "out of memory");
		}
		free(known);
		free(c);
		return 0;
	}
	rc = fzn_rpc_visited(c, known, NCFG_VISIT_MAX, &found);
	for (; rc == FZN_RPC_OK && *count < found && *count < cap; (*count)++) {
		ncfg_visited_t *row = &rows[*count];

		memset(row, 0, sizeof(*row));
		(void)snprintf(row->host, sizeof(row->host), "%s", known[*count].host);
		(void)snprintf(row->principal, sizeof(row->principal), "%s", known[*count].principal);
		(void)snprintf(row->where, sizeof(row->where), "%s", known[*count].where);
		(void)snprintf(row->name, sizeof(row->name), "%s", known[*count].name);
	}
	free(known);
	return finish(c, rc, "listing where you were let in", err, err_size);
}

int ncfg_visited_name(const char *socket, const char *host, const char *name, char *err,
    size_t err_size)
{
	fzn_rpc_t *c = client_of(socket, err, err_size);

	return c && finish(c, fzn_rpc_visited_name(c, host, name), "naming it", err, err_size);
}

int ncfg_visited_forget(const char *socket, const char *host, char *err, size_t err_size)
{
	fzn_rpc_t *c = client_of(socket, err, err_size);

	return c && finish(c, fzn_rpc_visited_forget(c, host), "forgetting it", err, err_size);
}

int ncfg_visited_find(const ncfg_visited_t *rows, size_t count, const char *text, size_t *at)
{
	const size_t length = strlen(text);
	const int    hex = length >= 4u && strspn(text, "0123456789abcdef") == length;
	size_t       row;
	int          by_key;

	/* The name first: it is this user's own word, and one that happens to read
	 * as the start of a key was still meant as the name. */
	for (by_key = 0; by_key <= hex; by_key++) {
		int found = 0;

		for (row = 0; row < count; row++) {
			if (by_key ? strncmp(rows[row].host, text, length) == 0
			           : rows[row].name[0] && strcasecmp(rows[row].name, text) == 0) {
				*at = row;
				found++;
			}
		}
		if (found) {
			return found == 1 ? 1 : -1;
		}
	}
	return 0;
}
