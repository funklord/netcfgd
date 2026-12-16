/*
 * visit.h -- somebody from outside the estate let in here, and this user let in
 * somewhere else (project.md 10.1047, 10.1049).
 *
 * WHAT IT IS
 *   fuzznet's typed client for its visits (its secs 1835 to 1857), in words that
 *   name no fuzznet type: only `src/node/` is given fuzznet's headers. Both ends
 *   are here. The owner's asks the daemon's node, which is root's, and grants
 *   netcfgd's own procedures. The visitor's asks this user's own host, where a
 *   visit lives and with which it ends.
 *
 * Every call is 1, or 0 with a sentence in `err`.
 */
#ifndef NCFG_VISIT_H
#define NCFG_VISIT_H

#include "ncfg/document.h"

#include <stddef.h>
#include <stdint.h>

#define NCFG_VISIT_CODE_TEXT      220u
#define NCFG_VISIT_KEY_TEXT       65u
#define NCFG_VISIT_PRINCIPAL_TEXT 114u
#define NCFG_VISIT_WHERE_TEXT     261u
#define NCFG_VISIT_NAME_TEXT      65u
#define NCFG_VISIT_MAX            256u

/* ---- the owner's end ---- */

/* What a code says: the code, where it says this machine is, and whether only
 * this machine's own network reaches that. */
typedef struct {
	char code[NCFG_VISIT_CODE_TEXT];
	char where[NCFG_VISIT_WHERE_TEXT];
	int  inside;
} ncfg_visit_door_t;

/* How a login's password stands at a machine's door. */
typedef enum {
	NCFG_VISIT_PASSWORD_GOOD, /* theirs, or they come by a key */
	NCFG_VISIT_PASSWORD_SHORT,
	NCFG_VISIT_PASSWORD_MANAGED, /* set by somebody who only manages logins */
} ncfg_visit_password_t;

/* Somebody let in. **`password` is shown whatever was answered**: made here, it is
 * theirs even where a later step failed, and nothing keeps it. */
typedef struct {
	char                  password[24]; /* made now, or "" */
	ncfg_visit_password_t standing;
	int                   opened; /* nobody could visit until now */
} ncfg_visitor_let_t;

typedef struct {
	char            principal[NCFG_VISIT_PRINCIPAL_TEXT];
	ncfg_visitors_t tier; /* what fuzznet grants them of netcfgd */
	int             in;   /* logged in now */
} ncfg_visitor_t;

/* PRINCIPAL may visit and have up to TIER, a login and a password made where
 * there is none. ADMIN is everything on the machine and not netcfgd's alone. */
int ncfg_visitor_let(const char *socket, const char *principal, ncfg_visitors_t tier,
    ncfg_visitor_let_t *told, char *err, size_t err_size);
/* And no longer: no login, nothing granted, and out if they are in. */
int ncfg_visitor_forbid(const char *socket, const char *principal, char *err, size_t err_size);
/* Everybody who may visit; `*open` 0 where the door is shut and nobody can. */
int ncfg_visitor_list(const char *socket, ncfg_visitor_t *rows, size_t cap, size_t *count,
    int *open, char *err, size_t err_size);
/* The code a visitor finds this machine by; `fresh` draws another, after which
 * the ones given before open nothing. */
int ncfg_visit_door(const char *socket, int fresh, ncfg_visit_door_t *door, char *err,
    size_t err_size);
/* Where people outside find this machine, "HOST PORT"; NULL for where it is. */
int ncfg_visit_address(const char *socket, const char *where, char *err, size_t err_size);

/* ---- the visitor's end ---- */

typedef enum {
	NCFG_VISIT_OVER, /* not there, or left */
	NCFG_VISIT_ASKING,
	NCFG_VISIT_IN,
	NCFG_VISIT_REFUSED,
	NCFG_VISIT_BUSY,
	NCFG_VISIT_SILENT,
} ncfg_visit_state_t;

/* A machine that let this user in before. */
typedef struct {
	char host[NCFG_VISIT_KEY_TEXT];
	char principal[NCFG_VISIT_PRINCIPAL_TEXT];
	char where[80];
	char name[NCFG_VISIT_NAME_TEXT]; /* what this user calls it, or "" */
} ncfg_visited_t;

/* Whether ROW came in by this user's own key, which goes in again unasked. */
int ncfg_visited_by_key(const ncfg_visited_t *row);

/* Begin a visit by CODE, or by the key of a machine known from before, as
 * PRINCIPAL with PASSWORD, or both NULL by this user's own key. */
int ncfg_visit_begin(const char *socket, const char *code, const char *principal,
    const char *password, char host[NCFG_VISIT_KEY_TEXT], char *err, size_t err_size);
int ncfg_visit_state(const char *socket, const char *host, ncfg_visit_state_t *state, char *err,
    size_t err_size);
int ncfg_visit_leave(const char *socket, const char *host, char *err, size_t err_size);
int ncfg_visited_list(const char *socket, ncfg_visited_t *rows, size_t cap, size_t *count,
    char *err, size_t err_size);
int ncfg_visited_name(const char *socket, const char *host, const char *name, char *err,
    size_t err_size);
int ncfg_visited_forget(const char *socket, const char *host, char *err, size_t err_size);

/*
 * Which of ROWS `text` means: the name this user gave one, or the start of a key
 * of four digits or more. 1 with `*at` set, 0 for none, -1 where two are meant.
 */
int ncfg_visited_find(const ncfg_visited_t *rows, size_t count, const char *text, size_t *at);

#endif /* NCFG_VISIT_H */
