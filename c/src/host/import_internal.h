/*
 * import_internal.h -- what the two readers of somebody else's firewall share
 * with the one writer (firewall_import.h).
 *
 * `firewall_import.c` reads iptables' saves and writes the block;
 * `firewall_import_nft.c` reads nft's. Both leave chains of rules whose matches
 * are in the language's words already.
 */
#ifndef NCFG_IMPORT_INTERNAL_H
#define NCFG_IMPORT_INTERNAL_H

#include "ncfg/buf.h"
#include "ncfg/firewall_import.h"

#include <stddef.h>

#define NAME_MAX_ 48

/* ------------------------------------------------------------------------ *
 * What is read
 * ------------------------------------------------------------------------ */

enum { TARGET_NONE, TARGET_VERDICT, TARGET_JUMP, TARGET_LOG, TARGET_SET, TARGET_NAT, TARGET_RETURN,
	TARGET_CLAMP };
enum { RECENT_NONE, RECENT_SET, RECENT_TEST };
/* A match the kernel makes by itself, so that a rule without it says as much. */
enum { KERNEL_NONE, KERNEL_HOPS, KERNEL_ROUTING };

typedef struct {
	char       *line;
	char       *why;     /* not converted, and why */
	int         target;
	const char *verb;    /* a string constant */
	char        jump[64];
	char        name[NAME_MAX_ + 1];
	char        hint[NAME_MAX_ + 1];
	ncfg_buf_t  keys;    /* `key = value` lines */
	int         addressed; /* names an address, and so a family */
	int         icmp;      /* or an ICMP, likewise */
	int         matches;   /* anything at all */
	int         gone;      /* folded into another */
	int         family;    /* 4, 6, or 0 for both */
	/* For nat and the clamp. */
	char        in[32];
	char        out[32];
	char        source[64];
	char        destination[64];
	char        protocol[16];
	char        port[32];
	char        translate[80];
	int         redirect;
	int         recent;
	int         kernel;
	char        recent_name[64];
	long        seconds;
	long        hits;
} rule_t;

typedef struct {
	char    table[16];
	char    name[64];
	int     policy; /* 0 accept, 1 drop, -1 a chain of the operator's own */
	rule_t *rules;
	size_t  count;
	size_t  room;
	int     reach;  /* the base filter chains that get here, as bits */
} chain_t;

typedef struct {
	int      family;
	chain_t *chains;
	size_t   count;
	size_t   room;
} save_t;

typedef struct {
	save_t                  four;
	save_t                  six;
	ncfg_firewall_import_t *out;
	ncfg_buf_t              replaces; /* `"iptables:TABLE/CHAIN"`, one a line */
	int                     oom;
	/* One family's table sees both, nftables' `inet`: no rule has to say
	 * which it is for. */
	int                     both;
	/* What `replaces` says in place of iptables' chains: whole tables. */
	char                    tables[160];
	/* The program whose rules these are, where nothing may take them out while
	 * it runs: the block then says no `replaces` and stands beside them. */
	const char             *beside;
} import_t;

chain_t *ncfg_import_chain_add(save_t *save, const char *table, const char *name, int policy);
rule_t  *ncfg_import_rule_add(chain_t *chain);

/* Why a rule cannot be said here. The first reason stands. */
void ncfg_import_why(rule_t *rule, const char *format, ...) __attribute__((format(printf, 2, 3)));
/* What to call a rule nobody named, likewise. */
void ncfg_import_hint(rule_t *rule, const char *format, ...) __attribute__((format(printf, 2, 3)));
void ncfg_import_port_hint(rule_t *rule, const char *word);
/* Something whoever decides should know. */
void ncfg_import_note(import_t *import, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

/* A rule that is not converted, as it was written, and why. */
void ncfg_import_leave(import_t *import, const char *line, const char *reason);

/* Text for inside the language's quotes. */
void ncfg_import_plain(const char *text, char *out, size_t out_size);
/* `N/unit` with a burst, as "COUNT/DURATION". */
int ncfg_import_rate(const char *text, long burst, char *out, size_t out_size);

int ncfg_import_finish(import_t *import, ncfg_firewall_import_t *out, int ok, char *err,
    size_t err_size);

/* What iptables translates, as `translation` blocks for interfaces `desired`
 * has (10.1066), from the saves in `import`. Nothing written where no chain can
 * go whole, which is said. `six_routed` where this machine passes IPv6 on. */
int ncfg_import_translations(import_t *import, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, int six_routed);

/* One translation of a firewall whose program keeps it, in iptables' words for
 * its parts: `target` MASQUERADE, DNAT or REDIRECT. `said` where it matches by
 * something a translation here cannot, and then that. */
typedef struct {
	char      in[32];
	char      out[32];
	char      source[64];
	char      protocol[16];
	char      port[32];
	char      to[136];
	char      target[16];
	char      comment[64];
	char      said[96];
	int       six;
	long long handle;
	char     *line;
} ncfg_import_item_t;

/* Those as `translation` blocks, of what `who` names. `until` says what ends it
 * standing beside them (10.1064), and then nothing is taken out; `replaces` is the
 * entry that does take it out. One that has no equal is left out by itself and said
 * to be. No text where `desired` has all of them already. 0 on out of memory. */
int ncfg_import_beside(import_t *import, const char *who, const char *until, const char *replaces,
    const ncfg_import_item_t *items, size_t count, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, int six_routed);

#endif /* NCFG_IMPORT_INTERNAL_H */
