/*
 * rules.h -- the rules iptables holds, read and written by its own programs.
 *
 * iptables keeps its rules in one of two places, and a machine may use either
 * or both: x_tables, `iptables -V` saying `(legacy)`, which nothing but
 * iptables can read; and nftables, `(nf_tables)`, as tables nft can list and
 * only iptables can name the matches of. Each has a save and a restore, for
 * each family (project.md 10.1034, 10.1057).
 */
#ifndef NCFG_RULES_H
#define NCFG_RULES_H

#include "ncfg/replaced.h"

#include <stddef.h>

/*
 * A save, a line each, without its dated comments and counters, so that an
 * unchanged firewall reads the same twice. The caller frees with
 * `ncfg_rules_free`.
 *
 * 1 with the lines, none where the holder has no rules -- for x_tables that is
 * asked of `proc_root` first, since running its save would load its tables.
 * 0 with a sentence where there are rules and they could not be read. Not for
 * NCFG_RULES_NFTABLES.
 */
int  ncfg_rules_read(ncfg_rules_holder_t holder, const char *proc_root, char ***lines,
    size_t *count, char *err, size_t err_size);
void ncfg_rules_free(char **lines, size_t count);

/* Run a script through that holder's restore, adding to what is there
 * (`--noflush`), in one transaction. */
int ncfg_rules_write(ncfg_rules_holder_t holder, const char *script, char *err, size_t err_size);

/* nft itself: `nft list table FAMILY TABLE` into `*listing`, NULL with 1 where
 * there is no such table; the table deleted; a listing loaded. */
int ncfg_rules_table_read(const char *family, const char *table, char **listing, char *err,
    size_t err_size);
int ncfg_rules_table_delete(const char *family, const char *table, char *err, size_t err_size);
int ncfg_rules_table_load(const char *listing, char *err, size_t err_size);

/* The whole ruleset as nft prints it: as JSON, or as text with handles. */
int ncfg_rules_ruleset(int json, char **out, char *err, size_t err_size);

/* A test's programs in place of the machine's; NULL puts the machine's back. */
void ncfg_rules_programs(ncfg_rules_holder_t holder, const char *save, const char *restore);

#endif /* NCFG_RULES_H */
