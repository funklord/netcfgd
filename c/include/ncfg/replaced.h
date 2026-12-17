/*
 * replaced.h -- the firewall rules netcfgd's took the place of.
 *
 * `firewall { replaces = ["iptables:filter/INPUT"] }` (project.md 10.1057)
 * names what is kept out of force while that firewall stands. Two firewalls
 * both see every packet and the stricter wins, so one that netcfgd has taken
 * over has to go, or no rule written here can let anything in.
 *
 * **Named, never inferred**, which is 0284's word for it. What is not on the
 * list is not touched: Docker's chains, libvirt's, fail2ban's, and a rule in
 * a named chain that only jumps to one of those.
 *
 * **Kept, so it can go back.** What is taken out is written down first, in
 * netcfgd's state directory, and goes back where it was when the entry leaves
 * the configuration: an unconfirmed change, or the file deleted a year later.
 *
 * This header is the text of it and runs nothing: what a save says, and what
 * `iptables-restore` is to be given.
 */
#ifndef NCFG_REPLACED_H
#define NCFG_REPLACED_H

#include "ncfg/buf.h"

#include <stddef.h>

#define NCFG_REPLACED_FILE "replaced-firewall"

/* Which program holds the rules: the family is part of it, as each has a save
 * and a restore of its own. */
typedef enum {
	NCFG_RULES_LEGACY4,
	NCFG_RULES_LEGACY6,
	NCFG_RULES_NFT4,
	NCFG_RULES_NFT6,
	NCFG_RULES_NFTABLES, /* a table of nft's own */
	NCFG_RULES_HOLDERS
} ncfg_rules_holder_t;

/* Whether `entry` is one `replaces` takes: `iptables:TABLE/CHAIN` or
 * `nftables:FAMILY/TABLE`, in letters, digits, `_`, `.`, `+` and `-`. */
int ncfg_replaces_valid(const char *entry);

/*
 * What takes the named chains out of one iptables, as `iptables-restore
 * --noflush` reads it, added to `script`; nothing added where there is nothing
 * to take out, which is how a plan asks whether there is. `records` may be
 * NULL, and otherwise gains what was there.
 *
 * `lines` is a save, a line each. 0 on out of memory.
 */
int ncfg_replaced_take_out(ncfg_rules_holder_t holder, const char *const *lines, size_t count,
    const char *const *replaces, size_t replaces_count, ncfg_buf_t *script, ncfg_buf_t *records);

/* The entries a record file holds, each once, in the order met. The caller
 * frees the strings and the array. 0 on out of memory. */
int ncfg_replaced_entries(const char *records, char ***entries, size_t *count);

/* Whether `records` holds `entry` for `holder` already. */
int ncfg_replaced_holds(const char *records, ncfg_rules_holder_t holder, const char *entry);

/*
 * The other way: what puts back every record of `holder` whose entry is not in
 * `still`. `lines` is a save of now, so a chain that a boot script has loaded
 * again meanwhile is left as it is, and a jump to a chain that has since gone
 * is left out rather than failing the rest.
 */
int ncfg_replaced_put_back(const char *records, ncfg_rules_holder_t holder,
    const char *const *lines, size_t count, const char *const *still, size_t still_count,
    ncfg_buf_t *script);

/* `records` without those whose entry is not in `still`. */
int ncfg_replaced_keep(const char *records, const char *const *still, size_t still_count,
    ncfg_buf_t *out);

/* One table of nft's own as a record, `listing` being `nft list table`. */
void ncfg_replaced_record_table(const char *entry, const char *listing, ncfg_buf_t *records);

#endif /* NCFG_REPLACED_H */
