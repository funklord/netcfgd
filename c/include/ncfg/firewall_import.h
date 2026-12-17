/*
 * firewall_import.h -- the firewall this machine runs, in netcfgd's words.
 *
 * The holder, 2026-12-17: "What about importing existing firewall config and
 * editing it in netcfgd? right now it is two incompatible worlds"
 * (project.md 10.1057). Both filter every packet and the stricter wins, so a
 * rule written here did nothing while the old one stood, and nothing but
 * retyping took the old one over.
 *
 * THIS IS NOT AN IMPORTER AS 0019 REFUSED THEM
 *   It reads no file another program keeps. Its input is what the kernel is
 *   filtering by, as `ncfg draft`'s is (0342), so a rule a boot script added
 *   is there and one nobody loaded is not.
 *
 * WHAT IT CANNOT SAY, IT SAYS
 *   Every rule is converted, or listed in `left` with the reason, and written
 *   into the text as a comment where it stood; whoever reviews it decides.
 *   The nat, mangle and raw tables are left to iptables, where they go on
 *   working beside netcfgd's firewall, and that is said as well.
 *
 * WHAT OTHER PROGRAMS KEEP IS LEFT THEIRS
 *   Docker, libvirt, fail2ban and their like rewrite their chains as they
 *   run. Those are never converted, and never named in `replaces`.
 */
#ifndef NCFG_FIREWALL_IMPORT_H
#define NCFG_FIREWALL_IMPORT_H

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/observed.h"

#include <stddef.h>

typedef struct {
	char *line; /* as `iptables-save` or nft prints it */
	char *why;
} ncfg_import_left_t;

typedef struct {
	/* A drop-in, `firewall { ... }`; NULL where nothing there is filters that
	 * could be taken over. */
	char               *text;
	/* The drop-in `text` is for, where that is not `firewall`: a constant. */
	const char         *name;
	size_t              rules; /* converted, as written in `text` */
	/* The program whose rules they are and that keeps them in force, so that
	 * `text` takes nothing out: a constant, or NULL. */
	const char         *beside;
	/* The nftables table `text` takes out, as `FAMILY/NAME`, where it translates as
	 * well: that has to be netcfgd's first (10.1070). "" where it does not. */
	char                translates[96];
	ncfg_import_left_t *left;
	size_t              left_count;
	/* Sentences for whoever decides: what stays another program's, what
	 * IPv6 does. */
	char              **notes;
	size_t              note_count;
} ncfg_firewall_import_t;

/*
 * Convert what `iptables-save` and `ip6tables-save` print, either NULL where
 * that family has nothing loaded.
 * 1 with `out` filled, or 0 with a sentence: out of memory, or a text that is
 * not iptables'.
 */
int ncfg_firewall_import_iptables(const char *save4, const char *save6,
    ncfg_firewall_import_t *out, char *err, size_t err_size);

/*
 * The same of a firewall written for nftables: `json` is `nft -j list ruleset`
 * and `listing` `nft -a list ruleset`, from which a rule left out is quoted.
 * `iptables_is_there` where iptables keeps rules in nftables, whose tables are
 * then not this one's. A table is converted, and replaced, whole; one that also
 * translates or marks is not, and that is said. firewalld's is converted to stand
 * beside its own, which nobody may take out while it runs (10.1064).
 */
int ncfg_firewall_import_nftables(const char *json, const char *listing, int iptables_is_there,
    ncfg_firewall_import_t *out, char *err, size_t err_size);

/*
 * What iptables translates, from the same saves, as `translation` blocks for the
 * interfaces `desired` has (10.1066). `six_routed` where this machine passes IPv6
 * on, since `nat = true` is both families'.
 */
int ncfg_firewall_import_translations(const char *save4, const char *save6,
    const ncfg_document_t *desired, const ncfg_observed_t *observed, int six_routed,
    ncfg_firewall_import_t *out, char *err, size_t err_size);

/*
 * What the nftables table `FAMILY/NAME` translates, from the same two texts as its
 * firewall, as `translation` blocks: to stand beside its own (10.1064), or with
 * `take_out` in its place. Each rule with no equal is in `left`. No text where it
 * translates nothing or `desired` has it all.
 */
int ncfg_firewall_import_table_translations(const char *json, const char *listing,
    const char *table, int take_out, const ncfg_document_t *desired, const ncfg_observed_t *observed,
    int six_routed, ncfg_firewall_import_t *out, char *err, size_t err_size);

/* The table of nft's own that translates and does nothing else, as `FAMILY/NAME`,
 * or "" for none. 0 where `json` is no ruleset. */
int ncfg_firewall_import_nat_table(const char *json, int iptables_is_there, char *out, size_t out_size,
    char *err, size_t err_size);

/*
 * The same of this machine: from the observation's saves, whichever iptables
 * holds rules. Both holding some is said, since no one firewall is the two of
 * them, and so is a table of nft's own.
 */
int ncfg_firewall_import_machine(const ncfg_observed_t *observed, const ncfg_document_t *desired,
    ncfg_firewall_import_t *out, char *err, size_t err_size);

void ncfg_firewall_import_free(ncfg_firewall_import_t *import);

/* Whether a chain or table of this name is one a program other than the
 * operator keeps, and which: "Docker", or NULL. */
const char *ncfg_firewall_keeper(const char *chain);

#endif /* NCFG_FIREWALL_IMPORT_H */
