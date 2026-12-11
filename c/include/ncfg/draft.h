/*
 * draft.h -- a first configuration, written from what the machine runs now.
 *
 * `ncfg draft` (doc/decision/0342). Somebody taking netcfgd into use has a
 * machine that works and an empty `/etc/netcfgd`, and the distance between the
 * two was theirs to cross by hand, on the day they knew the language least --
 * while the package's takeover had already stopped what held the network up
 * (project.md 10.966).
 *
 * THIS IS NOT AN IMPORTER, WHICH 0019 REFUSED
 *   It reads no other program's configuration. Its input is the observation
 *   every plan is made from, so it has the proof an importer cannot offer:
 *   what it writes is compiled, and planned against the same observation.
 *
 * WHAT IT DOES NOT WRITE, IT SAYS
 *   A secret is not in an observation, so a wireless network, a WireGuard
 *   tunnel and a PPPoE session cannot be written down from one; nor are the
 *   links Docker or libvirt made anybody's to configure here. Each is a
 *   comment naming it. `ncfg_draft_t.uplink_missing` is the one that matters
 *   to a takeover: the default route leaves by a link the draft cannot carry,
 *   so switching to it would take the machine off the network.
 */
#ifndef NCFG_DRAFT_H
#define NCFG_DRAFT_H

#include "ncfg/buf.h"
#include "ncfg/observed.h"

#include <stddef.h>

#define NCFG_DRAFT_SERVERS_MAX 4u
#define NCFG_DRAFT_CLIENTS_MAX 64u

/* What an observation does not hold and a draft needs. Filled in by
 * `ncfg_draft_facts_read` on a machine, and by hand in a test. */
typedef struct {
	/* Interfaces a DHCP client that is not netcfgd's runs on, IPv4. */
	char   dhcp_on[NCFG_DRAFT_CLIENTS_MAX][16];
	size_t dhcp_on_count;
	/* ConnMan runs. It leases by itself and marks nothing it leased. */
	int    connman;
	/* `/etc/resolv.conf`: its nameservers and search domains as written, and
	 * which program answers behind a loopback one, where that is known. */
	char   servers[NCFG_DRAFT_SERVERS_MAX][64];
	size_t server_count;
	char   search[256];
	int    resolved;
	/* It is a link into resolvconf's directory. */
	int    resolvconf;
} ncfg_draft_facts_t;

/* One file of a draft: the block of one link, or the global one, under the name
 * the window and `ncfg config put` write that block by -- `interface-eth0` --
 * so that what is drafted is theirs to change like anything they wrote. */
typedef struct {
	char  name[40];
	char *text;
} ncfg_draft_file_t;

typedef struct {
	/* How many interfaces got an address from the draft. */
	size_t addressed;
	/* The link the default route leaves by and the draft does not carry, or
	 * empty. */
	char   uplink_missing[16];
	/* That link is a radio: its network and passphrase are all that is
	 * missing, and `ncfg wifi add` asks for both. */
	int    uplink_is_radio;
	ncfg_draft_file_t *files;
	size_t             file_count;
	/* What is not in them and why, as comments; NULL where there is nothing
	 * to say. */
	char              *notes;
} ncfg_draft_t;

void ncfg_draft_free(ncfg_draft_t *draft);

/* Read the facts from `proc_root` (`/proc`) and `resolv_conf`. What cannot be
 * read is a fact not known, which is no failure. */
void ncfg_draft_facts_read(const char *proc_root, const char *resolv_conf,
    ncfg_draft_facts_t *out);

/*
 * Draft the configuration of `observed`, file by file. `ncfg_draft_free` what
 * it answers with; 0 with a sentence only where there is no memory for it.
 */
int ncfg_draft_make(const ncfg_observed_t *observed, const ncfg_draft_facts_t *facts,
    ncfg_draft_t *out, char *err, size_t err_size);

/* All of it as one `netcfgd.conf`, to read. */
void ncfg_draft_print(const ncfg_draft_t *draft, ncfg_buf_t *out);

/*
 * All of it into `config_dir`: the files under `conf.d`, and a `netcfgd.conf`
 * that says so and holds the notes. Refused where that directory configures
 * anything already -- a draft is a first configuration and never a second --
 * and taken back where one of the files cannot be written.
 */
int ncfg_draft_store(const ncfg_draft_t *draft, const char *config_dir, char *err,
    size_t err_size);

#endif
