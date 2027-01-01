/*
 * nmc/block.h -- the netcfgd block a client's settings dictionary becomes.
 *
 * `emit.rs`'s `network_block`, which is the write direction of design section
 * 9.4: a GUI is another editor of configuration files, so what comes out of
 * `AddConnection` has to be a block an operator could have typed. The file it
 * lands in is ordinary netcfgd configuration -- removing this shim leaves it
 * behind, still valid -- and that is the whole argument for rendering text
 * rather than keeping a profile store of our own.
 *
 * WHY A REFUSAL RATHER THAN A PARTIAL BLOCK
 *   Everything a client can send that netcfgd's language cannot say is refused
 *   BY NAME, before anything is written, so the client shows a sentence instead
 *   of a generic failure and no file exists to clean up. The exception is a
 *   setting that is merely absent from netcfgd's vocabulary -- an MTU on a
 *   network -- which is written into the file as a comment: 0034's rule that
 *   what cannot be expressed is named rather than dropped.
 *
 * WHERE THE CREDENTIAL GOES, AND WHY NOT IN THE BLOCK
 *   A passphrase never reaches `text`. What goes in the block is
 *   `psk = "@secret:<id>"`, and the value comes back separately in `secret`
 *   for the caller to hand to netcfgd's secret provider -- 0030 and 0031's
 *   bridge, inbound only, with nothing reading one back out. That is why this
 *   renders two things rather than one: a function returning a block with the
 *   passphrase in it would have put a credential in a file that is read,
 *   diffed and committed.
 *
 *   The caller forgets it with `nmc_block_forget` as soon as it has been
 *   handed over. 0042 calls a credential the one thing on a machine nobody
 *   can get back; the matching rule for a process is that it holds one for as
 *   few lines as it can.
 */
#ifndef NMC_BLOCK_H
#define NMC_BLOCK_H

#include "nmc/bus.h"

#include <stddef.h>

/*
 * Big enough for a block with every key this writes and a dropped-settings
 * note listing what a client sent beside them; far below the daemon's
 * `NCFG_CONFIG_FILE_MAX`, which is a limit on a hand-written file rather than
 * on this. Overflow is a refusal, never a truncated block -- half a block is a
 * file that will not compile, and the loader reads the directory as one
 * document, so it would take every other network down with it.
 */
#define NMC_BLOCK_MAX 8192u

typedef struct {
	/* The block's label, which is the profile's id. Sized to the buffer the
	 * renderer reads the id into rather than to the 64 the label rule allows,
	 * so that the copy cannot be a truncation of a value that was refused. */
	char label[256];
	/* The drop-in's stem under `conf.d`, which is the label sanitised. */
	char stem[96];
	char text[NMC_BLOCK_MAX];
	/*
	 * The passphrase, where the client sent one -- 1 in `has_secret`, and the
	 * value under the profile's own name, which is what the `@secret:`
	 * reference in `text` points at. A passphrase is at most 63 octets (0229),
	 * so this is sized for one and not for whatever a client felt like
	 * sending: a value that does not fit is refused rather than stored short.
	 */
	int  has_secret;
	char secret[96];
} nmc_block_t;

/*
 * Render the settings dictionary in `call` as a netcfgd `network` block.
 *
 * `call`'s first argument is the `a{sa{sv}}` NM's `AddConnection` takes. Answers
 * 1 with `out` filled, or 0 with `err` carrying the sentence a client is shown.
 *
 * `stored` says the profile already has a credential by reference, which only
 * an update can be sure of: **a client editing a profile sends back what
 * `GetSettings` gave it, and that never contains the passphrase.** Without the
 * flag, changing a hidden flag on a secured network would arrive with no `psk`
 * and be refused for missing one. With it, the block keeps its `@secret:`
 * reference and `has_secret` stays 0 -- the credential is not being changed, so
 * the stored one stands and nothing needs to be written again.
 */
int nmc_block_render(DBusMessage *call, int stored, nmc_block_t *out, char *err,
    size_t err_size);

/*
 * Forget a rendered block, credential included.
 *
 * Called on every path out of a write, which is why it takes a block in any
 * state and says nothing: a caller that has to decide whether to wipe is one
 * that will get it wrong on the error path.
 */
void nmc_block_forget(nmc_block_t *block);

/*
 * The drop-in stem a profile's id is filed under: `nm-` and the id sanitised
 * into something a filename can be.
 *
 * The same answer `nmc_block_render` puts in `stem`, exported because removing
 * a profile needs it without rendering one -- and because the name is what
 * says the shim wrote the file, so there must be exactly one rule for it.
 */
void nmc_block_stem(const char *id, char *out, size_t cap);

/*
 * NM's `autoconnect-priority` for a netcfgd metric, and 0 for a network the
 * document ranks against nothing -- which is NM's own "no priority" and the
 * key's absence rather than a value.
 *
 * **The read direction, declared beside the write.** It is here rather than
 * with the rest of `GetSettings` because the two conversions have to be
 * inverses: the renderer scales a priority up into a metric and this scales it
 * back down, and a profile a desktop client reads and writes back has to come
 * out where it went in (0207). Two scalings in two files are two chances for
 * one of them to drift, and the drift is silent -- a network's ranking walks
 * every trip and nothing says so. One file, one copy of the ceiling, and the
 * two functions next to each other where a reader can check them against each
 * other.
 */
int nmc_block_priority(int metric);

/*
 * The passphrase a secret agent returned, out of the dictionary it answered
 * with: `802-11-wireless-security`, key `psk`.
 *
 * Here rather than in `agent.c` because this file already walks a settings
 * dictionary a client sent, and an agent's reply is one -- the same shape read
 * for the opposite purpose. A second walker would be a second set of rules
 * about which types count.
 *
 * Answers 1 with `out` filled. The caller forgets it as soon as it has been
 * handed over, the way `nmc_block_forget` does for a rendered block.
 */
int nmc_block_passphrase_in(DBusMessage *reply, char *out, size_t cap);

/* What a client says of a network it wants joined, each empty where it left it out. */
typedef struct {
	char          id[256];
	unsigned char ssid[32];
	size_t        ssid_length;
	char          key_mgmt[48];
	char          password[128];
	int           hidden;
	/* Something beyond the above that changes how it is joined or ranked: an
	 * address, a login, `autoconnect = false`. */
	int           more;
} nmc_block_asked_t;

/* Whether `call`'s settings are of a network to join, which is all that is written here,
 * and not of one this machine would run itself, a desktop's hotspot. 0 with `err`. */
int nmc_block_joins(DBusMessage *call, char *err, size_t err_size);

/* Reads it out of `call`'s first argument, the same dictionary `nmc_block_render`
 * takes. The caller wipes it, password and all. */
void nmc_block_asked(DBusMessage *call, nmc_block_asked_t *out);

#endif /* NMC_BLOCK_H */
