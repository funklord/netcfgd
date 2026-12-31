/*
 * ncfg_wgadd.h -- letting one more device onto a WireGuard tunnel this machine
 * serves: a phone, usually.
 *
 * WHY THIS EXISTS
 *   That took a key pair made somewhere else, a free address worked out by hand
 *   and a file typed on a phone. Here it is one step, for `ncfg tunnel device`
 *   and the window alike (project.md 10.1158): the peer's block for this
 *   machine's configuration, and the `wg-quick` file the other device takes.
 *
 * WHOSE THE KEY IS
 *   The other device's. It is in `config` and nowhere else: not stored, not
 *   logged, not to be shown a second time. Whoever holds one of these frees it
 *   with `ncfg_wgadd_free`, which clears it.
 */
#ifndef NCFG_WGADD_H
#define NCFG_WGADD_H

#include <stddef.h>

#define NCFG_WGADD_KEY 32u

typedef struct {
	const char *name;       /* what the other device is called here */
	const char *public_key; /* this machine's, in base64 */
	int         listen_port;
	const char *addresses;  /* this machine's in the tunnel, each with its length */
	const char *taken;      /* what every peer already has, or "" */
	const char *endpoint;   /* where it is reached: HOST, HOST:PORT or [V6]:PORT */
	const char *dns;        /* the resolvers the other device uses, or NULL */
	int         everything; /* all it sends goes through here, not only the tunnel's */
} ncfg_wgadd_ask_t;

typedef struct {
	char *peer;      /* the block, two tabs in, for this machine's `wireguard { }` */
	char *config;    /* the other device's file, its private key in it */
	char *addresses; /* what it was given */
} ncfg_wgadd_t;

/* A new key pair; 0 where the kernel gave no random bytes. */
int ncfg_wgadd_key(unsigned char secret[NCFG_WGADD_KEY], unsigned char open[NCFG_WGADD_KEY]);

/* Both halves for ASK and that key pair. Lists are apart by spaces or commas. 0
 * with a reason, which never holds a key. */
int ncfg_wgadd_make(const ncfg_wgadd_ask_t *ask, const unsigned char secret[NCFG_WGADD_KEY],
    const unsigned char open[NCFG_WGADD_KEY], ncfg_wgadd_t *out, char *err, size_t err_size);

void ncfg_wgadd_free(ncfg_wgadd_t *made);

/* LENGTH bytes cleared for certain; Android has no `explicit_bzero`. */
void ncfg_wgadd_wipe(void *bytes, size_t length);

/*
 * TEXT, a drop-in holding `device DEVICE { wireguard { } }`, with PEER put last in
 * that block and every other byte as it was; the caller frees it. NULL with a
 * reason where there is no such block, or it has a peer called NAME already.
 */
char *ncfg_wgadd_into(const char *text, const char *device, const char *name, const char *peer,
    char *err, size_t err_size);

/* The first of ADDRESSES that somebody elsewhere could reach, without its length;
 * 0 where all are private, which behind a home router they are. */
int ncfg_wgadd_public(const char *addresses, char *out, size_t out_size);

#endif /* NCFG_WGADD_H */
