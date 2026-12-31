/*
 * wifi_import.h -- the wireless networks another program saved on this machine, taken
 * over with their passphrases (project.md 10.1187).
 *
 * Read from NetworkManager's connection files, iwd's, wpa_supplicant's configuration and
 * Debian's `/etc/network/interfaces`; each is only read. Nothing here opens a keyring: a
 * passphrase its owner keeps there is reported as that.
 *
 * **A credential stays in here.** What a caller shows is the name, where it was found and
 * why it is left; the bytes go to `ncfg_wifi_profile_install` and are cleared by the free.
 */
#ifndef NCFG_WIFI_IMPORT_H
#define NCFG_WIFI_IMPORT_H

#include <stddef.h>

#include "ncfg/buf.h"
#include "ncfg/daemon.h"
#include "ncfg/document.h"

typedef enum {
	NCFG_WIFI_FOUND_NEW,    /* may be taken */
	NCFG_WIFI_FOUND_HERE,   /* this configuration has a network of the name */
	NCFG_WIFI_FOUND_LEFT,   /* it cannot be: `why` */
	NCFG_WIFI_FOUND_TAKEN,  /* `ncfg_wifi_import_take` wrote it */
	NCFG_WIFI_FOUND_REFUSED /* and did not: `why` */
} ncfg_wifi_found_state_t;

typedef struct {
	char                *id; /* what its block is called here */
	const char          *from; /* the program, as a person knows it */
	ncfg_ssid_t          ssid;
	ncfg_wifi_security_t security;
	int                  hidden;
	int                  by_hand; /* not joined by itself */
	const char          *proto;   /* as in ncfg_wifi_profile_t */
	const char          *method;
	char                *identity;
	char                *anonymous_identity;
	char                *phase2;
	char                *ca_cert; /* a path */
	char                *credential;
	int                  state; /* ncfg_wifi_found_state_t */
	char                *why;
} ncfg_wifi_found_t;

typedef struct {
	ncfg_wifi_found_t *items;
	size_t             count;
} ncfg_wifi_import_t;

/*
 * What is saved under `root` ("" for this machine), one entry for each name: where two
 * programs have it, the one that can be taken, NetworkManager's first. `desired` may be
 * NULL. A place that is not there or not readable has nothing in it; `unreadable` counts
 * the files that were there and could not be opened, and may be NULL.
 * 0 only where memory ran out.
 */
int ncfg_wifi_import_read(const char *root, const ncfg_document_t *desired, ncfg_wifi_import_t *out,
    size_t *unreadable, char *err, size_t err_size);

/*
 * Write each NEW one as `ncfg wifi add` would, or those `names` lists where `count` is not
 * 0, setting each one's state. One refused leaves the others. 0 where a name is not among
 * them, before anything is written.
 */
int ncfg_wifi_import_take(ncfg_wifi_import_t *import, const char *config_dir, const char *factory_dir,
    const char *const *names, size_t count, char *err, size_t err_size);

/* The `wifi_import` response. 1, or 0 with a sentence. */
int ncfg_wifi_import_encode(const ncfg_wifi_import_t *import, ncfg_buf_t *out, char *err,
    size_t err_size);

/* "open", "owe", "psk" or "eap". */
const char *ncfg_wifi_found_security(const ncfg_wifi_found_t *found);

/* "new", "here", "left", "taken" or "refused". */
const char *ncfg_wifi_found_word(int state);

void ncfg_wifi_import_free(ncfg_wifi_import_t *import);

#endif /* NCFG_WIFI_IMPORT_H */
