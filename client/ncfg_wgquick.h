/*
 * ncfg_wgquick.h -- a `wg-quick` file, as netcfgd's configuration.
 *
 * WHY THIS EXISTS
 *   What a VPN provider hands out is a `wg-quick` file, and so is what most
 *   people write for their own. Taking everything into a tunnel needs a mark, a
 *   table and two rules for each family, which nobody should have to work out
 *   from one (project.md 10.975). Here for the reason `ncfg_client.h` gives:
 *   `ncfg tunnel add` and the window take the same file the same way.
 *
 * WHAT IS NOT TAKEN
 *   The commands a file may carry (`PostUp` and the like) are named in `notes`
 *   and never run: a hook is root's to write, and the file came from elsewhere.
 *   `Table` with a value is taken, and `off` is no routes at all.
 */
#ifndef NCFG_WGQUICK_H
#define NCFG_WGQUICK_H

#include <stddef.h>

typedef struct {
	char *name;  /* what `@secret:` names it */
	char *value; /* cleared by `ncfg_wgquick_free` */
} ncfg_wgquick_secret_t;

typedef struct {
	char                  *text;  /* a drop-in for `config_put` under the tunnel's name */
	char                  *notes; /* a line for each thing left out, or "" */
	ncfg_wgquick_secret_t *secrets;
	size_t                 secret_count;
	int                    takes_everything; /* it has a default route */
} ncfg_wgquick_t;

/*
 * A tunnel's name out of a file's: its last part without `.conf` or `.ovpn`, where that can
 * name an interface. 0 where it cannot, and somebody has to choose one.
 */
int ncfg_wgquick_name_of(const char *path, char *out, size_t out_size);

/*
 * TEXT, which is a `wg-quick` file, as the tunnel NAME. It is written switched
 * off: `ncfg tunnel up NAME` is what turns a VPN on. 0 with a reason that names
 * the line, and never a key.
 */
int ncfg_wgquick_read(const char *name, const char *text, ncfg_wgquick_t *out, char *err,
    size_t err_size);

void ncfg_wgquick_free(ncfg_wgquick_t *read);

#endif /* NCFG_WGQUICK_H */
