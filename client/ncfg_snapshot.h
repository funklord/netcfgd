/*
 * ncfg_snapshot.h -- a whole configuration as one file: a plain ustar tar.
 *
 * WHY A TAR
 *   What somebody has left after a disk died has to be readable with what is on
 *   any machine, netcfgd or no netcfgd: `tar xf` and the files are there, byte
 *   for byte. The same format is what the daemon keeps of past configurations
 *   (project.md 10.1164), so there is one reader and one writer. Here for
 *   `ncfg_wgquick.h`'s reason: `ncfg` and the window take the same file the same
 *   way, and the window has none of the daemon's sources.
 *
 * WHAT THE READER BELIEVES
 *   Nothing. A backup comes from a stick, a mail or another host. Only regular
 *   files with a relative name that stays where it is put; a link, a device, a
 *   name given twice, a size past the end or a header whose sum is wrong refuses
 *   the whole archive, naming the entry. What a name may be of a configuration's
 *   is not decided here: `ncfg/snapshot.h` does that.
 */
#ifndef NCFG_SNAPSHOT_H
#define NCFG_SNAPSHOT_H

#include <stddef.h>
#include <stdint.h>

/* So that one fits a request, whose line is a megabyte at most. */
#define NCFG_SNAPSHOT_FILES_MAX 256u
#define NCFG_SNAPSHOT_BYTES_MAX (768u * 1024u)
/* The longest archive worth reading: the files, a header and a rounding each. */
#define NCFG_SNAPSHOT_TAR_MAX (NCFG_SNAPSHOT_BYTES_MAX + (NCFG_SNAPSHOT_FILES_MAX + 20u) * 1024u)
/* A name in a ustar header, which holds a longer one only where a `/` falls well. */
#define NCFG_SNAPSHOT_NAME_MAX 240u

typedef struct {
	char    *file;   /* `netcfgd.conf`, `conf.d/lan.conf`: under the configuration's directory */
	char    *text;   /* terminated, and holding no other NUL */
	size_t   length;
	unsigned mode;   /* permission bits; 0 where nobody said */
} ncfg_snapshot_file_t;

/* Sorted by name. Declare one as `= { NULL, 0 }`. */
typedef struct {
	ncfg_snapshot_file_t *at;
	size_t                count;
} ncfg_snapshot_t;

void ncfg_snapshot_free(ncfg_snapshot_t *set);

/* Whether FILE is a relative name that stays under the directory it is put in. */
int ncfg_snapshot_name_ok(const char *file, char *err, size_t err_size);

/* TEXT copied in under FILE. 0 with a sentence for a name that is not one, one already
 * there, a text holding a NUL, or more than a snapshot holds. */
int ncfg_snapshot_add(ncfg_snapshot_t *set, const char *file, const char *text, size_t length,
    unsigned mode, char *err, size_t err_size);

/* NULL where it has none of that name. */
const ncfg_snapshot_file_t *ncfg_snapshot_find(const ncfg_snapshot_t *set, const char *file);

/* The same names with the same bytes; what may read them is not compared. */
int ncfg_snapshot_same(const ncfg_snapshot_t *a, const ncfg_snapshot_t *b);

/* The archive, the caller's to free; WHEN is seconds since the epoch. Every entry is
 * root's, so that unpacking one as root gives nobody else a file. */
char *ncfg_snapshot_tar(const ncfg_snapshot_t *set, int64_t when, size_t *length, char *err,
    size_t err_size);

int ncfg_snapshot_untar(const char *bytes, size_t length, ncfg_snapshot_t *out, char *err,
    size_t err_size);

/*
 * What putting THEN back would change of NOW, as text for a person: a line naming each
 * file that differs, and under it the lines that would go (`-`) and come (`+`). "" for
 * no difference; the caller's to free, NULL out of memory.
 */
char *ncfg_snapshot_difference(const ncfg_snapshot_t *now, const ncfg_snapshot_t *then);

#endif /* NCFG_SNAPSHOT_H */
