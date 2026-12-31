/*
 * snapshot.h -- the configuration's own files taken as one, and put back as one
 * (project.md 10.1164).
 *
 * WHAT IS IN ONE
 *   `netcfgd.conf`, `conf.d/NAME.conf`, every profile's `NAME.conf`, the probe
 *   scripts, and what those files name that lies under the configuration's
 *   directory: what they `include`, and the files of their host lists and block
 *   lists. **Never a secret** (0029), nor anything else that lies there: a
 *   certificate's directory is where its private key is kept too.
 *
 * WHY NOTHING IS WRITTEN BEFORE ALL OF IT IS JUDGED
 *   Each file alone may not compile, and half a configuration is one nobody wrote.
 *   So the whole is staged in a directory of its own, compiled there as the daemon
 *   would, and only then written where it belongs -- where a file that cannot be
 *   written takes back the ones before it.
 */
#ifndef NCFG_HOST_SNAPSHOT_H
#define NCFG_HOST_SNAPSHOT_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg_snapshot.h"

typedef enum {
	NCFG_SNAPSHOT_NOTHING, /* a name no configuration has a file by */
	NCFG_SNAPSHOT_MAIN,    /* netcfgd.conf */
	NCFG_SNAPSHOT_DROP_IN, /* conf.d/NAME.conf */
	NCFG_SNAPSHOT_PROFILE, /* profile/NAME/NAME.conf */
	NCFG_SNAPSHOT_PROBE,   /* probe/NAME, a program */
	NCFG_SNAPSHOT_NAMED    /* another, which is one only where the others name it */
} ncfg_snapshot_kind_t;

ncfg_snapshot_kind_t ncfg_snapshot_kind_of(const char *file);

/*
 * The configuration as it lies in CONFIG_DIR. A configuration that does not compile is
 * taken all the same, without what only a compile finds. What it names and this cannot
 * hold -- outside the directory, too large, not text -- goes to LEFT_OUT, a line each,
 * which may be NULL. 0 with a sentence where a file cannot be read or it is too much.
 */
int ncfg_snapshot_take(const char *config_dir, const char *factory_dir, ncfg_snapshot_t *out,
    ncfg_buf_t *left_out, char *err, size_t err_size);

/* The first file in it that not everybody on the machine may read and `config_list`
 * does not show, or NULL. */
const char *ncfg_snapshot_private(const ncfg_snapshot_t *set);

/*
 * SET compiled as if it lay in CONFIG_DIR, staged under SCRATCH in a directory that is
 * gone again when this returns; the document is the caller's. NULL with a sentence where
 * it does not compile, holds no configuration at all, or holds a file that is none of a
 * configuration's.
 */
ncfg_document_t *ncfg_snapshot_try(const char *config_dir, const char *factory_dir,
    const char *scratch, const ncfg_snapshot_t *set, char *err, size_t err_size);

/*
 * CONFIG_DIR made from NOW, which is what it holds, into THEN: what differs is written,
 * and what THEN has not is taken away. A file that is there keeps its mode. One that is
 * a link is refused before anything is written, since replacing it would leave what it
 * points at with the old text. What was written is taken back where a later one fails.
 * DENIED as `ncfg_config_write_atomically` has it.
 */
int ncfg_snapshot_put(const char *config_dir, const ncfg_snapshot_t *now,
    const ncfg_snapshot_t *then, int *denied, char *err, size_t err_size);

/* A snapshot as a file: SET as a tar at PATH, whole or not at all; and one read. */
int ncfg_snapshot_save(const char *path, const ncfg_snapshot_t *set, int64_t when, unsigned mode,
    size_t *size, char *err, size_t err_size);
int ncfg_snapshot_load(const char *path, ncfg_snapshot_t *out, char *err, size_t err_size);

#endif /* NCFG_HOST_SNAPSHOT_H */
