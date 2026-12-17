/*
 * program.h -- running one program to its end, with text in and text out.
 *
 * For the few that are asked and answer -- `iptables-save`, `nft` -- and not
 * for a daemon's children, which `backend_run.h`'s callers start and leave.
 * Bounded both ways: a deadline, past which its process group is killed, and a
 * ceiling on what it may print.
 */
#ifndef NCFG_PROGRAM_H
#define NCFG_PROGRAM_H

#include <stddef.h>

/*
 * Run `argv`, NULL-ended, `argv[0]` a path, with `input` on its standard input
 * -- NULL for none -- and what it printed into `*out`, NUL-ended, for the
 * caller to free; `out` may be NULL.
 *
 * 1 where it exited 0 within `deadline_ms` and printed no more than `max`
 * bytes. 0 otherwise, with the first line it wrote to standard error as the
 * sentence, where it wrote one.
 */
int ncfg_program_run(const char *const *argv, const char *input, size_t max, int deadline_ms,
    char **out, char *err, size_t err_size);

#endif /* NCFG_PROGRAM_H */
