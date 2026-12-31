/*
 * carrier.h -- what carries something between this router's networks (project.md 10.1176,
 * 10.1178, 10.1179, 10.1181): a process of netcfgd's own for each kind, started, found, compared with what
 * is wanted, and stopped in one way.
 *
 * WHAT ONE IS
 *   The program itself under another name, as the station is (station.h), one per machine.
 *   The names of its networks in a line are the whole of its configuration: the line is
 *   what it is started with, what it is found by, in its argv, and what the plan compares.
 *   It opens its sockets as root and is `nobody`, with no capabilities, from then on; its
 *   configuration and pid file are root's.
 *
 * WHAT IT IS NOT
 *   A daemon anybody configures. A change of the line is a stop and a start, and no link
 *   has to be there: each kind looks for the ones that are not, every NCFG_CARRIER_LOOK_MS.
 */
#ifndef NCFG_CARRIER_H
#define NCFG_CARRIER_H

#include "ncfg/document.h"

#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define NCFG_CARRIER_PATH_MAX 512
/* The most networks, and room for their names in a line. */
#define NCFG_CARRIER_LINKS_MAX 16u
#define NCFG_CARRIER_LINE_MAX  (NCFG_CARRIER_LINKS_MAX * 16u)
/* How often a link that went or came is looked for. */
#define NCFG_CARRIER_LOOK_MS   5000

typedef struct {
	int         backend; /* its ncfg_backend_kind_t */
	const char *program; /* its argv[0], which multicall.c knows it by */
	const char *key;     /* what asks for it: a key of `global`, or a tunnel's mode */
	const char *what;    /* "mDNS", in a sentence */
} ncfg_carrier_t;

/* The kinds, one at a time, NULL past the last; and by backend kind or by name. */
const ncfg_carrier_t *ncfg_carrier_at(size_t at);
const ncfg_carrier_t *ncfg_carrier_of(int backend);

/* What DOCUMENT wants of one: its line, or 0 where it is off. */
int ncfg_carrier_wanted(const ncfg_carrier_t *carrier, const ncfg_document_t *document, char *out,
    size_t out_size);
/* Names in a line; 0 where there are not two of them, too many, or one is no interface's. */
int ncfg_carrier_line(char *const *links, size_t count, char *out, size_t out_size);

int ncfg_carrier_config_path(const ncfg_carrier_t *carrier, const char *run, char *out, size_t out_size,
    char *err, size_t err_size);
int ncfg_carrier_pid_path(const ncfg_carrier_t *carrier, const char *run, char *out, size_t out_size,
    char *err, size_t err_size);
/* The line a running one was started with, or 0. */
int ncfg_carrier_recorded(const ncfg_carrier_t *carrier, const char *run, char *out, size_t out_size);

int   ncfg_carrier_start(const ncfg_carrier_t *carrier, const char *run, const char *line,
      const char *program, char *err, size_t err_size);
int   ncfg_carrier_stop(const ncfg_carrier_t *carrier, const char *run, char *err, size_t err_size);
pid_t ncfg_carrier_running_pid(const ncfg_carrier_t *carrier, const char *run);

/*
 * The program: CONFIG PID, as ncfg_carrier_start runs it. `prepare` is called as root and
 * says why it cannot; `carry` afterwards, as nobody, until something arrives on STOP.
 */
int ncfg_carrier_main(int argc, char **argv,
    int (*prepare)(char names[][IF_NAMESIZE], size_t count, char *err, size_t err_size),
    int (*carry)(int stop));

uint64_t ncfg_carrier_now_ms(void);

#endif /* NCFG_CARRIER_H */
