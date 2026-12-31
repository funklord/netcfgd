/*
 * traffic.h -- which device uses the internet now (project.md 10.1177).
 *
 * The kernel follows each connection it forwards or filters, and counts its bytes where
 * `nf_conntrack_acct` is on. Two looks at that list say what each device sent and took
 * in between: nothing is kept while nobody asks, no rule is added for it, and a
 * connection that ended between the two is what is missed. Connections offloaded to the
 * flow table are counted there too (nft.c asks for it).
 *
 * Whom a device talks to is read here and goes no further: a row says how much.
 */
#ifndef NCFG_TRAFFIC_H
#define NCFG_TRAFFIC_H

#include "ncfg/base.h"
#include "ncfg/buf.h"

#include <stddef.h>
#include <stdint.h>

#define NCFG_TRAFFIC_ADDRESS_MAX 46u
#define NCFG_TRAFFIC_NAME_MAX    64u
/* Addresses told apart in one look. */
#define NCFG_TRAFFIC_ROWS_MAX    1024u
/* A second look sooner than this is given the first's answer: two windows would
 * otherwise cut each other's time short. */
#define NCFG_TRAFFIC_LEAST_MS    1000u
/* A look older than this is not compared with, and what was kept of it is let go. */
#define NCFG_TRAFFIC_KEPT_MS     60000u

/* A network of this machine's: a device on it is a device of ours. With `own`, this
 * machine's own address. `family` is AF_INET or AF_INET6. */
typedef struct {
	int      family;
	int      own;
	unsigned prefix;
	uint8_t  bytes[16];
} ncfg_traffic_net_t;

/* One connection: who began it, who answered it (behind any port forward), and the
 * bytes each way, where they are counted. */
typedef struct {
	uint32_t id;
	int      family;
	int      counted;
	uint8_t  from[16];
	uint8_t  to[16];
	uint64_t sent; /* by `from` */
	uint64_t answered;
} ncfg_traffic_flow_t;

typedef struct {
	char     address[NCFG_TRAFFIC_ADDRESS_MAX];
	char     mac[18]; /* empty where the kernel knows none */
	char     name[NCFG_TRAFFIC_NAME_MAX];
	int      own; /* this machine itself; no address then */
	uint64_t down;
	uint64_t up;
	unsigned connections;
} ncfg_traffic_row_t;

typedef struct {
	uint32_t id;
	uint64_t sent;
	uint64_t answered;
} ncfg_traffic_seen_t;

/* What is kept from one look to the next. Zeroed to begin with. */
typedef struct {
	ncfg_traffic_seen_t *seen; /* by `id` */
	size_t               seen_count;
	uint64_t             at_ms;
	/* The latest answer: what each device moved in `over_ms`, 0 for a first look, which
	 * has nothing to compare with. */
	ncfg_traffic_row_t  *rows;
	size_t               row_count;
	uint64_t             over_ms;
	/* Connections open from before counting began. */
	unsigned             uncounted;
	/* In a look. */
	ncfg_traffic_seen_t *now;
	size_t               now_count;
	size_t               now_room;
	int                  out_of_memory;
	int                  first;
} ncfg_traffic_t;

void ncfg_traffic_free(ncfg_traffic_t *traffic);

/* "192.168.1.1/24", as the observation has addresses; 0 where it is none. A network and
 * this machine's own address of it are two. */
int ncfg_traffic_net(const char *cidr, int own, ncfg_traffic_net_t *out);

/* One message of a dump of connections. 0 where it holds none that can be read. */
int ncfg_traffic_parse(const void *payload, size_t length, ncfg_traffic_flow_t *out);

/* A look: begun, each connection given, ended. 0 for no memory. */
void ncfg_traffic_begin(ncfg_traffic_t *traffic, uint64_t now_ms);
void ncfg_traffic_add(ncfg_traffic_t *traffic, const ncfg_traffic_net_t *nets, size_t net_count,
    const ncfg_traffic_flow_t *flow);
int  ncfg_traffic_end(ncfg_traffic_t *traffic, uint64_t now_ms);

/* ADDRESS is held by MAC. Then the rows of one MAC are made one, most first. */
void ncfg_traffic_held_by(ncfg_traffic_t *traffic, const char *address, const char *mac);
void ncfg_traffic_join(ncfg_traffic_t *traffic);

/* The kernel's list, each connection given to `ncfg_traffic_add`. */
int ncfg_traffic_read(ncfg_traffic_t *traffic, const ncfg_traffic_net_t *nets, size_t net_count,
    char *err, size_t err_size);
/* The addresses its neighbours hold, each given to `ncfg_traffic_held_by`. */
int ncfg_traffic_neighbours(ncfg_traffic_t *traffic, char *err, size_t err_size);

/*
 * Have connections counted from now on, in PATH or, NULL, the kernel's own setting. 1
 * where they were or now are, `*begun` set in the second case; 0 with `err` where this
 * kernel follows none or will not count.
 */
int ncfg_traffic_count(const char *path, int *begun, char *err, size_t err_size);

#endif /* NCFG_TRAFFIC_H */
