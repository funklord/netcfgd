/*
 * slow.h -- why is the internet slow, for somebody who knows no networking
 * (project.md 10.1195).
 *
 * TWO HALVES
 *   A look: what the way out's link carried, lost and hears over two seconds, how long
 *   its router takes to answer a ping and the name servers a question. Begun and ended by
 *   two calls with the wait between them, so that the daemon's loop waits for nothing.
 *   And a judgement: pure, the observation and a look in, an explanation out.
 *
 * WHOM IT ASKS
 *   The router and the name servers this machine already sends everything through, and
 *   only when a person asks. Nothing past them (0061, 0095): a speed test needs a place
 *   to test against, and that is the provider's to name.
 */
#ifndef NCFG_SLOW_H
#define NCFG_SLOW_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/document.h"
#include "ncfg/explain.h"
#include "ncfg/link_counters.h"
#include "ncfg/observed.h"

/* How long a look takes, and how long one begun is worth ending. */
#define NCFG_SLOW_LEAST_MS 1900u
#define NCFG_SLOW_KEPT_MS 30000u

#define NCFG_SLOW_PINGS 5u
#define NCFG_SLOW_SERVERS 3u

/* The topic of the one fact that says a look has begun and is to be asked for again. */
#define NCFG_SLOW_LOOKING "looking"

/* Somebody asked, and how they answered. */
typedef struct {
	char     address[64]; /* empty for none */
	unsigned asked;
	unsigned answered;
	int64_t  best_us; /* of those answered */
} ncfg_slow_asked_t;

/* A radio's link to its access point. */
typedef struct {
	int      has_signal;
	int      signal; /* dBm */
	uint32_t mhz;    /* 0 where not said */
	uint32_t tx_kbit;
	uint32_t rx_kbit;
	int      has_sent;
	uint32_t sent;
	uint32_t again; /* of those, sent again */
} ncfg_slow_radio_t;

typedef struct {
	char                 interface[16]; /* empty before a look has begun */
	int                  wireless;
	uint64_t             begun_ms;
	uint64_t             over_ms; /* 0 until it has ended */
	int                  has_before;
	int                  has_after;
	ncfg_link_counters_t before;
	ncfg_link_counters_t after;
	ncfg_slow_radio_t    radio_before;
	ncfg_slow_radio_t    radio;
	ncfg_slow_asked_t    router;
	ncfg_slow_asked_t    servers[NCFG_SLOW_SERVERS];
	size_t               server_count;
	/* The sockets the answers come on; -1 for none. */
	int                  router_fd;
	int                  server_fd[NCFG_SLOW_SERVERS];
	uint16_t             id;
	int64_t              sent_us;
} ncfg_slow_look_t;

/* What the observation says the look is to be of: 0 where no link leads out. */
int ncfg_slow_of(const ncfg_observed_t *observed, ncfg_slow_look_t *out);

/* Begin what `ncfg_slow_of` filled in, and end it at least NCFG_SLOW_LEAST_MS later. What
 * cannot be had is left out, and logged. Both take a few milliseconds. */
void ncfg_slow_begin(ncfg_slow_look_t *look, uint64_t now_ms);
void ncfg_slow_end(ncfg_slow_look_t *look, uint64_t now_ms);
void ncfg_slow_let_go(ncfg_slow_look_t *look);

/* One `NL80211_CMD_NEW_STATION` payload, the access point's entry of a station's dump. */
int ncfg_slow_radio_parse(const void *payload, size_t length, ncfg_slow_radio_t *out, char *err,
    size_t err_size);

/* Whether `reply` answers the ping or the question with this id. For the ping, as it comes
 * off a raw socket: IPv4's with its header, IPv6's without. */
int ncfg_slow_is_ping(const uint8_t *reply, size_t length, int ipv6, uint16_t id, uint16_t *sequence);
int ncfg_slow_is_answer(const uint8_t *reply, size_t length, uint16_t id);

/*
 * The facts, what slows it first. `look` with an `over_ms` of 0 gives the one fact of topic
 * NCFG_SLOW_LOOKING. `used` is what the plan's count says, or NULL. NULL with a sentence on
 * failure; free with `ncfg_explanation_free`.
 */
ncfg_explanation_t *ncfg_slow_explain(const ncfg_observed_t *observed, const ncfg_document_t *desired,
    const ncfg_slow_look_t *look, const char *used, char *err, size_t err_size);

#endif /* NCFG_SLOW_H */
