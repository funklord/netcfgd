/*
 * session.c -- a manager's session with one SNMP agent over UDP (`ncfg/snmp.h`).
 *
 * BLOCKING, AND BOUNDED
 *   Each request waits at most `timeout_ms` for its answer and is sent at most
 *   1 + `retries` times; a whole walk is bounded by the agent's tables, and a
 *   walk that does not move forward is stopped. The caller runs this where a
 *   wait of that length is allowed -- an apply, a helper -- never on the
 *   daemon's loop.
 *
 * WHAT AN ANSWER MUST BE
 *   From the address the request went to (the socket is connected); of our
 *   msgID and request-id, or it is not an answer and is waited past; for v3,
 *   of the engine discovered and at the security level asked for, its digest
 *   checked before anything else is read. A Report at a lower level is an
 *   error the agent is naming -- an unknown user, a wrong digest -- and is
 *   rendered as one, never read as data.
 *
 * TIME (RFC 3414 3.2 step 7b)
 *   The agent's boots and time are taken from its discovery Report as they
 *   come, and from an authenticated message only where they are newer: a
 *   later boots, or the same boots and a later time than the latest received.
 *   Our monotonic clock carries the time forward between them. An
 *   authenticated message is then refused, and waited past, when the boots is
 *   at its ceiling, lower than the agent's, or the same with a time more than
 *   150 s behind our reckoning -- a message of a clock gone by, which the
 *   msgID alone would let through if it repeated. A notInTimeWindow Report
 *   that passes the same rule is resynced from, and the request is sent
 *   again once, outside its retries.
 */
#include "snmp_internal.h"
#include "usm_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"

#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SUBSYSTEM "snmp"
#define RETRIES_MAX 10

/* usmStats (RFC 3414 5), the Reports an agent's USM sends. */
static const uint32_t usm_stats[] = { 1, 3, 6, 1, 6, 3, 15, 1, 1 };

struct ncfg_snmp_session {
	int             fd;
	int             version;
	char            peer[300];
	uint8_t         community[255];
	size_t          community_length;
	ncfg_snmp_usm_t usm;
	uint8_t         flags;     /* the security asked for every request */
	int32_t         boots;
	int32_t         time;      /* latestReceivedEngineTime (RFC 3414 2.3) */
	struct timespec heard;     /* when boots and time were last told us */
	int32_t         next_id;
	int             timeout_ms;
	int             retries;
	uint8_t        *out;       /* NCFG_SNMP_MESSAGE_MAX */
	uint8_t        *in;        /* NCFG_SNMP_DATAGRAM_MAX */
	uint8_t        *scratch;   /* NCFG_SNMP_DATAGRAM_MAX */
	ncfg_snmp_pdu_t *request;
	ncfg_snmp_pdu_t *answer;   /* where a datagram is read before it is known to be ours */
	int              timed_out; /* the last request went unanswered, rather than failing */
};

static void now(struct timespec *out)
{
	clock_gettime(CLOCK_MONOTONIC, out);
}

static long elapsed_ms(const struct timespec *since)
{
	struct timespec at;

	now(&at);
	return (long)(at.tv_sec - since->tv_sec) * 1000L + (at.tv_nsec - since->tv_nsec) / 1000000L;
}

/* The agent's time as we reckon it now. */
static int32_t agent_time(const ncfg_snmp_session_t *session)
{
	const long seconds = elapsed_ms(&session->heard) / 1000L;
	const long time_now = (long)session->time + seconds;

	return time_now > INT32_MAX ? INT32_MAX : (int32_t)time_now;
}

static int32_t next_id(ncfg_snmp_session_t *session)
{
	session->next_id = session->next_id >= INT32_MAX - 1 ? 1 : session->next_id + 1;
	return session->next_id;
}

static void hex(const uint8_t *bytes, size_t length, char *out, size_t out_size)
{
	size_t at;
	size_t used = 0;

	out[0] = '\0';
	for (at = 0; at < length && used + 3u <= out_size; at++) {
		used += (size_t)snprintf(out + used, out_size - used, "%02x", bytes[at]);
	}
}

/* A Report's binding, named: usmStats by their RFC 3414 names, else its OID. */
static void report_text(const ncfg_snmp_pdu_t *report, char *out, size_t out_size)
{
	static const char *const names[] = {
		NULL,
		"usmStatsUnsupportedSecLevels: the agent does not offer this user that security level",
		"usmStatsNotInTimeWindows: our reckoning of the agent's time is outside its window",
		"usmStatsUnknownUserNames: the agent has no such user",
		"usmStatsUnknownEngineIDs: the agent's engine is not the one we discovered",
		"usmStatsWrongDigests: the agent computed another digest -- a wrong authentication "
		"password or protocol",
		"usmStatsDecryptionErrors: the agent could not decrypt -- a wrong privacy password",
	};
	if (report->varbind_count == 0u) {
		snprintf(out, out_size, "a Report naming nothing");
		return;
	}
	{
		const ncfg_snmp_oid_t *oid = &report->varbinds[0].name;

		if (oid->length == 11u && memcmp(oid->sub, usm_stats, sizeof(usm_stats)) == 0 &&
		    oid->sub[9] >= 1u && oid->sub[9] <= 6u && oid->sub[10] == 0u) {
			snprintf(out, out_size, "%s", names[oid->sub[9]]);
			return;
		}
		/* The OID after the words, so a long one is what is cut. */
		snprintf(out, out_size, "a Report of ");
		if (strlen(out) < out_size) {
			ncfg_snmp_oid_format(oid, out + strlen(out), out_size - strlen(out));
		}
	}
}

static int report_is(const ncfg_snmp_pdu_t *report, uint32_t which)
{
	const ncfg_snmp_oid_t *oid;

	if (report->varbind_count == 0u) {
		return 0;
	}
	oid = &report->varbinds[0].name;
	return oid->length == 11u && memcmp(oid->sub, usm_stats, sizeof(usm_stats)) == 0 &&
	    oid->sub[9] == which && oid->sub[10] == 0u;
}

/* One datagram out. */
static int send_message(ncfg_snmp_session_t *session, const uint8_t *message, size_t length,
    char *err, size_t err_size)
{
	ssize_t sent;

	do {
		sent = send(session->fd, message, length, 0);
	} while (sent < 0 && errno == EINTR);
	if (sent < 0 || (size_t)sent != length) {
		ncfg_error_set(err, err_size, "cannot send to %s: %s", session->peer,
		    sent < 0 ? strerror(errno) : "a short write");
		return 0;
	}
	return 1;
}

/* One datagram in within WAIT_MS: its length, 0 at the deadline, -1 with ERR. */
static ssize_t receive(ncfg_snmp_session_t *session, long wait_ms, char *err, size_t err_size)
{
	struct pollfd poller = { session->fd, POLLIN, 0 };
	int           ready;
	ssize_t       got;

	if (wait_ms <= 0) {
		return 0;
	}
	do {
		ready = poll(&poller, 1, (int)wait_ms);
	} while (ready < 0 && errno == EINTR);
	if (ready < 0) {
		ncfg_error_set(err, err_size, "cannot wait for %s: %s", session->peer, strerror(errno));
		return -1;
	}
	if (ready == 0) {
		return 0;
	}
	do {
		got = recv(session->fd, session->in, NCFG_SNMP_DATAGRAM_MAX, 0);
	} while (got < 0 && errno == EINTR);
	if (got < 0) {
		if (errno == ECONNREFUSED) {
			ncfg_error_set(err, err_size,
			    "%s refused it (ICMP port unreachable): no SNMP agent listens there",
			    session->peer);
		} else {
			ncfg_error_set(err, err_size, "cannot read from %s: %s", session->peer,
			    strerror(errno));
		}
		return -1;
	}
	return got;
}

typedef enum {
	ANSWER_NONE,    /* not ours: wait on */
	ANSWER_PDU,     /* the answer, in OUT */
	ANSWER_FAILED,  /* an answer that is an error, in ERR */
	ANSWER_RESYNC,  /* an authenticated notInTimeWindow: send again */
	ANSWER_UNTIMELY /* authenticated, outside the time window: wait on */
} answer_t;

/* Whether the datagram in session->in of LENGTH is the answer to MSG_ID and
 * REQUEST_ID, and what it says. */
static answer_t read_answer(ncfg_snmp_session_t *session, size_t length, const int32_t *msg_ids,
    size_t msg_id_count, int32_t request_id, int discovering, ncfg_snmp_pdu_t *out, char *err,
    size_t err_size)
{
	ncfg_snmp_message_t message;
	char                why[256];

	if (!ncfg_snmp_message_decode(session->in, length, &message, why, sizeof(why))) {
		ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_NOTE, "%s sent %zu bytes that are not an SNMP message: %s",
		    session->peer, length, why);
		return ANSWER_NONE;
	}
	if (session->version == 2) {
		if (message.version != 1 || message.community_length != session->community_length ||
		    memcmp(message.community, session->community, session->community_length) != 0) {
			ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_NOTE,
			    "%s answered in another version or community; waited past it", session->peer);
			return ANSWER_NONE;
		}
		if (!ncfg_snmp_pdu_decode(message.data, message.data_length, out, why, sizeof(why))) {
			ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_NOTE, "%s sent a PDU that cannot be read: %s",
			    session->peer, why);
			return ANSWER_NONE;
		}
	} else {
		const uint8_t level = message.msg_flags & (NCFG_SNMP_FLAG_AUTH | NCFG_SNMP_FLAG_PRIV);
		const uint8_t asked = discovering ? 0u : session->flags & (NCFG_SNMP_FLAG_AUTH | NCFG_SNMP_FLAG_PRIV);

		size_t sent;

		/* Each try of a request has its own msgID, and a slow agent's answer
		 * to the first may come while the second waits: any of them is ours. */
		for (sent = 0; sent < msg_id_count && msg_ids[sent] != message.msg_id; sent++) {
		}
		if (message.version != 3 || sent == msg_id_count) {
			ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_DEBUG,
			    "%s sent msgID %d, which no try of this request had; waited past it",
			    session->peer, message.msg_id);
			return ANSWER_NONE;
		}
		if (!discovering && (message.engine_id_length != session->usm.engine_id_length ||
		                        memcmp(message.engine_id, session->usm.engine_id,
		                            message.engine_id_length) != 0)) {
			ncfg_error_set(err, err_size,
			    "%s answered from another engine than the one it was discovered as", session->peer);
			return ANSWER_FAILED;
		}
		if (level != asked && !(level < asked && !(message.msg_flags & NCFG_SNMP_FLAG_PRIV))) {
			ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_NOTE,
			    "%s answered at a security level other than the one asked for; waited past it",
			    session->peer);
			return ANSWER_NONE;
		}
		if (level < asked && !(level & NCFG_SNMP_FLAG_AUTH)) {
			/* An unauthenticated answer to an authenticated request can only be a
			 * Report of what went wrong: its PDU is in clear and is read for that
			 * alone. */
			const uint8_t *context;
			size_t         context_length;

			if (message.data_encrypted ||
			    !ncfg_snmp_scoped_pdu_decode(message.data, message.data_length, &context,
			        &context_length, out, why, sizeof(why)) ||
			    out->type != NCFG_SNMP_REPORT) {
				ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_NOTE,
				    "%s answered without the security asked for, and not with a Report; waited "
				    "past it", session->peer);
				return ANSWER_NONE;
			}
			report_text(out, why, sizeof(why));
			ncfg_error_set(err, err_size, "%s refused the request: %s", session->peer, why);
			return ANSWER_FAILED;
		}
		if (!ncfg_snmp_usm_unwrap(&session->usm, session->in, length, &message, session->scratch,
		        NCFG_SNMP_DATAGRAM_MAX, out, why, sizeof(why))) {
			ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_WARNING, "%s: %s; the message was dropped",
			    session->peer, why);
			return ANSWER_NONE;
		}
		if (discovering) {
			/* RFC 3414 4: the discovery Report's clock is the agent's, as it
			 * says it, there being nothing yet to hold it to. */
			session->boots = message.engine_boots;
			session->time = message.engine_time;
			now(&session->heard);
			if (message.engine_boots == INT32_MAX) {
				ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_WARNING,
				    "%s says boots 2147483647: its clock is latched, and no authenticated "
				    "answer of it can be in the time window until it is reconfigured",
				    session->peer);
			}
		} else if (level) {
			/* RFC 3414 3.2 step 7b, its digest checked. */
			ncfg_snmp_engine_clock_t clock;
			const char              *untimely;
			int                      updated;

			clock.boots = session->boots;
			clock.latest = session->time;
			clock.time_now = agent_time(session);
			if (!ncfg_snmp_usm_timely(&clock, message.engine_boots, message.engine_time, &updated,
			        &untimely)) {
				ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_WARNING,
				    "%s sent an authenticated message of boots %d, time %d, outside the time "
				    "window of boots %d, time %d as we reckon it: %s; waited past it",
				    session->peer, message.engine_boots, message.engine_time, clock.boots,
				    clock.time_now, untimely);
			}
			if (updated) {
				ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_DEBUG,
				    "%s: boots %d, time %d is newer than boots %d, time %d; our reckoning of its "
				    "clock moves to it", session->peer, message.engine_boots, message.engine_time,
				    session->boots, session->time);
				session->boots = clock.boots;
				session->time = clock.latest;
				now(&session->heard);
			}
			if (untimely) {
				return ANSWER_UNTIMELY;
			}
		}
		if (discovering) {
			if (out->type != NCFG_SNMP_REPORT || !report_is(out, 4u) ||
			    message.engine_id_length == 0u) {
				ncfg_error_set(err, err_size,
				    "%s answered discovery without usmStatsUnknownEngineIDs and an engine ID",
				    session->peer);
				return ANSWER_FAILED;
			}
			memcpy(session->usm.engine_id, message.engine_id, message.engine_id_length);
			session->usm.engine_id_length = message.engine_id_length;
			return ANSWER_PDU;
		}
		if (level < asked && out->type != NCFG_SNMP_REPORT) {
			ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_NOTE,
			    "%s answered in clear what was asked encrypted, and not with a Report; waited past it",
			    session->peer);
			return ANSWER_NONE;
		}
		if (out->type == NCFG_SNMP_REPORT) {
			/* notInTimeWindow comes authenticated and unencrypted (RFC 3414
			 * 3.2 step 7b), with the agent's clock, which the rule above has
			 * taken where it was newer and found in the window. */
			if (report_is(out, 2u)) {
				return ANSWER_RESYNC;
			}
			report_text(out, why, sizeof(why));
			ncfg_error_set(err, err_size, "%s refused the request: %s", session->peer, why);
			return ANSWER_FAILED;
		}
	}
	if (out->type != NCFG_SNMP_RESPONSE || out->request_id != request_id) {
		ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_DEBUG,
		    "%s sent a PDU of type 0x%02x for request %d, where %d was asked; waited past it",
		    session->peer, out->type, out->request_id, request_id);
		return ANSWER_NONE;
	}
	return ANSWER_PDU;
}

/* REQUEST out and its answer in OUT, through retries. */
static int exchange(ncfg_snmp_session_t *session, ncfg_snmp_pdu_t *request, int discovering,
    ncfg_snmp_pdu_t *out, char *err, size_t err_size)
{
	int           resynced = 0;
	int           attempt;
	const int32_t request_id = next_id(session);
	int           timed_out;
	int32_t       msg_ids[RETRIES_MAX + 2];
	size_t        msg_id_count = 0;
	unsigned      untimely = 0;

	request->request_id = request_id;
	session->timed_out = 0;
	for (attempt = 0; attempt <= session->retries; attempt++) {
		const int32_t   msg_id = next_id(session);
		size_t          start = 0;
		size_t          length;
		struct timespec sent;

		if (session->version == 2) {
			length = ncfg_snmp_v2c_encode(session->community, session->community_length, request,
			    session->out, NCFG_SNMP_MESSAGE_MAX, &start);
			if (!length) {
				ncfg_error_set(err, err_size, "the request does not fit in %u bytes",
				    NCFG_SNMP_MESSAGE_MAX);
				return 0;
			}
		} else {
			const uint8_t flags = discovering ? NCFG_SNMP_FLAG_REPORTABLE : session->flags;
			ncfg_snmp_usm_t discovery;
			ncfg_snmp_usm_t *usm = &session->usm;

			if (discovering) {
				/* RFC 3414 4: no user, no engine, no security. */
				memset(&discovery, 0, sizeof(discovery));
				usm = &discovery;
			}
			length = ncfg_snmp_usm_wrap(usm, msg_id, flags, discovering ? 0 : session->boots,
			    discovering ? 0 : agent_time(session), request, session->scratch,
			    NCFG_SNMP_DATAGRAM_MAX, session->out, NCFG_SNMP_MESSAGE_MAX, &start, err, err_size);
			if (!length) {
				return 0;
			}
		}
		if (msg_id_count < sizeof(msg_ids) / sizeof(msg_ids[0])) {
			msg_ids[msg_id_count++] = msg_id;
		}
		if (!send_message(session, session->out + start, length, err, err_size)) {
			return 0;
		}
		now(&sent);
		timed_out = 0;
		for (;;) {
			const ssize_t got = receive(session, session->timeout_ms - elapsed_ms(&sent), err,
			    err_size);
			answer_t      answer;

			if (got < 0) {
				return 0;
			}
			if (got == 0) {
				timed_out = 1;
				break;
			}
			answer = read_answer(session, (size_t)got, msg_ids, msg_id_count, request_id, discovering,
			    session->answer, err, err_size);
			if (answer == ANSWER_PDU) {
				if (out != session->answer) {
					memcpy(out, session->answer, offsetof(ncfg_snmp_pdu_t, varbinds) +
					    session->answer->varbind_count * sizeof(session->answer->varbinds[0]));
				}
				return 1;
			}
			if (answer == ANSWER_FAILED) {
				return 0;
			}
			if (answer == ANSWER_UNTIMELY) {
				untimely++;
				continue;
			}
			if (answer == ANSWER_RESYNC) {
				if (resynced) {
					ncfg_error_set(err, err_size,
					    "%s says our time is outside its window twice running: its clock is "
					    "moving under us", session->peer);
					return 0;
				}
				ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_INFO,
				    "%s set our reckoning of its clock to boots %d, time %d; sending again",
				    session->peer, session->boots, session->time);
				resynced = 1;
				attempt--;
				break;
			}
		}
		if (timed_out) {
			ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_VERBOSE, "%s: no answer to request %d in %d ms (try %d)",
			    session->peer, request->request_id, session->timeout_ms, attempt + 1);
		}
	}
	session->timed_out = 1;
	if (untimely) {
		ncfg_error_set(err, err_size,
		    "no answer from %s in %d tries of %d ms that was in the agent's time window: %u "
		    "authenticated answer(s) were outside it, boots %d, time %d as we reckon it",
		    session->peer, session->retries + 1, session->timeout_ms, untimely, session->boots,
		    agent_time(session));
		return 0;
	}
	ncfg_error_set(err, err_size, "no answer from %s in %d tries of %d ms", session->peer,
	    session->retries + 1, session->timeout_ms);
	return 0;
}

static int open_socket(ncfg_snmp_session_t *session, const char *host, uint16_t port, char *err,
    size_t err_size)
{
	struct addrinfo  hints;
	struct addrinfo *found = NULL;
	struct addrinfo *one;
	char             service[8];
	int              status;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_flags = AI_NUMERICSERV;
	snprintf(service, sizeof(service), "%u", port);
	status = getaddrinfo(host, service, &hints, &found);
	if (status != 0) {
		ncfg_error_set(err, err_size, "cannot find SNMP agent `%s`: %s", host, gai_strerror(status));
		return 0;
	}
	for (one = found; one; one = one->ai_next) {
		session->fd = socket(one->ai_family, one->ai_socktype | SOCK_CLOEXEC, one->ai_protocol);
		if (session->fd < 0) {
			continue;
		}
		if (connect(session->fd, one->ai_addr, one->ai_addrlen) == 0) {
			break;
		}
		close(session->fd);
		session->fd = -1;
	}
	freeaddrinfo(found);
	if (session->fd < 0) {
		ncfg_error_set(err, err_size, "cannot reach SNMP agent %s: %s", session->peer, strerror(errno));
		return 0;
	}
	return 1;
}

ncfg_snmp_session_t *ncfg_snmp_open(const ncfg_snmp_config_t *config, char *err, size_t err_size)
{
	ncfg_snmp_session_t *session;
	const uint16_t       port = config->port ? config->port : 161u;
	uint8_t              start_id[4];

	if (!config->host || !*config->host) {
		ncfg_error_set(err, err_size, "an SNMP agent with no address");
		return NULL;
	}
	if (config->version != 2 && config->version != 3) {
		ncfg_error_set(err, err_size, "SNMP version %d: this manager speaks 2c and 3",
		    config->version);
		return NULL;
	}
	session = calloc(1, sizeof(*session));
	if (!session) {
		ncfg_error_set(err, err_size, "out of memory");
		return NULL;
	}
	session->fd = -1;
	session->version = config->version;
	session->timeout_ms = config->timeout_ms > 0 ? config->timeout_ms : 2000;
	session->retries = config->retries < 0 ? 0 : config->retries == 0 ? 2 : config->retries;
	if (session->retries > RETRIES_MAX) {
		session->retries = RETRIES_MAX;
	}
	snprintf(session->peer, sizeof(session->peer), strchr(config->host, ':') ? "[%s]:%u" : "%s:%u",
	    config->host, port);
	session->out = malloc(NCFG_SNMP_MESSAGE_MAX);
	session->in = malloc(NCFG_SNMP_DATAGRAM_MAX);
	session->scratch = malloc(NCFG_SNMP_DATAGRAM_MAX);
	session->request = malloc(sizeof(*session->request));
	session->answer = malloc(sizeof(*session->answer));
	if (!session->out || !session->in || !session->scratch || !session->request || !session->answer ||
	    !ncfg_snmp_crypto_random(start_id, sizeof(start_id)) ||
	    !ncfg_snmp_crypto_random((uint8_t *)&session->usm.salt, sizeof(session->usm.salt))) {
		ncfg_error_set(err, err_size, "out of memory or of random bytes");
		ncfg_snmp_close(session);
		return NULL;
	}
	session->next_id = (int32_t)(((uint32_t)start_id[0] << 24 | (uint32_t)start_id[1] << 16 |
	                                 (uint32_t)start_id[2] << 8 | start_id[3]) & 0x3fffffffu);
	if (config->version == 2) {
		if (!config->community || config->community_length == 0u ||
		    config->community_length > sizeof(session->community)) {
			ncfg_error_set(err, err_size, "an SNMPv2c agent with no community, or one past 255 bytes");
			ncfg_snmp_close(session);
			return NULL;
		}
		memcpy(session->community, config->community, config->community_length);
		session->community_length = config->community_length;
	} else {
		if (!config->user || !*config->user || strlen(config->user) > NCFG_SNMP_NAME_MAX) {
			ncfg_error_set(err, err_size, "an SNMPv3 agent with no user, or one past 32 bytes");
			ncfg_snmp_close(session);
			return NULL;
		}
		if (config->priv != NCFG_SNMP_PRIV_NONE && config->auth == NCFG_SNMP_AUTH_NONE) {
			ncfg_error_set(err, err_size, "SNMPv3 privacy without authentication, which USM has not");
			ncfg_snmp_close(session);
			return NULL;
		}
		snprintf(session->usm.user, sizeof(session->usm.user), "%s", config->user);
		session->usm.auth = config->auth;
		session->usm.priv = config->priv;
		session->flags = NCFG_SNMP_FLAG_REPORTABLE |
		    (config->auth != NCFG_SNMP_AUTH_NONE ? NCFG_SNMP_FLAG_AUTH : 0u) |
		    (config->priv != NCFG_SNMP_PRIV_NONE ? NCFG_SNMP_FLAG_PRIV : 0u);
	}
	if (!open_socket(session, config->host, port, err, err_size)) {
		ncfg_snmp_close(session);
		return NULL;
	}
	if (config->version == 3) {
		char engine[2 * NCFG_SNMP_ENGINE_ID_MAX + 1];

		memset(session->request, 0, offsetof(ncfg_snmp_pdu_t, varbinds));
		session->request->type = NCFG_SNMP_GET;
		if (!exchange(session, session->request, 1, session->answer, err, err_size)) {
			ncfg_snmp_close(session);
			return NULL;
		}
		hex(session->usm.engine_id, session->usm.engine_id_length, engine, sizeof(engine));
		ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_INFO,
		    "%s is engine %s, boots %d, time %d; user %s with %s%s", session->peer, engine,
		    session->boots, session->time, session->usm.user, ncfg_snmp_auth_name(session->usm.auth),
		    session->usm.priv != NCFG_SNMP_PRIV_NONE ? " and AES" : "");
		if (config->auth != NCFG_SNMP_AUTH_NONE &&
		    !ncfg_snmp_localize_key(config->auth, config->auth_password, config->auth_password_length,
		        session->usm.engine_id, session->usm.engine_id_length, session->usm.auth_key, err,
		        err_size)) {
			ncfg_snmp_close(session);
			return NULL;
		}
		if (config->priv != NCFG_SNMP_PRIV_NONE &&
		    !ncfg_snmp_localize_key(config->auth, config->priv_password, config->priv_password_length,
		        session->usm.engine_id, session->usm.engine_id_length, session->usm.priv_key, err,
		        err_size)) {
			ncfg_snmp_close(session);
			return NULL;
		}
		/* The first authenticated request: where a wrong user or password is
		 * said, and where an agent whose discovery Report carried no time is
		 * set right by its notInTimeWindow. sysUpTime.0 is in every agent's
		 * default view. */
		{
			static const uint32_t up_time[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
			ncfg_snmp_oid_t       name;

			memcpy(name.sub, up_time, sizeof(up_time));
			name.length = sizeof(up_time) / sizeof(up_time[0]);
			if (!ncfg_snmp_get(session, &name, 1u, session->answer, err, err_size)) {
				ncfg_snmp_close(session);
				return NULL;
			}
		}
	} else {
		ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_INFO, "%s with SNMPv2c", session->peer);
	}
	return session;
}

void ncfg_snmp_close(ncfg_snmp_session_t *session)
{
	if (!session) {
		return;
	}
	if (session->fd >= 0) {
		close(session->fd);
	}
	ncfg_snmp_crypto_forget(&session->usm, sizeof(session->usm));
	ncfg_snmp_crypto_forget(session->community, sizeof(session->community));
	if (session->scratch) {
		ncfg_snmp_crypto_forget(session->scratch, NCFG_SNMP_DATAGRAM_MAX);
	}
	free(session->out);
	free(session->in);
	free(session->scratch);
	free(session->request);
	free(session->answer);
	free(session);
}

size_t ncfg_snmp_engine_id(const ncfg_snmp_session_t *session, uint8_t *out, size_t out_size)
{
	const size_t length = session->usm.engine_id_length;

	if (out_size < length) {
		return 0u;
	}
	memcpy(out, session->usm.engine_id, length);
	return length;
}

static int ask(ncfg_snmp_session_t *session, uint8_t type, int32_t first, int32_t second,
    const ncfg_snmp_oid_t *names, size_t count, ncfg_snmp_pdu_t *out, char *err, size_t err_size)
{
	ncfg_snmp_pdu_t *request = session->request;
	char             first_name[256] = "";
	size_t           at;

	if (count > NCFG_SNMP_VARBINDS_MAX) {
		ncfg_error_set(err, err_size, "%zu names in one request, past %u", count, NCFG_SNMP_VARBINDS_MAX);
		return 0;
	}
	memset(request, 0, offsetof(ncfg_snmp_pdu_t, varbinds));
	request->type = type;
	request->error_status = first;
	request->error_index = second;
	for (at = 0; at < count; at++) {
		ncfg_snmp_varbind_t *one = &request->varbinds[at];

		one->name = names[at];
		one->type = NCFG_SNMP_NULL;
		one->bytes_length = 0;
	}
	request->varbind_count = count;
	if (count) {
		ncfg_snmp_oid_format(&names[0], first_name, sizeof(first_name));
	}
	ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_DEBUG, "%s: %s of %zu name(s), the first %s", session->peer,
	    type == NCFG_SNMP_GET ? "get" : type == NCFG_SNMP_GET_NEXT ? "get-next" : "get-bulk", count,
	    first_name);
	return exchange(session, request, 0, out, err, err_size);
}

int ncfg_snmp_get(ncfg_snmp_session_t *session, const ncfg_snmp_oid_t *names, size_t count,
    ncfg_snmp_pdu_t *out, char *err, size_t err_size)
{
	return ask(session, NCFG_SNMP_GET, 0, 0, names, count, out, err, err_size);
}

int ncfg_snmp_get_next(ncfg_snmp_session_t *session, const ncfg_snmp_oid_t *names, size_t count,
    ncfg_snmp_pdu_t *out, char *err, size_t err_size)
{
	return ask(session, NCFG_SNMP_GET_NEXT, 0, 0, names, count, out, err, err_size);
}

int ncfg_snmp_get_bulk(ncfg_snmp_session_t *session, int32_t non_repeaters, int32_t max_repetitions,
    const ncfg_snmp_oid_t *names, size_t count, ncfg_snmp_pdu_t *out, char *err, size_t err_size)
{
	return ask(session, NCFG_SNMP_GET_BULK, non_repeaters, max_repetitions, names, count, out, err,
	    err_size);
}

int ncfg_snmp_set(ncfg_snmp_session_t *session, const ncfg_snmp_varbind_t *bindings, size_t count,
    ncfg_snmp_pdu_t *out, char *err, size_t err_size)
{
	ncfg_snmp_pdu_t *request = session->request;
	size_t           at;
	char             why[300];

	if (count == 0u || count > NCFG_SNMP_VARBINDS_MAX) {
		ncfg_error_set(err, err_size, "a set of %zu bindings: 1 to %u", count, NCFG_SNMP_VARBINDS_MAX);
		return 0;
	}
	memset(request, 0, offsetof(ncfg_snmp_pdu_t, varbinds));
	request->type = NCFG_SNMP_SET;
	memcpy(request->varbinds, bindings, count * sizeof(*bindings));
	request->varbind_count = count;
	for (at = 0; at < count; at++) {
		char name[256];
		char value[160];

		ncfg_snmp_oid_format(&bindings[at].name, name, sizeof(name));
		ncfg_snmp_value_format(&bindings[at], value, sizeof(value));
		ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_INFO, "%s: set %s = %s (%zu of %zu)", session->peer, name,
		    value, at + 1u, count);
	}
	if (!exchange(session, request, 0, out, err, err_size)) {
		return 0;
	}
	if (ncfg_snmp_response_error(out, why, sizeof(why))) {
		ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_WARNING, "%s refused the set of %zu: %s, so none of it "
		    "was applied", session->peer, count, why);
	}
	return 1;
}

int ncfg_snmp_walk(ncfg_snmp_session_t *session, const ncfg_snmp_oid_t *root, ncfg_snmp_each_t each,
    void *context, char *err, size_t err_size)
{
	ncfg_snmp_pdu_t *answer = malloc(sizeof(*answer));
	ncfg_snmp_oid_t  last = *root;
	int32_t          repetitions = 24;
	int              bulk = 1;
	size_t           found = 0;
	char             why[300];
	int              ok = 0;

	if (!answer) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	for (;;) {
		size_t at;
		int    done = 0;

		if (bulk) {
			if (!ncfg_snmp_get_bulk(session, 0, repetitions, &last, 1u, answer, err, err_size)) {
				/* An agent slow to fill a bulk answer is asked for fewer rows
				 * at a time, down to one, before the walk gives up. */
				if (session->timed_out && repetitions > 1) {
					ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_NOTE,
					    "%s did not answer get-bulk of %d in time; asking for %d", session->peer,
					    repetitions, repetitions / 2);
					repetitions /= 2;
					continue;
				}
				goto out;
			}
			if (answer->error_status != NCFG_SNMP_NO_ERROR) {
				ncfg_snmp_response_error(answer, why, sizeof(why));
				if (answer->error_status == 1 && repetitions > 1) {
					repetitions /= 2; /* tooBig: ask for fewer at a time */
					continue;
				}
				ncfg_log_emitf(SUBSYSTEM, NCFG_LOG_NOTE,
				    "%s refused get-bulk (%s); walking by get-next", session->peer, why);
				bulk = 0;
				continue;
			}
		} else if (!ncfg_snmp_get_next(session, &last, 1u, answer, err, err_size)) {
			goto out;
		} else if (answer->error_status != NCFG_SNMP_NO_ERROR) {
			/* noSuchName is how a v1-minded agent says the end. */
			if (answer->error_status == 2) {
				break;
			}
			ncfg_snmp_response_error(answer, why, sizeof(why));
			ncfg_error_set(err, err_size, "%s refused get-next: %s", session->peer, why);
			goto out;
		}
		if (answer->varbind_count == 0u) {
			ncfg_error_set(err, err_size, "%s answered a walk with no bindings", session->peer);
			goto out;
		}
		for (at = 0; at < answer->varbind_count; at++) {
			const ncfg_snmp_varbind_t *one = &answer->varbinds[at];

			if (one->type == NCFG_SNMP_END_OF_MIB_VIEW || !ncfg_snmp_oid_under(&one->name, root)) {
				done = 1;
				break;
			}
			if (found >= NCFG_SNMP_WALK_MAX) {
				char name[256];

				ncfg_snmp_oid_format(root, name, sizeof(name));
				ncfg_error_set(err, err_size,
				    "%s answered more than %u bindings under %s: a table that does not end",
				    session->peer, NCFG_SNMP_WALK_MAX, name);
				goto out;
			}
			if (ncfg_snmp_oid_compare(&one->name, &last) <= 0) {
				char name[256];

				ncfg_snmp_oid_format(&one->name, name, sizeof(name));
				ncfg_error_set(err, err_size,
				    "%s walked backwards or stood still at %s: its tables are not in order",
				    session->peer, name);
				goto out;
			}
			last = one->name;
			found++;
			if (!each(context, one)) {
				ok = 1;
				goto out;
			}
		}
		if (done) {
			break;
		}
	}
	if (found == 0u) {
		/* The root itself may be an instance, as snmpwalk has it. */
		if (!ncfg_snmp_get(session, root, 1u, answer, err, err_size)) {
			goto out;
		}
		if (answer->error_status == NCFG_SNMP_NO_ERROR && answer->varbind_count == 1u &&
		    answer->varbinds[0].type != NCFG_SNMP_NO_SUCH_OBJECT &&
		    answer->varbinds[0].type != NCFG_SNMP_NO_SUCH_INSTANCE &&
		    answer->varbinds[0].type != NCFG_SNMP_END_OF_MIB_VIEW && answer->varbinds[0].type != NCFG_SNMP_NULL) {
			each(context, &answer->varbinds[0]);
		}
	}
	ok = 1;
out:
	free(answer);
	return ok;
}
