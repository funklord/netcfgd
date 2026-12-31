/*
 * mdns.c -- mDNS carried between this router's networks: its files, its start and stop,
 * and the program that carries it (project.md 10.1176, `mdns.h`).
 *
 * A socket for each network and family, bound to the link and to the group's own
 * address: what is sent to this host alone is left to whatever answers mDNS here, and
 * nothing arrives by another link. What is read on one is sent on the others.
 */
#include "../backend_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/mdns.h"
#include "ncfg/process.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MDNS_PORT          5353
#define MDNS_PATIENCE_MS   3000
#define MDNS_STEP_MS       25
/* How often a link that went or came is looked for. */
#define MDNS_LOOK_MS       5000
/* RFC 6762 6: an answer is not repeated within a second, a probe comes each 250 ms. */
#define MDNS_AGAIN_MS      500u
#define MDNS_HEADER        12u
#define MDNS_QUESTIONS_MAX 256u

/* ---- its files ------------------------------------------------------------ */

int ncfg_mdns_config_path(const char *run, char *out, size_t out_size, char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, "mdns", "between", ".conf", err, err_size);
}

int ncfg_mdns_pid_path(const char *run, char *out, size_t out_size, char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, "mdns", "between", ".pid", err, err_size);
}

int ncfg_mdns_summary(char *const *links, size_t count, char *out, size_t out_size)
{
	size_t used = 0;
	size_t at;

	if (!links || count < 2u || count > NCFG_MDNS_LINKS_MAX || !out || out_size == 0u) {
		return 0;
	}
	for (at = 0; at < count; at++) {
		const size_t length = links[at] ? strlen(links[at]) : 0u;

		if (length == 0u || length >= IF_NAMESIZE || strpbrk(links[at], " \n") ||
		    used + length + 2u > out_size) {
			return 0;
		}
		if (used) {
			out[used++] = ' ';
		}
		memcpy(out + used, links[at], length);
		used += length;
	}
	out[used] = '\0';
	return 1;
}

static int read_line(const char *path, char *out, size_t out_size)
{
	size_t length = 0;
	char  *text = ncfg_backend_read_file(path, &length, NCFG_MDNS_SUMMARY_MAX + 2u);
	int    ok = 0;

	if (text) {
		text[strcspn(text, "\n")] = '\0';
		ok = text[0] && strlen(text) < out_size;
		if (ok) {
			memcpy(out, text, strlen(text) + 1u);
		}
	}
	free(text);
	return ok;
}

int ncfg_mdns_recorded(const char *run, char *out, size_t out_size)
{
	char path[NCFG_MDNS_PATH_MAX];

	return ncfg_mdns_config_path(run, path, sizeof(path), NULL, 0) && read_line(path, out, out_size);
}

/* ---- its start and stop --------------------------------------------------- */

static void nap(int milliseconds)
{
	struct timespec step = { 0, (long)milliseconds * 1000000L };

	(void)nanosleep(&step, NULL);
}

pid_t ncfg_mdns_running_pid(const char *run)
{
	char  config[NCFG_MDNS_PATH_MAX];
	char  pid_file[NCFG_MDNS_PATH_MAX];
	pid_t pid;

	/* The configuration is the marker: a path netcfgd chose, in its argv. */
	if (!ncfg_mdns_config_path(run, config, sizeof(config), NULL, 0) ||
	    !ncfg_mdns_pid_path(run, pid_file, sizeof(pid_file), NULL, 0)) {
		return 0;
	}
	/* Root's or the asker's until it has given root up, and after it the id it became,
	 * as dnsmasq's is asked for (dhcp_server.c): the pid file is root's own. Where that
	 * went with the run directory, by the configuration in its argv. */
	pid = ncfg_process_pid_of(pid_file, config);
	if (pid <= 0) {
		pid = ncfg_process_pid_of_as(pid_file, config, ncfg_privilege_unprivileged_id());
	}
	return pid > 0 ? pid : ncfg_process_pid_by_marker_as(config, ncfg_privilege_unprivileged_id());
}

int ncfg_mdns_start(const char *run, char *const *links, size_t count, const char *program, char *err,
    size_t err_size)
{
	char        dir[NCFG_MDNS_PATH_MAX];
	char        config[NCFG_MDNS_PATH_MAX];
	char        pid[NCFG_MDNS_PATH_MAX];
	char        log[NCFG_MDNS_PATH_MAX];
	char        line[NCFG_MDNS_SUMMARY_MAX + 1u];
	const char *argv[4];
	int         exited_ok = 0;
	int         status = 0;
	int         waited;

	if (!ncfg_mdns_summary(links, count, line, sizeof(line) - 1u)) {
		ncfg_error_set(err, err_size, "mDNS is carried between two networks or more, and at most %u",
		    NCFG_MDNS_LINKS_MAX);
		return 0;
	}
	if (ncfg_mdns_running_pid(run) > 0) {
		return 1;
	}
	(void)strcat(line, "\n");
	if (!ncfg_backend_join(dir, sizeof(dir), run, "mdns", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size) ||
	    !ncfg_mdns_config_path(run, config, sizeof(config), err, err_size) ||
	    !ncfg_mdns_pid_path(run, pid, sizeof(pid), err, err_size) ||
	    !ncfg_backend_path(log, sizeof(log), run, "mdns", "between", ".log", err, err_size) ||
	    !ncfg_backend_write_file(config, line, strlen(line), 0644, err, err_size)) {
		return 0;
	}
	(void)unlink(pid);
	argv[0] = NCFG_MDNS_PROGRAM_NAME;
	argv[1] = config;
	argv[2] = pid;
	argv[3] = NULL;
	if (!ncfg_backend_run(program ? program : "/proc/self/exe", argv, log, &exited_ok, &status, err,
	        err_size)) {
		return 0;
	}
	for (waited = 0; exited_ok && waited < MDNS_PATIENCE_MS; waited += MDNS_STEP_MS) {
		if (ncfg_mdns_running_pid(run) > 0) {
			ncfg_log_emitf("mdns", NCFG_LOG_INFO, "carrying mDNS between %s",
			    ncfg_mdns_recorded(run, line, sizeof(line)) ? line : "the networks");
			return 1;
		}
		nap(MDNS_STEP_MS);
	}
	ncfg_error_set(err, err_size, "what carries mDNS between networks would not start (status %d); what "
	    "it said is in %s", status, log);
	return 0;
}

int ncfg_mdns_stop(const char *run, char *err, size_t err_size)
{
	char        config[NCFG_MDNS_PATH_MAX];
	char        pid_file[NCFG_MDNS_PATH_MAX];
	const pid_t pid = ncfg_mdns_running_pid(run);
	int         waited;

	if (pid <= 0) {
		return 1;
	}
	if (!ncfg_mdns_config_path(run, config, sizeof(config), err, err_size) ||
	    !ncfg_process_terminate(pid, err, err_size)) {
		return 0;
	}
	for (waited = 0; ncfg_process_still(pid, config); waited += MDNS_STEP_MS) {
		if (waited >= MDNS_PATIENCE_MS) {
			ncfg_error_set(err, err_size, "what carries mDNS is still running %d ms after SIGTERM",
			    MDNS_PATIENCE_MS);
			return 0;
		}
		nap(MDNS_STEP_MS);
	}
	if (ncfg_mdns_pid_path(run, pid_file, sizeof(pid_file), NULL, 0)) {
		(void)unlink(pid_file);
	}
	(void)unlink(config);
	return 1;
}

/* ---- a packet ------------------------------------------------------------- */

/* Past the name at *AT, which ends at a zero or at a pointer to one before it. */
static int skip_name(const uint8_t *packet, size_t length, size_t *at)
{
	size_t used = 0;

	for (;;) {
		uint8_t label;

		if (*at >= length) {
			return 0;
		}
		label = packet[*at];
		if ((label & 0xc0u) == 0xc0u) {
			*at += 2u;
			return *at <= length;
		}
		if ((label & 0xc0u) != 0u) {
			return 0;
		}
		*at += 1u + label;
		used += 1u + label;
		if (label == 0u) {
			return 1;
		}
		if (used > 255u) {
			return 0;
		}
	}
}

int ncfg_mdns_carry(uint8_t *packet, size_t length)
{
	size_t at = MDNS_HEADER;
	size_t asked;

	/* RFC 6762 18: an operation or an answer code other than zero is ignored. */
	if (!packet || length < MDNS_HEADER || (packet[2] & 0x78u) || (packet[3] & 0x0fu)) {
		return 0;
	}
	asked = ((size_t)packet[4] << 8) | packet[5];
	if (asked > MDNS_QUESTIONS_MAX) {
		return 0;
	}
	for (; asked > 0u; asked--) {
		if (!skip_name(packet, length, &at) || length - at < 4u) {
			return 0;
		}
		/* The class's top bit: "answer me alone" (RFC 6762 5.4). */
		packet[at + 2u] &= 0x7fu;
		at += 4u;
	}
	return 1;
}

int ncfg_mdns_allowed(ncfg_mdns_lately_t *lately, const uint8_t *packet, size_t length, uint64_t now_ms)
{
	const size_t slots = sizeof(lately->seen) / sizeof(lately->seen[0]);
	uint64_t     hash = 1469598103934665603u; /* FNV-1a */
	size_t       at;

	for (at = 0; at < length; at++) {
		hash = (hash ^ packet[at]) * 1099511628211u;
	}
	hash |= 1u; /* never the empty slot's */
	for (at = 0; at < slots; at++) {
		if (lately->seen[at].hash == hash && now_ms - lately->seen[at].at_ms < MDNS_AGAIN_MS) {
			return 0;
		}
	}
	if (now_ms / 1000u != lately->second) {
		lately->second = now_ms / 1000u;
		lately->this_second = 0;
	}
	if (lately->this_second >= NCFG_MDNS_PER_SECOND) {
		return 0;
	}
	lately->this_second++;
	lately->seen[lately->next].hash = hash;
	lately->seen[lately->next].at_ms = now_ms;
	lately->next = (lately->next + 1u) % slots;
	return 1;
}

/* ---- the program ---------------------------------------------------------- */

typedef struct {
	char     name[IF_NAMESIZE];
	unsigned index;   /* what its sockets are bound to; 0 for none */
	int      fd[2];   /* IPv4's, IPv6's; -1 for none */
	int      said;    /* that it could not be opened has been said */
} mdns_link_t;

static int stop_pipe[2] = { -1, -1 };

static void asked_to_stop(int signal_number)
{
	(void)signal_number;
	(void)!write(stop_pipe[1], "x", 1);
}

static uint64_t now_ms(void)
{
	struct timespec now;

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

/* The group's address on this link, for either family. */
static socklen_t group_of(int ipv6, unsigned index, struct sockaddr_storage *out)
{
	memset(out, 0, sizeof(*out));
	if (ipv6) {
		struct sockaddr_in6 *six = (struct sockaddr_in6 *)out;

		six->sin6_family = AF_INET6;
		six->sin6_port = htons(MDNS_PORT);
		six->sin6_scope_id = index;
		(void)inet_pton(AF_INET6, "ff02::fb", &six->sin6_addr);
		return sizeof(*six);
	}
	((struct sockaddr_in *)out)->sin_family = AF_INET;
	((struct sockaddr_in *)out)->sin_port = htons(MDNS_PORT);
	((struct sockaddr_in *)out)->sin_addr.s_addr = htonl(0xe00000fbu); /* 224.0.0.251 */
	return sizeof(struct sockaddr_in);
}

static int set(int fd, int level, int option, int value)
{
	return setsockopt(fd, level, option, &value, sizeof(value)) == 0;
}

static int open_on(const char *name, unsigned index, int ipv6)
{
	struct sockaddr_storage group;
	const socklen_t         length = group_of(ipv6, index, &group);
	const int               fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	int                     ok;

	if (fd < 0) {
		return -1;
	}
	/* Beside whatever else answers mDNS on this host. What is sent is not heard back. */
	ok = set(fd, SOL_SOCKET, SO_REUSEADDR, 1) && set(fd, SOL_SOCKET, SO_REUSEPORT, 1) &&
	    setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name, (socklen_t)strlen(name) + 1u) == 0;
	if (ipv6) {
		struct ipv6_mreq join;

		memset(&join, 0, sizeof(join));
		join.ipv6mr_multiaddr = ((struct sockaddr_in6 *)&group)->sin6_addr;
		join.ipv6mr_interface = index;
		ok = ok && set(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1) && set(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, 0) &&
		    set(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, 255) &&
		    set(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, (int)index) &&
		    setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &join, sizeof(join)) == 0;
	} else {
		struct ip_mreqn join;

		memset(&join, 0, sizeof(join));
		join.imr_multiaddr = ((struct sockaddr_in *)&group)->sin_addr;
		join.imr_ifindex = (int)index;
		ok = ok && set(fd, IPPROTO_IP, IP_MULTICAST_LOOP, 0) && set(fd, IPPROTO_IP, IP_MULTICAST_TTL, 255) &&
		    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &join, sizeof(join)) == 0 &&
		    setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &join, sizeof(join)) == 0;
	}
	if (!ok || bind(fd, (struct sockaddr *)&group, length) != 0) {
		const int why = errno;

		(void)close(fd);
		errno = why;
		return -1;
	}
	return fd;
}

/* Each link as it is now: one that went is let go, one that came is opened. */
static void look_at_links(mdns_link_t *links, size_t count)
{
	size_t at;
	int    six;

	for (at = 0; at < count; at++) {
		mdns_link_t   *link = &links[at];
		const unsigned index = if_nametoindex(link->name);

		if (index != link->index) {
			for (six = 0; six < 2; six++) {
				if (link->fd[six] >= 0) {
					(void)close(link->fd[six]);
					link->fd[six] = -1;
				}
			}
			if (link->index) {
				ncfg_log_emitf("mdns", NCFG_LOG_INFO, "%s is %s", link->name,
				    index ? "another link of the name now" : "gone; it is looked for again");
			}
			link->index = index;
			link->said = 0;
		}
		for (six = 0; index && six < 2; six++) {
			if (link->fd[six] >= 0) {
				continue;
			}
			link->fd[six] = open_on(link->name, index, six);
			if (link->fd[six] >= 0) {
				ncfg_log_emitf("mdns", NCFG_LOG_INFO, "listening on %s, IPv%d", link->name, six ? 6 : 4);
			} else if (!(link->said & (1 << six))) {
				link->said |= 1 << six;
				ncfg_log_emitf("mdns", NCFG_LOG_NOTE, "not on %s by IPv%d yet: %s", link->name, six ? 6 : 4,
				    strerror(errno));
			}
		}
	}
}

/* Whether FROM is an address of this host's: what answers mDNS here says it on every
 * link by itself. */
static int is_ours(const struct ifaddrs *ours, const struct sockaddr_storage *from)
{
	for (; ours; ours = ours->ifa_next) {
		if (!ours->ifa_addr || ours->ifa_addr->sa_family != from->ss_family) {
			continue;
		}
		if (from->ss_family == AF_INET
		        ? ((const struct sockaddr_in *)from)->sin_addr.s_addr ==
		              ((const struct sockaddr_in *)(const void *)ours->ifa_addr)->sin_addr.s_addr
		        : memcmp(&((const struct sockaddr_in6 *)from)->sin6_addr,
		              &((const struct sockaddr_in6 *)(const void *)ours->ifa_addr)->sin6_addr, 16u) == 0) {
			return 1;
		}
	}
	return 0;
}

static in_port_t port_of(const struct sockaddr_storage *from)
{
	return ntohs(from->ss_family == AF_INET ? ((const struct sockaddr_in *)from)->sin_port
	                                        : ((const struct sockaddr_in6 *)from)->sin6_port);
}

static void carry_one(mdns_link_t *links, size_t count, size_t on, int six, const struct ifaddrs *ours,
    ncfg_mdns_lately_t *lately)
{
	static uint8_t          packet[NCFG_MDNS_PACKET_MAX + 1u];
	struct sockaddr_storage from;
	socklen_t               from_length = sizeof(from);
	const ssize_t           got = recvfrom(links[on].fd[six], packet, sizeof(packet), 0,
	    (struct sockaddr *)&from, &from_length);
	size_t                  at;

	if (got < 0) {
		if (errno != EAGAIN && errno != EINTR) {
			/* The link went; the next look finds it again. */
			(void)close(links[on].fd[six]);
			links[on].fd[six] = -1;
		}
		return;
	}
	if ((size_t)got > NCFG_MDNS_PACKET_MAX || port_of(&from) != MDNS_PORT || is_ours(ours, &from) ||
	    !ncfg_mdns_carry(packet, (size_t)got) ||
	    !ncfg_mdns_allowed(lately, packet, (size_t)got, now_ms())) {
		ncfg_log_emitf("mdns", NCFG_LOG_DEBUG, "%zd bytes heard on %s and not carried", got, links[on].name);
		return;
	}
	for (at = 0; at < count; at++) {
		struct sockaddr_storage group;
		socklen_t               length;

		if (at == on || links[at].fd[six] < 0) {
			continue;
		}
		length = group_of(six, links[at].index, &group);
		if (sendto(links[at].fd[six], packet, (size_t)got, 0, (struct sockaddr *)&group, length) < 0) {
			ncfg_log_emitf("mdns", NCFG_LOG_DEBUG, "%zd bytes from %s not sent on %s: %s", got,
			    links[on].name, links[at].name, strerror(errno));
		}
	}
}

static int carry_until_stopped(mdns_link_t *links, size_t count)
{
	static ncfg_mdns_lately_t lately;
	struct ifaddrs           *ours = NULL;
	uint64_t                  look_at = 0;

	for (;;) {
		struct pollfd   fds[1u + 2u * NCFG_MDNS_LINKS_MAX];
		const uint64_t  now = now_ms();
		size_t          at;

		if (now >= look_at) {
			look_at_links(links, count);
			if (ours) {
				freeifaddrs(ours);
				ours = NULL;
			}
			(void)getifaddrs(&ours);
			look_at = now + MDNS_LOOK_MS;
		}
		fds[0].fd = stop_pipe[0];
		fds[0].events = POLLIN;
		fds[0].revents = 0;
		for (at = 0; at < 2u * count; at++) {
			fds[1u + at].fd = links[at / 2u].fd[at % 2u]; /* below 0 is passed over */
			fds[1u + at].events = POLLIN;
			fds[1u + at].revents = 0;
		}
		if (poll(fds, (nfds_t)(1u + 2u * count), (int)(look_at - now)) < 0 && errno != EINTR) {
			ncfg_log_emitf("mdns", NCFG_LOG_ERROR, "ended: poll: %s", strerror(errno));
			return 1;
		}
		if (fds[0].revents) {
			return 0;
		}
		for (at = 0; at < 2u * count; at++) {
			if (fds[1u + at].revents) {
				carry_one(links, count, at / 2u, (int)(at % 2u), ours, &lately);
			}
		}
	}
}

int ncfg_mdns_main(int argc, char **argv)
{
	mdns_link_t      links[NCFG_MDNS_LINKS_MAX];
	size_t           count = 0;
	char             line[NCFG_MDNS_SUMMARY_MAX + 1u];
	char             text[32];
	char             err[NCFG_ERROR_MAX] = "";
	char            *rest = NULL;
	char            *name;
	struct sigaction stops;
	pid_t            child;
	int              length;

	if (argc != 3) {
		(void)fprintf(stderr, NCFG_MDNS_PROGRAM_NAME ": CONFIG PID, as netcfgd starts it\n");
		return 2;
	}
	ncfg_log_accept_from_env();
	if (!read_line(argv[1], line, sizeof(line))) {
		ncfg_log_emitf("mdns", NCFG_LOG_ERROR, "not started: %s names no networks", argv[1]);
		return 1;
	}
	for (name = strtok_r(line, " ", &rest); name && count < NCFG_MDNS_LINKS_MAX; name = strtok_r(NULL, " ", &rest)) {
		memset(&links[count], 0, sizeof(links[count]));
		links[count].fd[0] = links[count].fd[1] = -1;
		(void)snprintf(links[count++].name, sizeof(links[0].name), "%s", name);
	}
	/* Detached, as every backend the daemon starts: the parent waits for nothing more. */
	child = fork();
	if (child != 0) {
		return child < 0;
	}
	(void)setsid();
	if (pipe(stop_pipe) != 0) {
		_exit(1);
	}
	memset(&stops, 0, sizeof(stops));
	stops.sa_handler = asked_to_stop;
	(void)sigaction(SIGTERM, &stops, NULL);
	(void)sigaction(SIGINT, &stops, NULL);
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	/* Before root is given up: a kernel before 5.7 binds to a link for root alone. */
	look_at_links(links, count);
	length = snprintf(text, sizeof(text), "%ld\n", (long)getpid());
	if (!ncfg_backend_write_file(argv[2], text, (size_t)length, 0644, err, sizeof(err)) ||
	    !ncfg_privilege_shed(NULL, err, sizeof(err))) {
		ncfg_log_emitf("mdns", NCFG_LOG_ERROR, "not started: %s", err);
		(void)unlink(argv[2]);
		_exit(1);
	}
	_exit(carry_until_stopped(links, count));
}
