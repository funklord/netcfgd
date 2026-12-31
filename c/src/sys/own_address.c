/*
 * own_address.c -- which of this machine's IPv6 addresses to be known by.
 *
 * `own_address.h` says for whom. A UDP `connect` has the kernel pick a route and
 * a source by the rules it sends by, and sends nothing.
 */
#include "ncfg/own_address.h"

#include "ncfg/base.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* `linux/in6.h`, which does not go into one file with `netinet/in.h`. */
#define PREFERENCES   72
#define PREFER_PUBLIC 0x0002

/* Any port. */
#define NO_PORT 9

/* How long a new address has to settle: duplicate detection is one second. */
#define SETTLE_TENTHS 20

int ncfg_own_address_held(const ncfg_wire_ip_t *address)
{
	struct sockaddr_in6 here;
	int                 fd;
	int                 ok;

	if (!address || address->family != AF_INET6) {
		return 0;
	}
	fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		return 0;
	}
	memset(&here, 0, sizeof(here));
	here.sin6_family = AF_INET6;
	memcpy(&here.sin6_addr, address->bytes, 16u);
	ok = bind(fd, (const struct sockaddr *)(const void *)&here, sizeof(here)) == 0;
	close(fd);
	return ok;
}

/* The source the kernel picks now, or an error number where there is no way. */
static int source_for(const struct sockaddr_in6 *there, const char *parent, struct sockaddr_in6 *here)
{
	socklen_t length = sizeof(*here);
	const int lasting = PREFER_PUBLIC;
	int       fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int       failed = 0;

	memset(here, 0, sizeof(*here));
	if (fd < 0) {
		return errno;
	}
	(void)setsockopt(fd, IPPROTO_IPV6, PREFERENCES, &lasting, sizeof(lasting));
	if ((parent && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, parent, (socklen_t)strlen(parent)) != 0) ||
	    connect(fd, (const struct sockaddr *)(const void *)there, sizeof(*there)) != 0 ||
	    getsockname(fd, (struct sockaddr *)(void *)here, &length) != 0) {
		failed = errno;
	}
	close(fd);
	return failed;
}

/*
 * A way there and no address for it is an uplink whose new address is still being
 * looked for on the link: the kernel answers `::1` or a link-local one meanwhile,
 * which nobody far away could answer to.
 */
int ncfg_own_address_towards(const ncfg_wire_ip_t *far, const char *parent, int wait,
    ncfg_wire_ip_t *out, char *err, size_t err_size)
{
	const struct timespec tenth = { 0, 100000000L };
	struct sockaddr_in6   there;
	struct sockaddr_in6   here;
	int                   tries = wait ? SETTLE_TENTHS : 0;

	if (!far || far->family != AF_INET6) {
		ncfg_error_set(err, err_size, "no IPv6 address was given to find the way to");
		return 0;
	}
	memset(&there, 0, sizeof(there));
	there.sin6_family = AF_INET6;
	there.sin6_port = htons(NO_PORT);
	memcpy(&there.sin6_addr, far->bytes, 16u);
	for (;;) {
		const int failed = source_for(&there, parent, &here);
		const int none = IN6_IS_ADDR_LOOPBACK(&here.sin6_addr) ||
		    IN6_IS_ADDR_UNSPECIFIED(&here.sin6_addr) ||
		    (IN6_IS_ADDR_LINKLOCAL(&here.sin6_addr) && !IN6_IS_ADDR_LINKLOCAL(&there.sin6_addr));
		char text[64];

		if (failed == 0 && !none) {
			break;
		}
		if (failed || tries-- <= 0) {
			ncfg_error_set(err, err_size, "this machine has no address yet that leads to %s%s%s%s%s",
			    ncfg_wire_ip_text(far, text, sizeof(text), NULL, 0) ? text : "there",
			    parent ? " over " : "", parent ? parent : "", failed ? ": " : "",
			    failed ? strerror(failed) : "");
			return 0;
		}
		(void)nanosleep(&tenth, NULL);
	}
	memset(out, 0, sizeof(*out));
	out->family = AF_INET6;
	memcpy(out->bytes, &here.sin6_addr, 16u);
	return 1;
}
