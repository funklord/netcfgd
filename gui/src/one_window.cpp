/*
 * one_window.cpp -- see one_window.h.
 */
#include "one_window.h"

#include <QSocketNotifier>

#include <cerrno>
#include <cstddef>
#include <cstring>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const char show_request[] = "show";

/* Whether the other end of `fd` is a program of this user. */
static bool is_ours(int fd)
{
	struct ucred who;
	socklen_t    length = sizeof(who);

	return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &who, &length) == 0 && who.uid == getuid();
}

/* The abstract address: a zero byte, and then the name. */
static socklen_t address_of(const QByteArray &name, struct sockaddr_un *out)
{
	const size_t room = sizeof(out->sun_path) - 1u;
	const size_t length = qMin(static_cast<size_t>(name.size()), room);

	memset(out, 0, sizeof(*out));
	out->sun_family = AF_UNIX;
	memcpy(out->sun_path + 1, name.constData(), length);
	return static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1u + length);
}

ncfg_one_window::ncfg_one_window(const QString &given, QObject *parent) : QObject(parent)
{
	if (!given.isEmpty()) {
		name = given.toUtf8();
		return;
	}
	const QByteArray wayland = qgetenv("WAYLAND_DISPLAY");

	name = "netcfgd-gui-" + QByteArray::number(static_cast<qulonglong>(getuid())) + "-" +
	    (wayland.isEmpty() ? qgetenv("DISPLAY") : wayland);
}

ncfg_one_window::~ncfg_one_window()
{
	delete waiting;
	if (held >= 0) {
		::close(held);
	}
}

ncfg_one_window::outcome ncfg_one_window::claim(bool show)
{
	struct sockaddr_un address;
	const socklen_t    length = address_of(name, &address);
	const int          fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

	if (fd < 0) {
		return outcome::alone;
	}
	if (bind(fd, reinterpret_cast<struct sockaddr *>(&address), length) == 0 && listen(fd, 4) == 0) {
		held = fd;
		waiting = new QSocketNotifier(fd, QSocketNotifier::Read, this);
		connect(waiting, &QSocketNotifier::activated, this, &ncfg_one_window::answer);
		return outcome::first;
	}
	const bool taken = errno == EADDRINUSE;
	::close(fd);
	if (!taken) {
		return outcome::alone;
	}
	const int other = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	/* One that ended since is not there to be asked, and the caller goes on. */
	const bool there = other >= 0 &&
	    ::connect(other, reinterpret_cast<struct sockaddr *>(&address), length) == 0 && is_ours(other);

	if (there && show) {
		(void)send(other, show_request, sizeof(show_request) - 1u, MSG_NOSIGNAL);
	}
	if (other >= 0) {
		::close(other);
	}
	return there ? outcome::another : outcome::alone;
}

bool ncfg_one_window::was_asked()
{
	struct pollfd ready = { held, POLLIN, 0 };

	while (held >= 0 && !asked && poll(&ready, 1, 0) > 0) {
		answer();
	}
	return asked;
}

void ncfg_one_window::answer()
{
	const int     peer = accept4(held, nullptr, nullptr, SOCK_CLOEXEC);
	struct pollfd ready = { peer, POLLIN, 0 };
	char          said[16];

	if (peer < 0) {
		return;
	}
	/* It wrote before it closed, so the wait is for one put aside in between. */
	const ssize_t got = is_ours(peer) && poll(&ready, 1, 200) > 0 ? read(peer, said, sizeof(said)) : 0;
	::close(peer);
	if (got == static_cast<ssize_t>(sizeof(show_request) - 1u) &&
	    memcmp(said, show_request, sizeof(show_request) - 1u) == 0) {
		asked = true;
		emit asked_for();
	}
}
