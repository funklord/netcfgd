/*
 * pane_wait.cpp -- a pane's read does not stop the window (10.1110).
 *
 * WHY THIS EXISTS
 *   The panes read the daemon on the window's thread, and the stations view
 *   once stood 5.9 s there while the daemon answered slowly. What must hold
 *   now: a refresh returns at once; the window's own loop goes on turning
 *   while the daemon takes two seconds -- a 20 ms timer firing with no gap
 *   over a second, as node_menu's cursor check has it; the pane says it is
 *   waiting after a second and keeps what it showed; the answer is drawn when
 *   it comes; and an answer read on a connection opened again since is not.
 *
 *   The daemon is a double: a control socket in a scratch directory, named so
 *   that no fuzznet is looked for beside it, answering `status` with one lease
 *   after a delay. No real daemon is touched.
 */

#include "../src/leases_view.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QLabel>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTimer>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "%-68s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

/*
 * A daemon that answers every request with one lease of HOSTNAME, after DELAY
 * seconds: a process group, a child per connection, as the window holds one
 * connection of its own and its reads others. Stopped by `stop`; each process
 * ends by itself after ten seconds besides, so none outlives the test by more.
 */
static pid_t serve(const QByteArray &path, unsigned delay, const char *hostname)
{
	struct sockaddr_un address;
	int                listener = socket(AF_UNIX, SOCK_STREAM, 0);

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	if (listener < 0 || (size_t)path.size() >= sizeof(address.sun_path)) {
		return -1;
	}
	memcpy(address.sun_path, path.constData(), (size_t)path.size() + 1u);
	(void)unlink(path.constData());
	if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 8) != 0) {
		close(listener);
		return -1;
	}
	const pid_t child = fork();

	if (child != 0) {
		close(listener);
		return child;
	}
	(void)setpgid(0, 0);
	alarm(10);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGCHLD, SIG_IGN);
	char answer[512];
	const int length = snprintf(answer, sizeof(answer),
	    "{\"response\":\"status\",\"backends\":[{\"kind\":\"dhcp_server\",\"interface\":\"lan0\","
	    "\"leases\":[{\"address\":\"10.0.0.5\",\"mac\":\"02:00:00:00:00:05\",\"hostname\":\"%s\","
	    "\"expires\":0}]}]}\n", hostname);
	for (;;) {
		const int fd = accept(listener, nullptr, nullptr);

		if (fd < 0) {
			_exit(1);
		}
		if (fork() != 0) {
			close(fd);
			continue;
		}
		close(listener);
		/* One connection may carry several requests, a line each. */
		for (;;) {
			char   line[1024];
			size_t got = 0;

			while (got < sizeof(line) && read(fd, line + got, 1) == 1 && line[got++] != '\n') {
			}
			if (got == 0 || line[got - 1] != '\n') {
				_exit(0);
			}
			sleep(delay);
			(void)!write(fd, answer, (size_t)length);
		}
	}
}

/*
 * A daemon that answers every request with a status of one link, at once, and
 * writes a byte to `heard` for each request it reads: how many a read asked.
 */
static pid_t serve_counting(const QByteArray &path, int heard)
{
	struct sockaddr_un address;
	int                listener = socket(AF_UNIX, SOCK_STREAM, 0);

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	if (listener < 0 || (size_t)path.size() >= sizeof(address.sun_path)) {
		return -1;
	}
	memcpy(address.sun_path, path.constData(), (size_t)path.size() + 1u);
	(void)unlink(path.constData());
	if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 8) != 0) {
		close(listener);
		return -1;
	}
	const pid_t child = fork();

	if (child != 0) {
		close(listener);
		return child;
	}
	(void)setpgid(0, 0);
	alarm(10);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGCHLD, SIG_IGN);
	static const char answer[] =
	    "{\"response\":\"status\",\"links\":[{\"name\":\"lan0\",\"kind\":\"ethernet\","
	    "\"up\":true}],\"inventory\":[],\"linksets\":[]}\n";
	for (;;) {
		const int fd = accept(listener, nullptr, nullptr);

		if (fd < 0) {
			_exit(1);
		}
		if (fork() != 0) {
			close(fd);
			continue;
		}
		close(listener);
		for (;;) {
			char   line[1024];
			size_t got = 0;

			while (got < sizeof(line) && read(fd, line + got, 1) == 1 && line[got++] != '\n') {
			}
			if (got == 0 || line[got - 1] != '\n') {
				_exit(0);
			}
			(void)!write(heard, "r", 1u);
			(void)!write(fd, answer, sizeof(answer) - 1u);
		}
	}
}

/* What `heard` holds now, emptied. */
static int count_heard(int heard)
{
	char    bytes[64];
	int     count = 0;
	ssize_t got;

	while ((got = read(heard, bytes, sizeof(bytes))) > 0) {
		count += (int)got;
	}
	return count;
}

static void stop(pid_t daemon)
{
	if (daemon > 0) {
		kill(-daemon, SIGTERM);
		waitpid(daemon, nullptr, 0);
	}
}

static void settle(ncfg_leases_view &view)
{
	QElapsedTimer waited;

	waited.start();
	while (view.reading() && waited.elapsed() < 8000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
}

static QString cell(QWidget *view, int row, int column)
{
	auto *table = view->findChild<QTableWidget *>();
	auto *item = table && row < table->rowCount() ? table->item(row, column) : nullptr;

	return item ? item->text() : QString();
}

int main(int argc, char **argv)
{
	QTemporaryDir dir;
	setenv("XDG_RUNTIME_DIR", qPrintable(dir.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(dir.path()), 1);
	setenv("XDG_DATA_HOME", qPrintable(dir.path()), 1);
	QApplication app(argc, argv);
	const auto at = [&dir](const char *name) { return (dir.path() + QLatin1Char('/') + QLatin1String(name)).toUtf8(); };

	/* Quick first, so that the slow answer below has something to be drawn over. */
	pid_t           daemon = serve(at("quick.sock"), 0, "quick");
	ncfg_connection connection;
	QString         error;

	check(daemon > 0 && connection.open(QString::fromUtf8(at("quick.sock")), &error),
	      "a connection opens on the daemon double", error);
	ncfg_leases_view view(&connection);
	QStringList      said;
	QObject::connect(&view, &ncfg_leases_view::reported, [&said](const QString &line) { said << line; });

	view.refresh();
	settle(view);
	check(cell(&view, 0, 1) == QStringLiteral("quick") && said.value(said.size() - 1) == QStringLiteral("1 lease"),
	      "a pane's read is drawn when it is answered", said.join(QStringLiteral(" | ")));
	stop(daemon);

	/* A second over each answer of the next: the status, the document and the
	 * configuration files (10.1162). */
	daemon = serve(at("slow.sock"), 1, "slow");
	(void)connection.open(QString::fromUtf8(at("slow.sock")), &error);
	said.clear();

	QElapsedTimer asked;
	QElapsedTimer since_tick;
	qint64        longest = 0;
	int           ticks = 0;
	QTimer        tick;
	bool          kept_meanwhile = true;

	tick.setInterval(20);
	QObject::connect(&tick, &QTimer::timeout, [&]() {
		longest = qMax(longest, since_tick.restart());
		ticks++;
		kept_meanwhile = kept_meanwhile && (!view.reading() || cell(&view, 0, 1) == QStringLiteral("quick"));
	});
	asked.start();
	view.refresh();
	const qint64 returned = asked.elapsed();
	since_tick.start();
	tick.start();
	while (view.reading() && asked.elapsed() < 10000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
	tick.stop();
	const qint64 answered = asked.elapsed();
	fprintf(stderr, "  refresh returned after %lld ms, answered after %lld ms; %d ticks, the longest gap %lld ms\n",
	        (long long)returned, (long long)answered, ticks, (long long)longest);
	check(returned < 500 && answered >= 1500,
	      "a slow daemon's read is asked without waiting for its answer",
	      QStringLiteral("returned after %1 ms, answered after %2 ms").arg(returned).arg(answered));
	check(ticks >= 10 && longest < 1000, "  and the window's own timers go on firing while it is out",
	      QStringLiteral("%1 ticks, the longest gap %2 ms").arg(ticks).arg(longest));
	check(kept_meanwhile, "  and the pane shows what it last read meanwhile");
	check(!said.isEmpty() && said.first().startsWith(QStringLiteral("waiting for netcfgd")) &&
	          said.first().size() <= 60,
	      "  and says it is waiting, short enough for the status line's count",
	      said.join(QStringLiteral(" | ")));
	check(cell(&view, 0, 1) == QStringLiteral("slow") && said.value(said.size() - 1) == QStringLiteral("1 lease"),
	      "  and draws the answer when it comes", said.join(QStringLiteral(" | ")));

	/* Asked, then the connection moved: the answer is the old one's. */
	const pid_t other = serve(at("moved.sock"), 0, "moved");
	view.refresh();
	QTimer::singleShot(300, [&connection, &at]() {
		(void)connection.open(QString::fromUtf8(at("moved.sock")), nullptr);
	});
	settle(view);
	check(cell(&view, 0, 1) == QStringLiteral("slow") && !view.reading(),
	      "an answer read on a connection opened again since is dropped", cell(&view, 0, 1));
	stop(daemon);
	view.refresh();
	settle(view);
	check(cell(&view, 0, 1) == QStringLiteral("moved"), "  and the next read is of the connection now",
	      cell(&view, 0, 1));

	/* Asked four times while one is out: one more read follows, not three. */
	int drawn = 0;
	QObject::connect(&view, &ncfg_leases_view::reported, [&drawn](const QString &line) {
		drawn += line == QStringLiteral("1 lease");
	});
	view.refresh();
	view.refresh();
	view.refresh();
	view.refresh();
	settle(view);
	check(drawn == 2, "asked again while a read is out, it reads once more after it",
	      QStringLiteral("%1 drawn").arg(drawn));
	connection.close();
	stop(other);

	/* **One status for a read** (10.1122): the links pane's read takes its links,
	 * the inventory and the link sets, each read from the status, and asked the
	 * daemon three times -- across the estate 24 calls of the host, one after
	 * another. Held for the read, it asks once, and the next read asks again. */
	{
		int pipe_fds[2];

		if (pipe(pipe_fds) != 0 || fcntl(pipe_fds[0], F_SETFL, O_NONBLOCK) != 0) {
			check(false, "a pipe for the counting double");
		} else {
			const pid_t     counting = serve_counting(at("counting.sock"), pipe_fds[1]);
			ncfg_connection counted;
			QString         why;
			int             links = 0;

			close(pipe_fds[1]);
			check(counting > 0 && counted.open(QString::fromUtf8(at("counting.sock")), &why),
			      "a connection opens on the counting double", why);
			(void)count_heard(pipe_fds[0]);
			const auto read_all = [&links](ncfg_connection &reader) {
				QList<ncfg_link_row>      found;
				QList<ncfg_inventory_row> known;
				QList<ncfg_linkset_row>   sets;
				QString                   ignored;

				links = reader.links(&found, &ignored) ? (int)found.size() : -1;
				(void)reader.inventory(&known, &ignored);
				(void)reader.linksets(&sets, &ignored);
			};
			(void)ncfg_connection::read_with(counted.reader(), read_all);
			usleep(100000);
			const int first = count_heard(pipe_fds[0]);

			check(first == 1 && links == 1,
			      "a read of links, inventory and link sets asks one status",
			      QStringLiteral("%1 asked, %2 links").arg(first).arg(links));
			(void)ncfg_connection::read_with(counted.reader(), read_all);
			usleep(100000);
			const int second = count_heard(pipe_fds[0]);

			check(second == 1, "  and the next read asks one of its own",
			      QStringLiteral("%1 asked").arg(second));
			counted.close();
			stop(counting);
			close(pipe_fds[0]);
		}
	}

	if (failures == 0) {
		fprintf(stderr, "pane_wait: all checks passed\n");
	} else {
		fprintf(stderr, "pane_wait: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
