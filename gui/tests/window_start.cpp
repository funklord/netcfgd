/*
 * window_start.cpp -- the window reads each pane once as it starts (10.1122).
 *
 * WHY THIS EXISTS
 *   The window read its first panes when it was made and then read the pane
 *   in front again as it showed it, so that pane's read went out twice, the
 *   second queued behind the first: 2.4 to 4 s more on a phone, whose radio
 *   dozes between calls. What must hold: no pane is asked again while its
 *   first read is out, as the pane reader logs ("asked again while a read is
 *   out"), and the pane in front is still read.
 *
 *   The daemon is a double: a control socket in a scratch directory answering
 *   every request after a second with a status of one lease. No real daemon
 *   is touched.
 *
 *   HOW IT STOPS: the event loop is turned for three seconds, and then for at most
 *   a minute at each of four checks of what is under way; the double ends itself
 *   after ten and is killed with its group at the end.
 */

#include "../src/main_window.h"
#include "../src/ncfg_connection.h"
#include "../src/visit_login.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QKeyEvent>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QProcess>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int         failures;
static QStringList said;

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

static void hear(QtMsgType, const QMessageLogContext &context, const QString &message)
{
	if (context.category && strcmp(context.category, "netcfgd.gui.read") == 0) {
		said << message;
	}
}

/* A daemon answering every request, a line each, with one lease after a
 * second: a process group, a child per connection. */
static pid_t serve(const QByteArray &path)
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
	    "{\"response\":\"status\",\"backends\":[{\"kind\":\"dhcp_server\",\"interface\":\"lan0\","
	    "\"leases\":[{\"address\":\"10.0.0.5\",\"mac\":\"02:00:00:00:00:05\",\"hostname\":\"one\","
	    "\"expires\":0}]}]}\n";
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
			sleep(1);
			(void)!write(fd, answer, sizeof(answer) - 1u);
		}
	}
}

int main(int argc, char **argv)
{
	QTemporaryDir dir;
	setenv("XDG_RUNTIME_DIR", qPrintable(dir.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(dir.path()), 1);
	QApplication app(argc, argv);
	QLoggingCategory::setFilterRules(QStringLiteral("netcfgd.gui.read.debug=true"));
	qInstallMessageHandler(hear);

	const QByteArray path = (dir.path() + QStringLiteral("/slow.sock")).toUtf8();
	const pid_t      daemon = serve(path);
	ncfg_connection  connection;
	QString          error;

	check(daemon > 0 && connection.open(QString::fromUtf8(path), &error),
	      "the window's connection reaches the double", error);
	{
		ncfg_main_window window(&connection);

		window.show();
		QEventLoop loop;
		QTimer::singleShot(3000, &loop, &QEventLoop::quit);
		loop.exec();

		QStringList again;
		for (const QString &line : said) {
			if (line.contains(QStringLiteral("asked again while a read is out"))) {
				again << line;
			}
		}
		check(again.isEmpty(), "no pane is asked again while its first read is out",
		      again.join(QStringLiteral("; ")));

		/* Whether it may end and go on as an upgraded program (10.1150). */
		/* Waited for: where this machine is in an estate the fleet tab asks each
		 * host, and a loaded machine has those commands out for long. */
		const auto at_rest = [&window]() {
			QElapsedTimer waited;

			for (waited.start(); !window.nothing_under_way() && waited.elapsed() < 60000;) {
				QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
				usleep(10000);
			}
			return window.nothing_under_way();
		};
		check(at_rest(), "a window just started has nothing under way");
		auto *field = window.findChild<QLineEdit *>(QStringLiteral("global_hostname"));
		check(field != nullptr, "the global page has its host name's field");
		if (field) {
			field->setEnabled(true);
			field->setText(QStringLiteral("read"));
			check(at_rest(), "  what was read into it is nobody's work");
			QKeyEvent typed(QEvent::KeyPress, Qt::Key_X, Qt::NoModifier, QStringLiteral("x"));
			QApplication::sendEvent(field, &typed);
			check(field->text() == QStringLiteral("readx") && !window.nothing_under_way(),
			      "  what was typed into it is", field->text());
			field->setText(QStringLiteral("read"));
			check(at_rest(), "  and is not once it has been read again");
		}
		/* A command out: `ncfg join`, say, which takes minutes. */
		{
			QProcess out(&window);

			check(!window.nothing_under_way(), "a command that has not answered is under way");
		}
		{
			ncfg_visit_login visit(&window);

			check(!window.nothing_under_way(), "and so is a visit to another machine");
		}
		check(at_rest(), "  and neither once it is over");
	}
	if (daemon > 0) {
		(void)kill(-daemon, SIGKILL);
		(void)waitpid(daemon, nullptr, 0);
	}
	qInstallMessageHandler(nullptr);
	fprintf(stderr, "window_start: %s\n", failures ? "FAILED" : "all passed");
	return failures ? 1 : 0;
}
