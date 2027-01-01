/*
 * wifi_refused.cpp -- is a password that is wrong asked for again (project.md 10.1201)?
 *
 * What must hold: a join refused for its password asks for another, hides it, stores it
 * and joins with it, as often as it takes; put away, it says what was wrong and stores
 * nothing; and a join that failed otherwise asks for nothing.
 *
 * The daemon is a double on a control socket in a scratch directory; no daemon and no
 * radio of the machine's is touched.
 *
 * HOW IT STOPS: every wait is bounded, and the double ends itself after a minute and is
 * killed with its group at the end.
 */

#include "../src/join_network.h"
#include "../src/ncfg_connection.h"
#include "../src/wifi_view.h"

#include <QApplication>
#include <QDialog>
#include <QElapsedTimer>
#include <QFile>
#include <QLineEdit>
#include <QTemporaryDir>
#include <QTimer>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

/* A daemon whose network is joined by the password in the file KEPT being "the right
 * one", which `wifi_password` writes, and `away` never: a process group, a child per
 * connection. */
static pid_t serve(const QByteArray &path, const QByteArray &kept)
{
	struct sockaddr_un address;
	int                listener = socket(AF_UNIX, SOCK_STREAM, 0);

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	if (listener < 0 || (size_t)path.size() >= sizeof(address.sun_path)) {
		return -1;
	}
	memcpy(address.sun_path, path.constData(), (size_t)path.size() + 1u);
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
	alarm(60);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGCHLD, SIG_IGN);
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
		alarm(60);
		for (;;) {
			char   line[4096];
			size_t got = 0;

			while (got < sizeof(line) && read(fd, line + got, 1) == 1 && line[got++] != '\n') {
			}
			if (got == 0 || line[got - 1] != '\n') {
				_exit(0);
			}
			line[got < sizeof(line) ? got : sizeof(line) - 1] = '\0';
			const char *said = "{\"response\":\"error\",\"message\":\"not in this test\"}\n";

			if (strstr(line, "\"wifi_password\"")) {
				const int made = open(kept.constData(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);

				(void)!write(made, line, strlen(line));
				close(made);
				said = "{\"response\":\"ok\"}\n";
			} else if (strstr(line, "\"wifi_connect\"") && strstr(line, "away")) {
				said = "{\"response\":\"error\",\"message\":\"`away` did not join on `wlan0`: it did not "
				       "join within 20s, and the supplicant did not say why\"}\n";
			} else if (strstr(line, "\"wifi_connect\"")) {
				char      have[4096] = "";
				const int from = open(kept.constData(), O_RDONLY | O_CLOEXEC);

				if (from >= 0) {
					(void)!read(from, have, sizeof(have) - 1u);
					close(from);
				}
				said = strstr(have, "the right one")
				    ? "{\"response\":\"ok\"}\n"
				    : "{\"response\":\"error\",\"message\":\"`cafe` did not join on `wlan0`: the password "
				      "is not this network's (WRONG_KEY)\"}\n";
			}
			(void)!write(fd, said, strlen(said));
		}
	}
}

/* Types `words`, one at each question that comes, and puts the next away. */
static void type_in(QStringList *words, int *asked, bool *hidden)
{
	QTimer::singleShot(50, [words, asked, hidden]() {
		QWidget *page = QApplication::activeModalWidget();
		auto    *line = page ? page->findChild<QLineEdit *>() : nullptr;

		if (!line) {
			type_in(words, asked, hidden);
			return;
		}
		++*asked;
		*hidden = line->echoMode() == QLineEdit::Password;
		auto *dialog = qobject_cast<QDialog *>(page);
		if (words->isEmpty()) {
			dialog->reject();
			return;
		}
		line->setText(words->takeFirst());
		type_in(words, asked, hidden);
		dialog->accept();
	});
}

int main(int argc, char **argv)
{
	QTemporaryDir dir;
	setenv("XDG_RUNTIME_DIR", qPrintable(dir.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(dir.path()), 1);
	const QByteArray path = (dir.path() + QStringLiteral("/d.sock")).toUtf8();
	const QByteArray kept = (dir.path() + QStringLiteral("/kept")).toUtf8();
	/* Before Qt starts a thread. */
	const pid_t      daemon = serve(path, kept);
	QApplication     app(argc, argv);
	{
		ncfg_connection connection;
		QString         error;

		check(daemon > 0 && connection.open(QString::fromUtf8(path), &error), "the double is reached", error);
		ncfg_wifi_view view(&connection);
		const QString   radio = QStringLiteral("wlan0");
		QStringList     words;
		int             asked = 0;
		bool            hidden = false;

		view.show();
		type_in(&words, &asked, &hidden);
		check(!ncfg_join_network(&connection, &view, radio, QStringLiteral("cafe"), &error) && asked == 1 && hidden,
		      "a password that is wrong is asked for again, and not shown");
		check(error.contains(QStringLiteral("the password is not this network's")) &&
		          !QFile::exists(QString::fromUtf8(kept)),
		      "  put away, it says why and stores nothing", error);
		words = { QStringLiteral("another wrong one"), QStringLiteral("the right one") };
		asked = 0;
		type_in(&words, &asked, &hidden);
		check(ncfg_join_network(&connection, &view, radio, QStringLiteral("cafe"), &error) && asked == 2,
		      "  and as often as it takes, until it is joined", error);
		check(!ncfg_join_network(&connection, &view, radio, QStringLiteral("away"), &error) && asked == 2 &&
		          error.contains(QStringLiteral("within 20s")),
		      "a join that failed otherwise asks for nothing", error);
	}
	if (daemon > 0) {
		(void)kill(-daemon, SIGKILL);
		(void)waitpid(daemon, nullptr, 0);
	}
	fprintf(stderr, "wifi_refused: %s\n", failures ? "FAILED" : "all passed");
	return failures ? 1 : 0;
}
