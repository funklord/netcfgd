/*
 * share_load.cpp -- what the window asks when the internet is shared over wifi,
 * and what it does with the answer (project.md 10.1163).
 *
 * What is composed is the daemon's and share_test's. Here: one request with what
 * was typed and a window to confirm in, a refusal shown and nothing begun, and
 * *Keep it* and *Take it back* each asking what they say.
 *
 * The daemon is a double, a thread on a socket in a scratch directory, answering
 * every request `ok` or the refusal it is given. It ends when the socket closes,
 * and the process ends by itself after a minute (`alarm`).
 */

#include "../src/ncfg_connection.h"
#include "../src/share_dialog.h"

#include <QApplication>
#include <QCheckBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTemporaryDir>

#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int         failures;
static std::mutex  lock;
static std::string heard;
static std::string refusal;

static void check(bool ok, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "share_load: %-66s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "            %s\n", qPrintable(detail));
		failures++;
	}
}

/* One connection at a time, a line a request, until the listener is shut. */
static void serve(int listener)
{
	int fd;

	while ((fd = accept(listener, nullptr, nullptr)) >= 0) {
		std::string line;
		char        one;

		while (read(fd, &one, 1) == 1) {
			if (one != '\n') {
				line += one;
				continue;
			}
			const std::lock_guard<std::mutex> held(lock);
			heard = line;
			const std::string answer = refusal.empty()
			    ? "{\"response\":\"ok\"}\n"
			    : "{\"response\":\"error\",\"message\":\"" + refusal + "\"}\n";
			(void)!write(fd, answer.data(), answer.size());
			line.clear();
		}
		close(fd);
	}
}

static QString asked()
{
	const std::lock_guard<std::mutex> held(lock);
	const QString                     line = QString::fromStdString(heard);

	heard.clear();
	return line;
}

static void refuse(const char *why)
{
	const std::lock_guard<std::mutex> held(lock);

	refusal = why;
}

int main(int argc, char **argv)
{
	alarm(60);
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	QTemporaryDir      work;
	const QByteArray   path = (work.path() + QStringLiteral("/control.sock")).toUtf8();
	struct sockaddr_un address;
	const int          listener = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	if ((size_t)path.size() >= sizeof(address.sun_path)) {
		return 1;
	}
	memcpy(address.sun_path, path.constData(), (size_t)path.size() + 1u);
	if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(listener, 4) != 0) {
		fprintf(stderr, "share_load: no socket for the daemon double\n");
		return 1;
	}
	std::thread daemon(serve, listener);
	{
		ncfg_connection connection;
		QString         error;
		int             changed = 0;

		check(connection.open(QString::fromUtf8(path), &error), "a connection opens", error);
		ncfg_share_dialog dialog(&connection);
		QObject::connect(&dialog, &ncfg_share_dialog::changed, [&changed]() { changed++; });
		auto *said = dialog.findChild<QLabel *>(QStringLiteral("share_said"));
		auto *start = dialog.findChild<QPushButton *>(QStringLiteral("share_start"));
		auto *keep = dialog.findChild<QPushButton *>(QStringLiteral("share_keep"));
		auto *back = dialog.findChild<QPushButton *>(QStringLiteral("share_back"));
		dialog.show();

		dialog.findChild<QLineEdit *>(QStringLiteral("share_name"))->setText(QStringLiteral("Our \"wifi\" "));
		dialog.findChild<QLineEdit *>(QStringLiteral("share_password"))
		    ->setText(QStringLiteral(" correct horse"));
		refuse("the radio `wlan0` cannot run one");
		(void)asked();
		start->click();
		check(said->text() == QStringLiteral("the radio `wlan0` cannot run one") && start->isVisible() &&
		          !keep->isVisible() && changed == 0,
		      "a refusal is shown in its own words, and nothing is begun", said->text());

		refuse("");
		start->click();
		const QString plain = asked();
		check(plain == QStringLiteral("{\"request\":\"wifi_share\",\"name\":\"Our \\\"wifi\\\"\","
		                              "\"passphrase\":\" correct horse\",\"confirm\":180}"),
		      "one request, with what was typed and a window to confirm it in", plain);
		check(keep->isVisible() && back->isVisible() && !start->isVisible() && changed == 1 &&
		          said->text().contains(QStringLiteral("180")),
		      "  and what happens if nobody keeps it is said", said->text());
		keep->click();
		const QString kept = asked();
		check(kept.contains(QStringLiteral("\"confirm\"")) && !keep->isVisible() && changed == 2,
		      "keep it confirms", kept);

		dialog.findChild<QCheckBox *>(QStringLiteral("share_guests"))->setChecked(true);
		start->click();
		const QString guests = asked();
		check(guests.contains(QStringLiteral("\"guests\":true")), "guests are asked for as such", guests);
		back->click();
		const QString reverted = asked();
		check(reverted.contains(QStringLiteral("\"revert\"")) && start->isVisible(),
		      "take it back reverts, and it can be tried again", reverted);
		connection.close();
	}
	shutdown(listener, SHUT_RDWR);
	daemon.join();
	close(listener);
	fprintf(stderr, "share_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
