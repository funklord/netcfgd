/*
 * wifi_import_load.cpp -- the dialog that takes over the networks another program saved,
 * against a double of the daemon (project.md 10.1187).
 *
 * Only what is ticked is asked for, by name, and one that cannot be taken says why.
 *
 * HOW IT STOPS: an alarm at 60 s; nothing here waits.
 */
#include "../src/ncfg_connection.h"
#include "../src/wifi_import_dialog.h"

#include <QApplication>
#include <QCheckBox>
#include <QLabel>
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
static std::string networks;

static void check(bool ok, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "wifi_import_load: %-66s %s\n", what, ok ? "ok" : "FAILED");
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
			    ? "{\"response\":\"wifi_import\",\"networks\":[" + networks + "]}\n"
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

static void answers(const char *why, const char *what)
{
	const std::lock_guard<std::mutex> held(lock);

	refusal = why;
	networks = what;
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
		fprintf(stderr, "wifi_import_load: no socket for the daemon double\n");
		return 1;
	}
	std::thread daemon(serve, listener);
	{
		ncfg_connection connection;
		QString         error;

		check(connection.open(QString::fromUtf8(path), &error), "a connection opens", error);
		answers("", "{\"name\":\"Home\",\"from\":\"NetworkManager\",\"security\":\"psk\",\"state\":\"new\"},"
		    "{\"name\":\"Boat\",\"from\":\"iwd\",\"security\":\"psk\",\"state\":\"new\"},"
		    "{\"name\":\"Shop\",\"from\":\"iwd\",\"security\":\"psk\",\"state\":\"here\"},"
		    "{\"name\":\"Old\",\"from\":\"NetworkManager\",\"security\":\"open\",\"state\":\"left\","
		    "\"why\":\"it is a WEP network\"}");
		ncfg_wifi_import_dialog dialog(&connection);
		dialog.show();
		const QString listed = asked();
		auto *heading = dialog.findChild<QLabel *>(QStringLiteral("import_heading"));
		auto *rest = dialog.findChild<QLabel *>(QStringLiteral("import_rest"));
		auto *take = dialog.findChild<QPushButton *>(QStringLiteral("import_take"));
		auto *home = dialog.findChild<QCheckBox *>(QStringLiteral("import_Home"));
		auto *boat = dialog.findChild<QCheckBox *>(QStringLiteral("import_Boat"));
		check(listed == QStringLiteral("{\"request\":\"wifi_import\"}"), "it only asks as it opens",
		    listed);
		check(home && boat && home->isChecked() && boat->isChecked() && take->isVisible(),
		    "what can be taken is ticked");
		check(!dialog.findChild<QCheckBox *>(QStringLiteral("import_Old")) &&
		          !dialog.findChild<QCheckBox *>(QStringLiteral("import_Shop")),
		    "and nothing else is offered");
		check(rest->text().contains(QStringLiteral("Old, from NetworkManager: it is a WEP network")) &&
		          rest->text().contains(QStringLiteral("Here already: Shop")),
		    "what is left says why, and what is here is told", rest->text());
		if (!home || !boat) {
			return 1;
		}
		boat->setChecked(false);
		answers("", "{\"name\":\"Home\",\"from\":\"NetworkManager\",\"security\":\"psk\",\"state\":\"taken\"},"
		    "{\"name\":\"Boat\",\"from\":\"iwd\",\"security\":\"psk\",\"state\":\"new\"}");
		take->click();
		const QString took = asked();
		check(took == QStringLiteral("{\"request\":\"wifi_import\",\"take\":true,\"names\":[\"Home\"]}"),
		    "only what is ticked is taken", took);
		check(heading->text().contains(QStringLiteral("Home")) &&
		          dialog.outcome() == QStringLiteral("taken over: Home"), "what was taken is said",
		    heading->text());
		boat = dialog.findChild<QCheckBox *>(QStringLiteral("import_Boat"));
		check(boat && !boat->isChecked(), "what was left out is still offered, and not ticked");
		take->click();
		check(asked().isEmpty(), "with nothing ticked nothing is asked");
		if (boat) {
			boat->setChecked(true);
		}
		answers("the write was refused", "");
		take->click();
		check(heading->text() == QStringLiteral("the write was refused") && !take->isVisible(),
		    "a refusal is told in the daemon's words", heading->text());
		answers("", "");
		ncfg_wifi_import_dialog none(&connection);
		check(none.findChild<QLabel *>(QStringLiteral("import_heading"))->text().contains(
		          QStringLiteral("No other program")), "none there is said");
	}
	shutdown(listener, SHUT_RDWR);
	daemon.join();
	close(listener);
	fprintf(stderr, "wifi_import_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
