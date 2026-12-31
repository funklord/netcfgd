/*
 * button_load.cpp -- the dialog that lets a device in by its button, against a double of the
 * daemon (project.md 10.1183).
 *
 * What it presses and how often is the point: one press as it opens, and only questions after,
 * since a second press would begin the two minutes again under a device already joining.
 *
 * HOW IT STOPS: an alarm at 60 s, and no wait is longer than four.
 */
#include "../src/ncfg_connection.h"
#include "../src/button_dialog.h"

#include <QApplication>
#include <QElapsedTimer>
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
static std::string outcome = "\"state\":\"waiting\"";

static void check(bool ok, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "button_load: %-66s %s\n", what, ok ? "ok" : "FAILED");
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
			    ? "{\"response\":\"wifi_button\",\"interface\":\"wlan0\",\"access_point\":\"home\"," +
			        outcome + "}\n"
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
	outcome = what;
}

/* Until the dialog says `text`, four seconds at most: it asks once a second. */
static bool comes_to(const QLabel *said, const char *text)
{
	QElapsedTimer since;

	since.start();
	while (!said->text().contains(QLatin1String(text)) && since.elapsed() < 4000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		usleep(5000);
	}
	return said->text().contains(QLatin1String(text));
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
		fprintf(stderr, "button_load: no socket for the daemon double\n");
		return 1;
	}
	std::thread daemon(serve, listener);
	{
		ncfg_connection connection;
		QString         error;

		check(connection.open(QString::fromUtf8(path), &error), "a connection opens", error);
		ncfg_button_dialog dialog(&connection, QStringLiteral("wlan0"), QStringLiteral("home"));
		const QString pressed = asked();
		auto *said = dialog.findChild<QLabel *>(QStringLiteral("button_said"));
		auto *again = dialog.findChild<QPushButton *>(QStringLiteral("button_again"));
		dialog.show();
		check(pressed == QStringLiteral("{\"request\":\"wifi_button\",\"interface\":\"wlan0\","
		                                "\"press\":true}"), "it presses as it opens", pressed);
		check(said->text().contains(QStringLiteral("120")) && !again->isVisible(),
		    "it says to press the device's, and how long there is", said->text());
		const bool ran = comes_to(said, "118");
		check(ran, "the time runs down", said->text());
		const QString looked = asked();
		check(looked == QStringLiteral("{\"request\":\"wifi_button\",\"interface\":\"wlan0\"}"),
		    "and it asks without pressing again", looked);

		answers("", "\"state\":\"joined\",\"station\":\"02:00:00:00:01:00\"");
		const bool told = comes_to(said, "02:00:00:00:01:00");
		check(told && said->text().contains(QStringLiteral("has joined \"home\"")) &&
		          again->isVisible(), "who joined is said", said->text());
		(void)asked();
		for (int i = 0; i < 30; i++) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
			usleep(50000);
		}
		const QString after = asked();
		check(after.isEmpty(), "  and it stops asking", after);

		answers("", "\"state\":\"overlap\"");
		again->click();
		check(said->text().contains(QStringLiteral("Two devices")), "two at once is said",
		    said->text());
		answers("the access point on wlan0 does not answer", "");
		again->click();
		check(said->text() == QStringLiteral("the access point on wlan0 does not answer") &&
		          again->isVisible(), "a refusal is shown in its own words", said->text());
		connection.close();
	}
	shutdown(listener, SHUT_RDWR);
	daemon.join();
	close(listener);
	fprintf(stderr, "button_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
