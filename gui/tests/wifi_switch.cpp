/*
 * wifi_switch.cpp -- is Wi-Fi turned off and on by the button in the wifi tab (project.md
 * 10.1196)?
 *
 * What must hold: the button says what a press does, a press asks the daemon for that,
 * and the next one undoes it; and with no radio there is nothing to press.
 *
 * The daemon is a double on a control socket in a scratch directory; no daemon and no
 * radio of the machine's is touched.
 *
 * HOW IT STOPS: every wait is bounded, and the double ends itself after a minute and is
 * killed with its group at the end.
 */

#include "../src/ncfg_connection.h"
#include "../src/wifi_view.h"

#include <QApplication>
#include <QComboBox>
#include <QElapsedTimer>
#include <QFile>
#include <QPushButton>
#include <QTemporaryDir>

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

/* A daemon with one activated radio, off while the file OFF is there, which is what
 * `wifi_switch` makes and takes away: a process group, a child per connection. */
static pid_t serve(const QByteArray &path, const QByteArray &off)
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

			if (strstr(line, "\"wifi_switch\"")) {
				if (strstr(line, "true")) {
					(void)unlink(off.constData());
				} else {
					const int made = open(off.constData(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);

					if (made >= 0) {
						close(made);
					}
				}
				said = "{\"response\":\"ok\"}\n";
			} else if (strstr(line, "\"wifi_status\"")) {
				said = access(off.constData(), F_OK) == 0
				    ? "{\"response\":\"wifi_status\",\"interface\":\"wlan0\",\"state\":\"INTERFACE_DISABLED\","
				      "\"blocked\":\"the radio is switched off at phy0 in software\"}\n"
				    : "{\"response\":\"wifi_status\",\"interface\":\"wlan0\",\"state\":\"SCANNING\"}\n";
			} else if (strstr(line, "\"radios\"")) {
				said = "{\"response\":\"radios\",\"radios\":[{\"interface\":\"wlan0\",\"activated\":true,"
				       "\"supplicant\":true}]}\n";
			} else if (strstr(line, "\"status\"")) {
				said = "{\"response\":\"status\",\"links\":[{\"name\":\"wlan9\",\"up\":true,"
				       "\"wireless\":true},{\"name\":\"wlan0\",\"up\":true,"
				       "\"wireless\":true,\"network\":\"home\"}]}\n";
			}
			(void)!write(fd, said, strlen(said));
		}
	}
}

static bool until(const std::function<bool()> &holds, int ms = 10000)
{
	QElapsedTimer waited;

	waited.start();
	while (!holds() && waited.elapsed() < ms) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
	return holds();
}

int main(int argc, char **argv)
{
	QTemporaryDir dir;
	setenv("XDG_RUNTIME_DIR", qPrintable(dir.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(dir.path()), 1);
	const QByteArray path = (dir.path() + QStringLiteral("/d.sock")).toUtf8();
	const QByteArray off = (dir.path() + QStringLiteral("/off")).toUtf8();
	/* Before Qt starts a thread. */
	const pid_t      daemon = serve(path, off);
	QApplication     app(argc, argv);
	{
		ncfg_connection connection;
		QString         error;

		check(daemon > 0 && connection.open(QString::fromUtf8(path), &error), "the double is reached", error);
		ncfg_wifi_view view(&connection);
		auto          *button = view.findChild<QPushButton *>(QStringLiteral("wifi_switch"));

		check(button && !button->isEnabled(), "nothing is pressed before a radio is known");
		view.show();
		view.refresh();
		check(until([button]() { return button->isEnabled(); }) &&
		          button->text() == QStringLiteral("turn Wi-Fi off"),
		      "with a radio on, the button turns it off", button->text());
		auto *radios = view.findChild<QComboBox *>();
		check(radios && radios->currentText() == QStringLiteral("wlan0"),
		      "of two radios the window begins with the one that joined a network",
		      radios ? radios->currentText() : QString());
		button->click();
		check(QFile::exists(QString::fromUtf8(off)), "  which is what the daemon is asked");
		check(until([button]() { return button->isEnabled(); }) &&
		          button->text() == QStringLiteral("turn Wi-Fi on"),
		      "  and then it turns it on", button->text());
		button->click();
		check(!QFile::exists(QString::fromUtf8(off)) && until([button]() { return button->isEnabled(); }) &&
		          button->text() == QStringLiteral("turn Wi-Fi off"),
		      "  and is where it began", button->text());
	}
	if (daemon > 0) {
		(void)kill(-daemon, SIGKILL);
		(void)waitpid(daemon, nullptr, 0);
	}
	fprintf(stderr, "wifi_switch: %s\n", failures ? "FAILED" : "all passed");
	return failures ? 1 : 0;
}
