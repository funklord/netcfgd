/*
 * window_internet.cpp -- does the window say what keeps the machine offline,
 * and open a network's sign-in page? (10.1151, 10.1152)
 *
 * WHY THIS EXISTS
 *   A captive portal was said by the tray alone, which a phone has not, and
 *   nothing said in plain words why there is no internet. What must hold: the
 *   window shows the daemon's answer above its tabs while something is broken
 *   and nothing otherwise, its button hands the sign-in page -- and only a web
 *   page -- to the browser, and the question can be asked from the menu, on a
 *   phone's too.
 *
 *   The daemon is a double: a control socket in a scratch directory answering
 *   every request with the status in a file beside it. No real daemon is
 *   touched, and the browser is a slot of the test's own.
 *
 *   HOW IT STOPS: every wait is bounded, and the double ends itself after a
 *   minute and is killed with its group at the end.
 */

#include "../src/internet_strip.h"
#include "../src/main_window.h"
#include "../src/ncfg_connection.h"
#include "../src/slow_dialog.h"

#include "../src/layout.h"

#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_style.h>

#include <QApplication>
#include <QDesktopServices>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPushButton>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>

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

/* `window` as a picture in $NCFG_TEST_SHOTS, where that names a directory:
 * for a person to look at, never compared. */
static void shoot(QWidget &window, const char *name)
{
	const QString dir = qEnvironmentVariable("NCFG_TEST_SHOTS");

	if (!dir.isEmpty()) {
		window.grab().save(dir + QLatin1Char('/') + QLatin1String(name) + QStringLiteral(".png"));
	}
}

/* The browser. */
class browser : public QObject {
	Q_OBJECT

public:
	QString opened;

public slots:
	void open(const QUrl &url) { opened = url.toString(); }
};

/* A daemon answering every request with one line, the file's: a process
 * group, a child per connection. */
static pid_t serve(const QByteArray &path, const QByteArray &answers)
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
			const int     from = open(answers.constData(), O_RDONLY);
			const ssize_t length = from < 0 ? 0 : read(from, line, sizeof(line));

			if (from >= 0) {
				close(from);
			}
			if (length > 0) {
				(void)!write(fd, line, (size_t)length);
			}
		}
	}
}

static void say_line(const QString &path, const QByteArray &line)
{
	/* Whole or not at all: the double reads it whenever it is asked. */
	QFile file(path + QStringLiteral(".new"));

	if (file.open(QIODevice::WriteOnly)) {
		file.write(line + "\n");
		file.close();
		(void)rename(qPrintable(file.fileName()), qPrintable(path));
	}
}

static void say(const QString &path, const QByteArray &connectivity)
{
	say_line(path, "{\"response\":\"status\",\"links\":[],\"connectivity\":" + connectivity + "}");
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

static const char primary[] = "\"rung\":\"routed\",\"primary\":{\"interface\":\"wlan0\","
                              "\"label\":\"Cafe <b>\",\"wireless\":true}";

static QByteArray portal_at(const char *url)
{
	return QByteArray("{") + primary + ",\"portal\":{\"interface\":\"wlan0\",\"url\":\"" + url +
	    "\"},\"diagnosis\":{\"step\":\"portal\",\"interface\":\"wlan0\",\"what\":\"w\",\"advice\":\"a\"}}";
}

static QByteArray broken_at(const char *step, const char *what, const char *advice)
{
	return QByteArray("{") + primary + ",\"diagnosis\":{\"step\":\"" + step + "\",\"what\":\"" + what +
	    "\",\"advice\":\"" + advice + "\"}}";
}

/* The box the menu entry opens, read and closed as it shows. */
static QString asked(QAction *entry)
{
	QString shown;
	QTimer  looks;

	QObject::connect(&looks, &QTimer::timeout, &looks, [&shown]() {
		for (QWidget *widget : QApplication::allWidgets()) {
			auto *box = qobject_cast<QMessageBox *>(widget);

			if (box && box->isVisible()) {
				shown = box->text();
				box->reject();
				return;
			}
		}
	});
	looks.start(50);
	entry->trigger();
	(void)until([&shown]() { return !shown.isEmpty(); });
	return shown;
}

static QAction *question(const QList<QAction *> &among, const QString &asks = QStringLiteral("Why is there no internet"))
{
	for (QAction *entry : among) {
		if (entry->text().remove(QLatin1Char('&')).startsWith(asks)) {
			return entry;
		}
		if (entry->menu()) {
			if (QAction *inner = question(entry->menu()->actions(), asks)) {
				return inner;
			}
		}
	}
	return nullptr;
}

/* The other question of the menu's, whose answer takes two askings. */
static void why_slow(const QList<QAction *> &among, const QString &answers)
{
	QAction *entry = question(among, QStringLiteral("Why is the internet slow"));
	QString  first;
	QString  said;
	bool     fits = false;
	QTimer   looks;

	check(entry != nullptr, "the menu asks why it is slow");
	if (!entry) {
		return;
	}
	say_line(answers, "{\"response\":\"explanation\",\"subject\":\"s\",\"facts\":["
	                  "{\"topic\":\"looking\",\"detail\":\"again\"}]}");
	QElapsedTimer since;
	since.start();
	QObject::connect(&looks, &QTimer::timeout, &looks, [&]() {
		for (QWidget *widget : QApplication::topLevelWidgets()) {
			auto *dialog = widget->findChild<ncfg_slow_dialog *>();

			dialog = dialog ? dialog : qobject_cast<ncfg_slow_dialog *>(widget);
			if (!dialog || !dialog->isVisible()) {
				continue;
			}
			auto *text = dialog->findChild<QLabel *>(QStringLiteral("slow_text"));

			if (first.isEmpty()) {
				first = text->text();
			} else if (since.elapsed() > 800 && since.elapsed() < 1600) {
				say_line(answers, "{\"response\":\"explanation\",\"subject\":\"s\",\"facts\":["
				                  "{\"topic\":\"cable\",\"detail\":\"The <cable>.\"},"
				                  "{\"topic\":\"measured\",\"detail\":\"12 ms\"}]}");
			}
			if (text->text().contains(QStringLiteral("Measured:")) || since.elapsed() > 12000) {
				said = text->text();
				fits = dialog->findChild<QPushButton *>(QStringLiteral("slow_again"))->isEnabled();
				shoot(*dialog, ncfg_layout_is_mobile() ? "slow_phone" : "slow_desktop");
				looks.stop();
				dialog->reject();
				return;
			}
		}
	});
	looks.start(50);
	entry->trigger();
	(void)until([&said]() { return !said.isEmpty(); }, 15000);
	check(first.startsWith(QStringLiteral("Looking for two seconds")), "  says that it looks", first);
	check(said == QStringLiteral("The <cable>.\n\nMeasured:\n12 ms") && fits,
	      "  and then what it is, the numbers last", said);
}

static void in_a_window(ncfg_connection *connection, const QString &answers, const char *layout,
                        browser *page)
{
	say(answers, portal_at("http://example.com/generate_204"));
	ncfg_main_window window(connection);
	auto *strip = window.findChild<ncfg_internet_strip *>();

	fprintf(stderr, "%s\n", layout);
	if (ncfg_layout_is_mobile()) {
		/* The hull phone's window, less Android's bars (phone_height.cpp). */
		window.resize(411, 659);
	}
	window.show();
	if (!strip) {
		check(false, "the window has a line for what keeps the machine offline");
		return;
	}
	auto *text = strip->findChild<QLabel *>(QStringLiteral("internet_text"));
	auto *button = strip->findChild<QPushButton *>(QStringLiteral("internet_sign_in"));

	check(until([strip]() { return strip->isVisible(); }) &&
	          text->text().startsWith(QStringLiteral("Cafe <b> wants you to sign in before")),
	      "a network that wants a sign-in is said above the tabs, by its name", text->text());
	check(window.rect().contains(QRect(button->mapTo(&window, QPoint(0, 0)), button->size())) &&
	          button->isVisible(),
	      "  with its button inside the window");
	shoot(window, ncfg_layout_is_mobile() ? "internet_phone" : "internet_desktop");
	page->opened.clear();
	button->click();
	check(page->opened == QStringLiteral("http://example.com/generate_204"),
	      "  which hands the sign-in page to the browser", page->opened);

	say(answers, portal_at("file:///etc/passwd"));
	window.refresh();
	check(until([button]() { return !button->isVisible(); }), "  and nothing that is no web page");

	say(answers, broken_at("link", "The cable is out.", "Push it in."));
	window.refresh();
	check(until([text]() { return text->text() == QStringLiteral("The cable is out.\nPush it in."); }) &&
	          strip->isVisible() && !button->isVisible(),
	      "what is broken is said with what to do, and no page to open", text->text());

	say(answers, broken_at("none", "Nothing is wrong that can be seen.", "Not checked: the rest."));
	window.refresh();
	check(until([strip]() { return !strip->isVisible(); }), "nothing seen broken takes no room");

	QAction *entry = question(ncfg_layout_is_mobile() ? window.actions()
	                                                  : window.menuBar()->actions());
	check(entry != nullptr, "the menu has the question");
	if (entry) {
		const QString shown = asked(entry);
		check(shown.contains(QStringLiteral("Nothing is wrong that can be seen.")) &&
		          shown.contains(QStringLiteral("Not checked: the rest.")),
		      "  and answers it with what was not checked, when nothing is broken", shown);
	}

	why_slow(ncfg_layout_is_mobile() ? window.actions() : window.menuBar()->actions(), answers);

	/* A daemon from before this says nothing of it, and a portal it does say
	 * is still said. */
	say(answers, QByteArray("{") + primary + ",\"portal\":{\"interface\":\"wlan0\",\"url\":"
	                                         "\"http://example.com/x\"}}");
	window.refresh();
	check(until([strip]() { return strip->isVisible(); }) && button->isVisible(),
	      "an older daemon's portal is said as well", text->text());
}

int main(int argc, char **argv)
{
	QTemporaryDir dir;
	setenv("XDG_RUNTIME_DIR", qPrintable(dir.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(dir.path()), 1);
	const QString    answers = dir.path() + QStringLiteral("/answer");
	const QByteArray path = (dir.path() + QStringLiteral("/d.sock")).toUtf8();

	say(answers, "{\"rung\":\"offline\"}");
	/* Before Qt starts a thread. */
	const pid_t daemon = serve(path, answers.toUtf8());
	QApplication app(argc, argv);
	browser      page;

	QDesktopServices::setUrlHandler(QStringLiteral("http"), &page, "open");
	QDesktopServices::setUrlHandler(QStringLiteral("file"), &page, "open");
	{
		ncfg_connection connection;
		QString         error;

		check(daemon > 0 && connection.open(QString::fromUtf8(path), &error),
		      "the window's connection reaches the double", error);
		in_a_window(&connection, answers, "a desktop's window", &page);
		/* As main.cpp has it on a phone. */
		qtkit_set_finger(1);
		qtkit_set_in_window(true);
		qtkit_style::install(app);
		qtkit_start(app);
		app.installEventFilter(new ncfg_mobile_fit(&app));
		in_a_window(&connection, answers, "a phone's", &page);
	}
	if (daemon > 0) {
		(void)kill(-daemon, SIGKILL);
		(void)waitpid(daemon, nullptr, 0);
	}
	fprintf(stderr, "window_internet: %s\n", failures ? "FAILED" : "all passed");
	return failures ? 1 : 0;
}

#include "window_internet.moc"
