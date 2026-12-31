/*
 * campus_load.cpp -- the dialog that joins a university's wifi from its file, against a double of
 * the daemon (project.md 10.1188).
 *
 * The certificate and the server's names have to be in what is asked for: without them the
 * password goes to whoever calls themselves eduroam.
 *
 * HOW IT STOPS: an alarm at 60 s; nothing here waits.
 */
#include "../src/ncfg_connection.h"
#include "../src/campus_dialog.h"

#include <QApplication>
#include <QFile>
#include <QFileInfo>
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
	fprintf(stderr, "campus_load: %-66s %s\n", what, ok ? "ok" : "FAILED");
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

static void answers(const char *why)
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
		fprintf(stderr, "campus_load: no socket for the daemon double\n");
		return 1;
	}
	std::thread daemon(serve, listener);
	{
		ncfg_connection connection;
		QString         error;

		check(connection.open(QString::fromUtf8(path), &error), "a connection opens", error);
		const QString seeds = QFileInfo(QStringLiteral(__FILE__)).absolutePath() +
		    QStringLiteral("/../../client/fuzz/corpus/eap_config/");
		QFile         good(seeds + QStringLiteral("ttls.eap-config"));
		QFile         bad(seeds + QStringLiteral("untrusted.eap-config"));
		check(good.open(QIODevice::ReadOnly) && bad.open(QIODevice::ReadOnly), "the files are there",
		    good.fileName());
		ncfg_campus_dialog dialog(&connection, good.readAll());
		dialog.show();
		auto *heading = dialog.findChild<QLabel *>(QStringLiteral("campus_heading"));
		auto *said = dialog.findChild<QLabel *>(QStringLiteral("campus_said"));
		auto *identity = dialog.findChild<QLineEdit *>(QStringLiteral("campus_identity"));
		auto *password = dialog.findChild<QLineEdit *>(QStringLiteral("campus_password"));
		auto *join = dialog.findChild<QPushButton *>(QStringLiteral("campus_join"));
		if (!identity || !password || !join) {
			return 1;
		}
		check(heading->text().contains(QStringLiteral("\"eduroam\", for Example & Sons University")),
		    "it says which network, and whose", heading->text());
		check(identity->placeholderText() == QStringLiteral("you@example.ac.uk") && !join->isEnabled(),
		    "it asks who one is", identity->placeholderText());
		identity->setText(QStringLiteral("ann@example.com"));
		password->setText(QStringLiteral("secret word"));
		join->click();
		check(said->text().contains(QStringLiteral("@example.ac.uk")) && asked().isEmpty(),
		    "a user of another place is told so, and nothing is asked", said->text());
		identity->setText(QStringLiteral("ann"));
		answers("no");
		join->click();
		check(said->text() == QStringLiteral("no") && dialog.isVisible(),
		    "a refusal is told in the daemon's words", said->text());
		answers("");
		(void)asked();
		join->click();
		const QString sent = asked();
		check(sent.contains(QStringLiteral("\"ssid\":\"656475726f616d\"")) &&
		          sent.contains(QStringLiteral("\"method\":\"ttls\",\"identity\":\"ann@example.ac.uk\"")) &&
		          sent.contains(QStringLiteral("\"phase2\":\"auth=PAP\"")), "the network is asked for", sent);
		check(sent.contains(QStringLiteral("\"domain_suffix_match\":\"radius1.example.ac.uk;"
		                                   "radius2.example.ac.uk\"")) &&
		          sent.contains(QStringLiteral("\"ca_certificate\":\"-----BEGIN CERTIFICATE-----\\nMII")),
		    "  with the server's names and its CA", sent);
		check(dialog.result() == QDialog::Accepted &&
		          dialog.ssid_hex() == QStringLiteral("656475726f616d"), "and is then to be joined");
		ncfg_campus_dialog refused(&connection, bad.readAll());
		refused.show();
		check(refused.findChild<QLabel *>(QStringLiteral("campus_heading"))->text().contains(
		          QStringLiteral("anybody could ask for your password")) &&
		          !refused.findChild<QPushButton *>(QStringLiteral("campus_join"))->isVisible(),
		    "a file that names no certificate offers no joining");
	}
	shutdown(listener, SHUT_RDWR);
	daemon.join();
	close(listener);
	fprintf(stderr, "campus_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
