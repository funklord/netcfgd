/*
 * dns_tab.cpp -- the DNS tab writes the global servers and search domains.
 *
 * The inventory the holder asked for (project.md 10.895) found the global
 * `dns { servers, search }` had no control in the window: the tab set the
 * mode alone. It writes all three into its one file now. What is checked is
 * the round trip through a real daemon: what is typed is compiled back as
 * typed, a value that could leave its string is refused before anything is
 * written, and pressing set again without touching the fields changes
 * nothing.
 *
 * HOW IT STOPS: one daemon, killed at the end; the wait for its socket is
 * bounded at ten seconds.
 */

#include "../src/dns_view.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QMetaObject>
#include <QProcess>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

static int failures;

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;
	fprintf(stderr, "dns_tab: %-60s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "               expected: %s\n", qPrintable(want));
		fprintf(stderr, "               actual:   %s\n", qPrintable(got));
		failures++;
	}
}

/* A daemon over `body`; `drop_in`, where not empty, as the tab's own file. In
 * another file the tab's write is refused as a second answer to one question,
 * and "saved as it was" then passed over nothing saved. */
static QString start(QProcess *daemon, const QString &work, const QString &body,
    const QString &drop_in)
{
	const QString etc = work + QStringLiteral("/etc");
	const QString run = work + QStringLiteral("/run");
	const QString wpa = work + QStringLiteral("/wpa");
	QDir().mkpath(etc + QStringLiteral("/conf.d"));
	QDir().mkpath(run);
	QDir().mkpath(wpa);

	QFile conf(etc + QStringLiteral("/netcfgd.conf"));
	if (!conf.open(QIODevice::WriteOnly)) {
		return QString();
	}
	conf.write(body.toUtf8());
	conf.close();
	if (!drop_in.isEmpty()) {
		QFile file(etc + QStringLiteral("/conf.d/50-dns.conf"));
		if (!file.open(QIODevice::WriteOnly)) {
			return QString();
		}
		file.write(drop_in.toUtf8());
	}

	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	// The control directory too, or the daemon sweeps the host's (0224).
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), wpa);
	daemon->setProcessEnvironment(environment);
	daemon->start(QStringLiteral(NETCFGD_BINARY), { QStringLiteral("--no-apply-on-start") });

	const QString socket = run + QStringLiteral("/netcfgd.sock");
	const QString listening = run + QStringLiteral("/fuzznet.sock");
	QElapsedTimer waited;
	waited.start();
	while (!QFile::exists(listening) && waited.elapsed() < 10000) {
		QThread::msleep(50);
	}
	return QFile::exists(listening) ? socket : QString();
}

static void stop(QProcess *daemon)
{
	daemon->kill();
	daemon->waitForFinished(2000);
}

/* A pane reads off the window's thread (10.1110): wait, bounded, for its read
 * and the one a write sets off to be drawn. */
static void settle(const ncfg_dns_view &view)
{
	QElapsedTimer waited;

	waited.start();
	while (view.reading() && waited.elapsed() < 8000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
}

static QString dns_of(ncfg_connection *connection)
{
	ncfg_dns_row row;
	QString      error;
	if (!connection->dns(&row, &error)) {
		return error;
	}
	return QStringLiteral("%1 | %2 | %3%4%5%6")
	    .arg(row.mode, row.servers.join(QLatin1Char(',')), row.search.join(QLatin1Char(',')),
	        row.domains.isEmpty() ? QString() : QStringLiteral(" | ") + row.domains,
	        row.transport.isEmpty() ? QString() : QStringLiteral(" | transport ") + row.transport,
	        row.dnssec.isEmpty() ? QString() : QStringLiteral(" | dnssec ") + row.dnssec);
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "dns_tab: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	QTemporaryDir work;
	QProcess      daemon;
	const QString socket = start(&daemon, work.path(),
	    QStringLiteral("global { control { root = \"any\" } }\n"), QString());
	ncfg_connection connection;
	QString         error;
	if (socket.isEmpty() || !connection.open(socket, &error)) {
		fprintf(stderr, "dns_tab: the daemon never started\n");
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}

	ncfg_dns_view view(&connection);
	view.refresh();
	settle(view);
	auto *servers = view.findChild<QLineEdit *>(QStringLiteral("dns_servers"));
	auto *search = view.findChild<QLineEdit *>(QStringLiteral("dns_search"));
	const QString file = work.path() + QStringLiteral("/etc/conf.d/50-dns.conf");

	servers->setText(QStringLiteral("9.9.9.9, 2620:fe::fe"));
	search->setText(QStringLiteral("home.example"));
	QMetaObject::invokeMethod(&view, "apply_mode");
	settle(view);
	check(dns_of(&connection), QStringLiteral("none | 9.9.9.9,2620:fe::fe | home.example"),
	    "servers and a search domain are written and compiled back");

	/* Pressing set again with what refresh loaded changes nothing. */
	view.refresh();
	settle(view);
	QMetaObject::invokeMethod(&view, "apply_mode");
	settle(view);
	check(dns_of(&connection), QStringLiteral("none | 9.9.9.9,2620:fe::fe | home.example"),
	    "set again untouched writes the same");

	/* A quote would close the string and write configuration nobody typed
	 * as such: refused here, and the file is what it was. */
	QFile before_file(file);
	const QByteArray before = before_file.open(QIODevice::ReadOnly) ? before_file.readAll()
	                                                                : QByteArray();
	before_file.close();
	servers->setText(QStringLiteral("9.9.9.9\" ]\n"));
	QMetaObject::invokeMethod(&view, "apply_mode");
	settle(view);
	QFile after_file(file);
	const QByteArray after = after_file.open(QIODevice::ReadOnly) ? after_file.readAll()
	                                                              : QByteArray("<gone>");
	check(after == before ? QStringLiteral("unchanged") : QString::fromUtf8(after),
	    QStringLiteral("unchanged"), "a server that could leave its string is refused");

	/* Blank fields write none: the servers go with the text. */
	servers->clear();
	search->clear();
	QMetaObject::invokeMethod(&view, "apply_mode");
	settle(view);
	check(dns_of(&connection), QStringLiteral("none |  | "), "blank fields leave none");

	daemon.kill();
	daemon.waitForFinished(5000);

	/* A block holding what the tab cannot write back is refused rather than
	 * saved without it. Its own directory: the first daemon's socket file is
	 * still in the first. */
	QTemporaryDir other;
	QProcess      second;
	const QString other_socket = start(&second, other.path(),
	    QStringLiteral("global { control { root = \"any\" } }\n"),
	    QStringLiteral("global { dns {\n\tmode = \"resolved\"\n"
	                   "\tdomains = [\"~corp.example\", \"home.example\"]\n} }\n"));
	ncfg_connection other_connection;
	if (other_socket.isEmpty() || !other_connection.open(other_socket, &error)) {
		fprintf(stderr, "dns_tab: the second daemon never started\n");
		second.kill();
		second.waitForFinished(2000);
		return 1;
	}
	ncfg_dns_view other_view(&other_connection);
	QString said;
	QObject::connect(&other_view, &ncfg_dns_view::reported,
	    [&said](const QString &summary) { said = summary; });
	other_view.refresh();
	settle(other_view);
	/* Routing domains are the tab's since 10.1011's window pass: loaded,
	 * and saved untouched as they were. */
	check(other_view.findChild<QLineEdit *>(QStringLiteral("dns_domains"))->text(),
	    QStringLiteral("~corp.example home.example"), "a block's routing domains load");
	QMetaObject::invokeMethod(&other_view, "apply_mode");
	settle(other_view);
	check(dns_of(&other_connection), QStringLiteral("resolved |  |  | ~corp.example home.example"),
	    "  and are saved with the block, not deleted by it");
	check(said.startsWith(QStringLiteral("wrote ")) ? QStringLiteral("written") : said,
	    QStringLiteral("written"), "  having been written");
	second.kill();
	second.waitForFinished(5000);

	/* What the tab still cannot write back -- resolv.conf's options -- is
	 * refused rather than saved without it. */
	QTemporaryDir third_dir;
	QProcess      third;
	const QString third_socket = start(&third, third_dir.path(),
	    QStringLiteral("global { control { root = \"any\" } }\n"),
	    QStringLiteral("global { dns {\n\tmode = \"write_resolv_conf\"\n"
	                   "\toptions = [\"edns0\"]\n} }\n"));
	ncfg_connection third_connection;
	if (third_socket.isEmpty() || !third_connection.open(third_socket, &error)) {
		fprintf(stderr, "dns_tab: the third daemon never started\n");
		third.kill();
		third.waitForFinished(2000);
		return 1;
	}
	ncfg_dns_view third_view(&third_connection);
	QObject::connect(&third_view, &ncfg_dns_view::reported,
	    [&said](const QString &summary) { said = summary; });
	third_view.refresh();
	settle(third_view);
	QMetaObject::invokeMethod(&third_view, "apply_mode");
	settle(third_view);
	check(said.contains(QStringLiteral("does not edit")) ? QStringLiteral("refused") : said,
	    QStringLiteral("refused"), "a block with options is refused, not saved without them");
	third.kill();
	third.waitForFinished(5000);

	/* **DNS over TLS and DNSSEC** (10.1161). The tab deleted both from a block
	 * that had them, and said nothing: they were neither read nor named as
	 * what it could not write. */
	QTemporaryDir fourth_dir;
	QProcess      fourth;
	const QString fourth_socket = start(&fourth, fourth_dir.path(),
	    QStringLiteral("global { control { root = \"any\" } }\n"),
	    QStringLiteral("global { dns {\n\tmode = \"resolved\"\n\ttransport = \"tls\"\n"
	                   "\tdnssec = \"yes\"\n\tservers = [\"9.9.9.9:853#dns.quad9.net\", "
	                   "\"[2620:fe::fe]:853#dns.quad9.net\", \"2620:fe::9#dns.quad9.net\"]\n} }\n"));
	ncfg_connection fourth_connection;
	if (fourth_socket.isEmpty() || !fourth_connection.open(fourth_socket, &error)) {
		fprintf(stderr, "dns_tab: the fourth daemon never started\n");
		stop(&fourth);
		return 1;
	}
	ncfg_dns_view fourth_view(&fourth_connection);
	QObject::connect(&fourth_view, &ncfg_dns_view::reported,
	    [&said](const QString &summary) { said = summary; });
	fourth_view.refresh();
	settle(fourth_view);
	auto *transport = fourth_view.findChild<QComboBox *>(QStringLiteral("dns_transport"));
	auto *dnssec = fourth_view.findChild<QComboBox *>(QStringLiteral("dns_dnssec"));
	auto *mode = fourth_view.findChild<QComboBox *>(QStringLiteral("dns_mode"));
	auto *hint = fourth_view.findChild<QLabel *>(QStringLiteral("dns_security_note"));
	const QString whole = dns_of(&fourth_connection);
	check(whole, QStringLiteral("resolved | 9.9.9.9:853#dns.quad9.net,"
	                            "2620:fe::9#dns.quad9.net,[2620:fe::fe]:853#dns.quad9.net |  | "
	                            "transport tls | dnssec yes"),
	    "a server's port and certificate name are read, with TLS and DNSSEC");
	QMetaObject::invokeMethod(&fourth_view, "apply_mode");
	settle(fourth_view);
	check(dns_of(&fourth_connection), whole, "  and set again untouched keeps every one");
	check(said.startsWith(QStringLiteral("wrote ")) ? QStringLiteral("written") : said,
	    QStringLiteral("written"), "  having written them");

	/* The three answers are three: `no` is written, the default is not. */
	const auto text = [&fourth_dir]() {
		QFile file(fourth_dir.path() + QStringLiteral("/etc/conf.d/50-dns.conf"));
		return file.open(QIODevice::ReadOnly) ? QString::fromUtf8(file.readAll()) : QString();
	};
	fourth_view.findChild<QLineEdit *>(QStringLiteral("dns_servers"))->clear();
	transport->setCurrentIndex(transport->findData(QStringLiteral("plain")));
	dnssec->setCurrentIndex(dnssec->findData(QStringLiteral("no")));
	QMetaObject::invokeMethod(&fourth_view, "apply_mode");
	settle(fourth_view);
	check(text().contains(QStringLiteral("transport = \"plain\"")) &&
	          text().contains(QStringLiteral("dnssec = \"no\"")) ? QStringLiteral("both") : text(),
	    QStringLiteral("both"), "no is a choice, and written");
	transport->setCurrentIndex(0);
	dnssec->setCurrentIndex(0);
	QMetaObject::invokeMethod(&fourth_view, "apply_mode");
	settle(fourth_view);
	check(text().contains(QStringLiteral("transport")) || text().contains(QStringLiteral("dnssec"))
	          ? text() : QStringLiteral("neither"),
	    QStringLiteral("neither"), "  and the default is not");

	/* What the resolver cannot do is said, and shut. */
	const auto offered = [&](const char *which) {
		mode->setCurrentIndex(mode->findData(QString::fromLatin1(which)));
		return QStringLiteral("%1 %2 %3").arg(transport->isEnabled() ? 1 : 0)
		    .arg(dnssec->isEnabled() ? 1 : 0).arg(hint->isHidden() ? 0 : 1);
	};
	transport->setCurrentIndex(0);
	dnssec->setCurrentIndex(0);
	check(offered("resolved"), QStringLiteral("1 1 0"), "resolved does both");
	check(offered("unbound"), QStringLiteral("1 0 1"), "unbound does TLS, and DNSSEC is explained");
	check(offered("write_resolv_conf"), QStringLiteral("0 0 1"), "resolv.conf does neither");
	stop(&fourth);

	if (failures) {
		fprintf(stderr, "dns_tab: %d check(s) failed\n", failures);
		return 1;
	}
	fprintf(stderr, "dns_tab: all checks passed\n");
	return 0;
}
