/*
 * access_point_load.cpp -- the access point dialog saves the passphrase
 * reference it loaded, provider and all.
 *
 * The reader took only the secret's name and the dialog put `@secret:` in
 * front of it, which is the file provider: an access point whose passphrase
 * lived in the keyring, in `pass` or behind a program was switched to a file
 * of the same name by pressing Save, and then failed to start for want of it
 * (10.628). So this writes one with `@secret:keyring:ap`, saves it through
 * the dialog with no change, and reads it back through a real daemon.
 *
 * **And every other key, compared as netcfgd compiles it** (10.631). The
 * reader's own view cannot show a key the reader drops -- that is how the
 * provider went unseen, and how `proto = "wpa3"` was then found lost the same
 * way -- so the access point here uses every key the language has, and the
 * check is `ncfg show`'s `access_points` before and after the save.
 *
 * HOW IT STOPS: one daemon, killed at the end; the wait for its socket is
 * bounded at ten seconds.
 */

#include "../src/access_point_dialog.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QSpinBox>
#include <QMetaObject>
#include <QProcess>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

static int failures;

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;
	fprintf(stderr, "access_point_load: %-50s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "               expected: %s\n", qPrintable(want));
		fprintf(stderr, "               actual:   %s\n", qPrintable(got));
		failures++;
	}
}

/* A daemon over `body`, with `drop_in` as `conf.d/access-point-Home.conf`
 * -- the file the dialog's save replaces. */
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
		QFile file(etc + QStringLiteral("/conf.d/access-point-Home.conf"));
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

/* The access points as netcfgd compiles the configuration -- `ncfg show`,
 * over the same directory the daemon reads. */
static QString compiled(const QString &work)
{
	QProcess show;
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), work + QStringLiteral("/etc"));
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), work + QStringLiteral("/run"));
	show.setProcessEnvironment(environment);
	/* `ncfg`, the link beside the daemon: one binary, told which it is by
	 * the name it is run as. */
	const QString ncfg = QStringLiteral(NETCFGD_BINARY).section(QLatin1Char('/'), 0, -2) +
	                     QStringLiteral("/ncfg");
	show.start(ncfg, { QStringLiteral("show") });
	if (!show.waitForFinished(20000)) {
		show.kill();
		show.waitForFinished(2000);
		return QStringLiteral("<ncfg show did not finish>");
	}
	const QJsonDocument document = QJsonDocument::fromJson(show.readAllStandardOutput());
	return QString::fromUtf8(
	    QJsonDocument(document.object().value(QStringLiteral("access_points")).toArray())
	        .toJson(QJsonDocument::Compact));
}

static QString credential_of(ncfg_connection *connection)
{
	QList<ncfg_access_point_config> points;
	QString                         error;
	if (!connection->access_points(&points, &error)) {
		return error;
	}
	return points.isEmpty() ? QStringLiteral("<none>") : points.first().credential;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "access_point_load: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	QTemporaryDir work;
	QProcess      daemon;
	const QString socket = start(&daemon, work.path(),
	    QStringLiteral("global { control { root = \"any\" } }\n"
	                   "interface wlan0 { config = \"192.168.50.1/24\" }\n"
	                   "host_list \"kids\" { mac = [\"00:11:22:33:44:01\"] }\n"),
	    QStringLiteral("access_point \"Home\" {\n"
	                   "\tdevice = \"wlan0\"\n\tchannel = 36\n\tband = \"5\"\n\twidth = 80\n"
	                   "\tregdom = \"SE\"\n\thidden = true\n\tisolate_stations = true\n"
	                   "\tfast_roaming = true\n"
	                   "\tmobility_domain = \"4f2a\"\n\troaming_key = \"@secret:keyring:roam\"\n"
	                   "\tneighbour_reports = true\n"
	                   "\tneighbour \"aa:bb:cc:dd:ee:01\" { channel = 36 }\n"
	                   "\tsteering { signal = -75; band = true }\n"
	                   "\twifi {\n\t\tpsk = \"@secret:keyring:ap\"\n\t\tproto = \"wpa3\"\n\t}\n"
	                   "\taccess_control {\n\t\tdeny = [\"@host_list:kids\", \"de:ad:be:*\"]\n\t}\n"
	                   "}\n"));
	ncfg_connection connection;
	QString         error;
	if (socket.isEmpty() || !connection.open(socket, &error)) {
		fprintf(stderr, "access_point_load: the daemon never started\n");
		stop(&daemon);
		return 1;
	}

	check(credential_of(&connection), QStringLiteral("@secret:keyring:ap"),
	    "the passphrase reads as the reference written, provider and all");

	const QString before = compiled(work.path());
	check(before.contains(QStringLiteral("\"proto\":\"wpa3\"")) ? QStringLiteral("compiled")
	                                                             : before,
	    QStringLiteral("compiled"), "ncfg show compiles the access point, every key");

	QList<ncfg_access_point_config> points;
	connection.access_points(&points, &error);
	{
		ncfg_access_point_dialog dialog(&connection, points.value(0));
		auto *domain = dialog.findChild<QSpinBox *>(QStringLiteral("ap_mobility_domain"));
		check(domain ? QString::number(domain->value(), 16) : QStringLiteral("<no spin box>"),
		    QStringLiteral("4f2a"), "the mobility domain is a number, shown in hexadecimal");
		QMetaObject::invokeMethod(&dialog, "submit");
		auto *note = dialog.findChild<QLabel *>(QStringLiteral("ap_note"));
		check(!dialog.outcome().isEmpty() ? QStringLiteral("saved")
		                                  : (note ? note->text() : QStringLiteral("<no note>")),
		    QStringLiteral("saved"), "the access point saves unchanged");
	}
	check(credential_of(&connection), QStringLiteral("@secret:keyring:ap"),
	    "  and still takes its passphrase from the keyring");
	check(compiled(work.path()), before, "  and compiles to the access point it was, whole");
	stop(&daemon);

	/* 10.935: an access point with keys of its own, WPA2's, saved unchanged
	 * through the dialog -- its keys carried, the key's zone with it. */
	{
		QTemporaryDir keyed_work;
		QProcess      keyed_daemon;
		const QString keyed_socket = start(&keyed_daemon, keyed_work.path(),
		    QStringLiteral("global { control { root = \"any\" } }\n"
		                   "interface wlan0 { config = \"192.168.50.1/24\" }\n"
		                   "zone \"kids\" { reach = [] }\n"),
		    QStringLiteral("access_point \"Home\" {\n"
		                   "\tdevice = \"wlan0\"\n\tchannel = 6\n"
		                   "\twifi {\n\t\tpsk = \"@secret:keyring:ap\"\n\t\tproto = \"wpa2\"\n\t}\n"
		                   "\tkey \"kids\" { passphrase = \"@secret:kids-wifi\"; zone = \"kids\" }\n"
		                   "}\n"));
		ncfg_connection keyed;
		if (keyed_socket.isEmpty() || !keyed.open(keyed_socket, &error)) {
			fprintf(stderr, "access_point_load: the keyed daemon never started\n");
			stop(&keyed_daemon);
			return 1;
		}
		const QString keyed_before = compiled(keyed_work.path());
		check(keyed_before.contains(QStringLiteral("\"keys\"")) ? QStringLiteral("compiled")
		                                                       : keyed_before,
		    QStringLiteral("compiled"), "an access point with a key of its own compiles");
		QList<ncfg_access_point_config> keyed_points;
		keyed.access_points(&keyed_points, &error);
		check(keyed_points.value(0).keys.value(0).join(QLatin1Char('|')),
		    QStringLiteral("kids|@secret:kids-wifi|kids"),
		    "  the window reads its key: name, reference, zone");
		{
			ncfg_access_point_dialog dialog(&keyed, keyed_points.value(0));
			QMetaObject::invokeMethod(&dialog, "submit");
			auto *note = dialog.findChild<QLabel *>(QStringLiteral("ap_note"));
			check(!dialog.outcome().isEmpty() ? QStringLiteral("saved")
			                                  : (note ? note->text() : QStringLiteral("<no note>")),
			    QStringLiteral("saved"), "  and saves it unchanged");
		}
		check(compiled(keyed_work.path()), keyed_before,
		    "  and compiles to the access point it was, its key whole");
		stop(&keyed_daemon);
	}

	/* 10.952: a RADIUS access point with a VLAN, saved unchanged through the
	 * dialog -- its server, port, secret and VLAN carried. Until this the
	 * dialog refused to save one at all. */
	{
		QTemporaryDir radius_work;
		QProcess      radius_daemon;
		const QString radius_socket = start(&radius_daemon, radius_work.path(),
		    QStringLiteral("global { control { root = \"any\" } }\n"
		                   "interface wlan0 { config = \"192.168.50.1/24\" }\n"
		                   "device br-staff { bridge { } }\n"
		                   "interface br-staff { config = \"192.168.10.1/24\" }\n"),
		    QStringLiteral("access_point \"Home\" {\n"
		                   "\tdevice = \"wlan0\"\n\tchannel = 6\n"
		                   "\twifi {\n\t\tradius {\n\t\t\tserver = \"192.0.2.5\"\n"
		                   "\t\t\tport = 11812\n\t\t\tsecret = \"@secret:office-radius\"\n"
		                   "\t\t\tvlan \"10\" { bridge = \"br-staff\" }\n\t\t}\n\t}\n}\n"));
		ncfg_connection radius;
		if (radius_socket.isEmpty() || !radius.open(radius_socket, &error)) {
			fprintf(stderr, "access_point_load: the RADIUS daemon never started\n");
			stop(&radius_daemon);
			return 1;
		}
		const QString radius_before = compiled(radius_work.path());
		check(radius_before.contains(QStringLiteral("\"radius\"")) ? QStringLiteral("compiled")
		                                                          : radius_before,
		    QStringLiteral("compiled"), "a RADIUS access point with a VLAN compiles");
		QList<ncfg_access_point_config> radius_points;
		radius.access_points(&radius_points, &error);
		const ncfg_access_point_config office = radius_points.value(0);
		check(QStringLiteral("%1|%2|%3|%4").arg(office.radius_server).arg(office.radius_port)
		          .arg(office.credential, office.radius_vlans),
		    QStringLiteral("192.0.2.5|11812|@secret:office-radius|10=br-staff"),
		    "  the window reads its server, port, secret and VLAN");
		{
			ncfg_access_point_dialog dialog(&radius, office);
			QMetaObject::invokeMethod(&dialog, "submit");
			auto *note = dialog.findChild<QLabel *>(QStringLiteral("ap_note"));
			check(!dialog.outcome().isEmpty() ? QStringLiteral("saved")
			                                  : (note ? note->text() : QStringLiteral("<no note>")),
			    QStringLiteral("saved"), "  and saves it unchanged");
		}
		check(compiled(radius_work.path()), radius_before,
		    "  and compiles to the access point it was, VLAN and all");
		stop(&radius_daemon);
	}

	/* 10.954: a login access point, read and saved unchanged through the
	 * dialog -- its certificate's reference and VLAN carried. */
	{
		QTemporaryDir login_work;
		QProcess      login_daemon;
		const QString login_socket = start(&login_daemon, login_work.path(),
		    QStringLiteral("global { control { root = \"any\" } }\n"
		                   "interface wlan0 { config = \"192.168.50.1/24\" }\n"
		                   "device br-staff { bridge { } }\n"
		                   "interface br-staff { config = \"192.168.10.1/24\" }\n"),
		    QStringLiteral("access_point \"Home\" {\n"
		                   "\tdevice = \"wlan0\"\n\tchannel = 6\n"
		                   "\twifi {\n\t\tlogin {\n\t\t\tcertificate = \"@secret:office-cert\"\n"
		                   "\t\t\tclient_ca = \"@secret:office-ca\"\n"
		                   "\t\t\tvlan \"10\" { bridge = \"br-staff\" }\n\t\t}\n\t}\n}\n"));
		ncfg_connection login;
		if (login_socket.isEmpty() || !login.open(login_socket, &error)) {
			fprintf(stderr, "access_point_load: the login daemon never started\n");
			stop(&login_daemon);
			return 1;
		}
		const QString login_before = compiled(login_work.path());
		check(login_before.contains(QStringLiteral("\"login\"")) ? QStringLiteral("compiled")
		                                                        : login_before,
		    QStringLiteral("compiled"), "a login access point with a VLAN compiles");
		QList<ncfg_access_point_config> login_points;
		login.access_points(&login_points, &error);
		const ncfg_access_point_config office = login_points.value(0);
		check(QStringLiteral("%1|%2|%3|%4").arg(office.security, office.credential,
		          office.client_ca, office.radius_vlans),
		    QStringLiteral("login|@secret:office-cert|@secret:office-ca|10=br-staff"),
		    "  the window reads its kind, certificates and VLAN");
		{
			ncfg_access_point_dialog dialog(&login, office);
			QMetaObject::invokeMethod(&dialog, "submit");
			auto *note = dialog.findChild<QLabel *>(QStringLiteral("ap_note"));
			check(!dialog.outcome().isEmpty() ? QStringLiteral("saved")
			                                  : (note ? note->text() : QStringLiteral("<no note>")),
			    QStringLiteral("saved"), "  and saves it unchanged");
		}
		check(compiled(login_work.path()), login_before,
		    "  and compiles to the access point it was");
		stop(&login_daemon);
	}

	fprintf(stderr, "access_point_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
