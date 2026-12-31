/*
 * lease_load.cpp -- what the leases tab writes about a device, and takes back
 * (10.1162).
 *
 * The dialog writes three blocks that other dialogs own, each whole, so what is
 * held here is that the device's line arrives, that the rest of each block is
 * still there, and that unticking leaves the configuration as it was. A real
 * daemon, because a block that does not compile is the failure to catch.
 */

#include "../src/lease_dialog.h"
#include "../src/leases_view.h"
#include "../src/ncfg_connection.h"
#include "../src/traffic_dialog.h"

#include <QApplication>
#include <QCheckBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QMetaObject>
#include <QProcess>
#include <QPushButton>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

static int failures;

static void check(bool ok, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "lease_load: %-66s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "            %s\n", qPrintable(detail));
		failures++;
	}
}

static bool put(const QString &path, const char *text)
{
	QFile file(path);

	return file.open(QIODevice::WriteOnly) && file.write(text) >= 0;
}

static QString text_of(const QString &path)
{
	QFile file(path);

	return file.open(QIODevice::ReadOnly) ? QString::fromUtf8(file.readAll()) : QString();
}

static QString start(QProcess *daemon, const QString &work)
{
	const QString run = work + QStringLiteral("/run");
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();

	QDir().mkpath(run);
	QDir().mkpath(work + QStringLiteral("/wpa"));
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), work + QStringLiteral("/etc"));
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	/* The control directory too, or the daemon sweeps the host's (0224). */
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), work + QStringLiteral("/wpa"));
	daemon->setProcessEnvironment(environment);
	daemon->start(QStringLiteral(NETCFGD_BINARY), { QStringLiteral("--no-apply-on-start") });

	const QString listening = run + QStringLiteral("/fuzznet.sock");
	/* One killed leaves its sockets, which would read as this one listening. */
	QFile::remove(listening);
	QFile::remove(run + QStringLiteral("/netcfgd.sock"));
	QElapsedTimer waited;
	waited.start();
	while (!QFile::exists(listening) && waited.elapsed() < 10000) {
		QThread::msleep(50);
	}
	return QFile::exists(listening) ? run + QStringLiteral("/netcfgd.sock") : QString();
}

/* The tab's own device of this MAC, read as the tab reads it. */
static ncfg_network_device seen(ncfg_leases_view *view, const QString &mac, QString *row_said)
{
	auto         *table = view->findChild<QTableWidget *>();
	QElapsedTimer waited;

	view->refresh();
	waited.start();
	while (view->reading() && waited.elapsed() < 10000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
	*row_said = QString();
	for (int row = 0; row < table->rowCount(); row++) {
		if (table->item(row, 0)->text() == mac) {
			QStringList cells;

			for (int column = 1; column < table->columnCount(); column++) {
				cells << table->item(row, column)->text();
			}
			*row_said = cells.join(QLatin1Char('|'));
		}
	}
	return view->device(mac);
}

struct ticks {
	bool        fixed, blocked, off_wifi;
	bool        timed = false;
	QStringList days = {};
};

/* Opened, ticked so, saved: "" or what the dialog said. */
static QString save(ncfg_connection *connection, const ncfg_network_device &device, ticks want,
    const QString &address = QString())
{
	ncfg_lease_dialog dialog(connection, device);

	dialog.findChild<QCheckBox *>(QStringLiteral("lease_fixed"))->setChecked(want.fixed);
	dialog.findChild<QCheckBox *>(QStringLiteral("lease_blocked"))->setChecked(want.blocked);
	dialog.findChild<QCheckBox *>(QStringLiteral("lease_hours"))->setChecked(want.timed);
	for (QCheckBox *day : dialog.findChild<QWidget *>(QStringLiteral("lease_days"))
	                          ->findChildren<QCheckBox *>()) {
		day->setChecked(want.days.contains(day->text()));
	}
	dialog.findChild<QCheckBox *>(QStringLiteral("lease_off_wifi"))->setChecked(want.off_wifi);
	if (!address.isNull()) {
		dialog.findChild<QLineEdit *>(QStringLiteral("lease_address"))->setText(address);
	}
	QMetaObject::invokeMethod(&dialog, "submit");
	return dialog.findChild<QLabel *>(QStringLiteral("lease_note"))->text();
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "lease_load: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	check(ncfg_mac_is_made_up(QStringLiteral("da:11:22:33:44:55")) &&
	          !ncfg_mac_is_made_up(QStringLiteral("00:11:22:33:44:55")) &&
	          !ncfg_mac_is_made_up(QString()),
	      "an address a device made up is told from a manufacturer's");
	check(ncfg_reservation_name(QStringLiteral("Anna's phone.lan"), QString()) ==
	              QStringLiteral("Anna-s-phone") &&
	          ncfg_reservation_name(QStringLiteral("\"}"), QStringLiteral("00:11:22:33:44:55")) ==
	              QStringLiteral("device-334455"),
	      "a name is made of what the device calls itself, or of its address");

	QTemporaryDir work;
	const QString files = work.path() + QStringLiteral("/etc/conf.d/");
	QDir().mkpath(files);
	const bool staged =
	    put(work.path() + QStringLiteral("/etc/netcfgd.conf"), "global { control { root = \"any\" } }\n") &&
	    put(files + QStringLiteral("interface-lan0.conf"),
	        "interface lan0 {\n\tconfig = \"10.9.0.1/24\"\n\tdhcp_server {\n"
	        "\t\trange = \"10.9.0.100-10.9.0.200\"\n"
	        "\t\thost \"printer\" {\n\t\t\tmac = \"00:aa:00:00:00:01\"\n"
	        "\t\t\taddress = \"10.9.0.10\"\n\t\t}\n\t}\n}\n") &&
	    put(files + QStringLiteral("firewall.conf"),
	        "firewall {\n\tinput { policy = \"accept\" }\n\tforward {\n\t\tpolicy = \"accept\"\n"
	        "\t\taccept \"going\" { state = [\"established\"] }\n\t}\n"
	        "\toutput { policy = \"accept\" }\n}\n") &&
	    put(files + QStringLiteral("access-point-home.conf"),
	        "access_point \"home\" {\n\tssid = \"686f6d65\"\n\tdevice = \"lan0\"\n"
	        "\twifi { open = true }\n}\n");
	QProcess        daemon;
	ncfg_connection connection;
	QString         error;
	const QString   socket = staged ? start(&daemon, work.path()) : QString();
	if (socket.isEmpty() || !connection.open(socket, &error)) {
		fprintf(stderr, "lease_load: the daemon never started: %s\n", qPrintable(error));
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}

	ncfg_leases_view view(&connection);
	QString          row;
	const QString    phone = QStringLiteral("da:11:22:33:44:55");
	(void)seen(&view, QStringLiteral("00:aa:00:00:00:01"), &row);
	check(row == QStringLiteral("printer|10.9.0.10|lan0|no lease now|fixed address"),
	      "a reserved device is listed without a lease", row);

	/* Waking: the daemon here has no network up, so what is held is that it is asked, of the
	 * device chosen, and that its answer is shown. */
	{
		auto   *wake = view.findChild<QPushButton *>(QStringLiteral("wake_device"));
		auto   *rows = view.findChild<QTableWidget *>();
		QString said;

		check(wake && rows && !wake->isEnabled(), "nothing chosen, nobody to wake");
		const auto told = QObject::connect(&view, &ncfg_leases_view::reported,
		    [&said](const QString &line) { said = line; });
		if (wake && rows) {
			rows->selectRow(0);
			check(wake->isEnabled(), "  and one chosen can be");
			wake->click();
		}
		QObject::disconnect(told);
		check(said.contains(QStringLiteral("00:aa:00:00:00:01")) || said.contains(QStringLiteral("lan0")),
		      "  and what the daemon says of it is shown", said);
	}

	/* Who uses the internet: how a look reads, and a dialog that is never without a word. */
	ncfg_traffic_look look;
	look.over_ms = 2000;
	look.devices << ncfg_traffic_row { QStringLiteral("10.9.0.120"), phone, QStringLiteral("tv"), 5250000,
		25000, 12 };
	look.devices << ncfg_traffic_row { QStringLiteral("10.9.0.121"), phone, QString(), 0, 0, 1 };
	look.devices << ncfg_traffic_row();
	QLocale::setDefault(QLocale::c());
	const QList<QStringList> cells = ncfg_traffic_cells(look);
	check(cells.value(0).join(QLatin1Char('|')) == QStringLiteral("tv|10.9.0.120|21.0 Mbit/s|100 kbit/s|12"),
	      "a device's bytes are its rate, by its name", cells.value(0).join(QLatin1Char('|')));
	check(cells.value(1).value(0) == phone && cells.value(2).value(0) == QStringLiteral("this machine itself"),
	      "  a nameless one goes by its hardware address, the machine by a word");
	{
		ncfg_traffic_dialog dialog(&connection);
		auto               *note = dialog.findChild<QLabel *>(QStringLiteral("traffic_note"));
		QElapsedTimer       waited;

		waited.start();
		while (note->text() == QStringLiteral("Looking...") && waited.elapsed() < 10000) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		}
		check(!note->text().isEmpty() && note->text() != QStringLiteral("Looking..."),
		      "  and the dialog says what it saw, or why it cannot", note->text());
	}

	/* A phone with a lease, as the tab would hand it over. */
	ncfg_network_device device;
	device.interface = QStringLiteral("lan0");
	device.mac = phone;
	device.address = QStringLiteral("10.9.0.120");
	device.name = QStringLiteral("Anna's phone");
	device.leased = true;
	device.access_point = QStringLiteral("home");
	{
		ncfg_lease_dialog dialog(&connection, device);
		auto             *effect = dialog.findChild<QLabel *>(QStringLiteral("lease_effect"));

		check(!effect->text().contains(phone), "nothing bound, nothing said of a made-up address");
		dialog.findChild<QCheckBox *>(QStringLiteral("lease_blocked"))->setChecked(true);
		check(effect->text().contains(QStringLiteral("made up")) &&
		          effect->text().contains(QString::fromLatin1(ncfg_blocked_rule)),
		      "a block says what is written, and that the address is made up", effect->text());
	}
	const QString interface_before = text_of(files + QStringLiteral("interface-lan0.conf"));
	QString       said = save(&connection, device, { false, false, false });
	check(said.isEmpty() && text_of(files + QStringLiteral("interface-lan0.conf")) == interface_before,
	      "saved untouched, nothing is written", said);

	said = save(&connection, device, { true, true, true }, QStringLiteral("10.77.0.1"));
	check(!said.isEmpty() && !text_of(files + QStringLiteral("firewall.conf")).contains(phone),
	      "an address outside the network is refused, and nothing after it is written", said);

	said = save(&connection, device, { true, true, true });
	check(said.isEmpty(), "a fixed address, a block and off the wifi are saved", said);
	device = seen(&view, phone, &row);
	check(row == QStringLiteral("Anna-s-phone|10.9.0.120|lan0|no lease now|"
	                            "fixed address, off the internet, off the wifi"),
	      "  and the tab lists the three on the device", row);
	const QString firewall = text_of(files + QStringLiteral("firewall.conf"));
	check(firewall.indexOf(QString::fromLatin1(ncfg_blocked_rule)) > 0 &&
	          firewall.indexOf(QString::fromLatin1(ncfg_blocked_rule)) <
	              firewall.indexOf(QStringLiteral("\"going\"")),
	      "  the block stands before what accepts the established", firewall);
	check(text_of(files + QStringLiteral("interface-lan0.conf")).contains(QStringLiteral("\"printer\"")),
	      "  and the printer keeps its reservation");
	QList<ncfg_access_point_config> points;
	connection.access_points(&points, &error);
	check(points.value(0).acl_policy == QStringLiteral("deny") && points.value(0).stations == phone,
	      "  and the wifi's list refuses it", points.value(0).stations);

	/* The same device off at certain hours instead, and one more at all of them. */
	ncfg_firewall_settings settings;
	said = save(&connection, device, { true, true, true, true, { QStringLiteral("sun"), QStringLiteral("mon") } });
	device = seen(&view, phone, &row);
	check(said.isEmpty() && row.contains(QStringLiteral("off the internet 21:00-07:00 on mon sun,")),
	      "off at certain hours of certain days, the tab says which", said + row);
	connection.firewall(&settings, &error);
	check(ncfg_blocked_devices(settings) == QStringList { phone } &&
	          settings.forward.rules.value(0).hours == QStringLiteral("21:00-07:00") &&
	          settings.forward.rules.value(0).name == QStringLiteral("off-hours-da1122334455"),
	      "  in a rule of its own, first, and out of the other", settings.forward.rules.value(0).name);
	const QString timed_text = text_of(files + QStringLiteral("firewall.conf"));
	said = save(&connection, device, { true, true, true, true, { QStringLiteral("sun"), QStringLiteral("mon") } });
	check(said.isEmpty() && text_of(files + QStringLiteral("firewall.conf")) == timed_text,
	      "  saved untouched, it is as it was", said);
	const QString other = QStringLiteral("00:aa:00:00:00:02");
	ncfg_kept_offline at_all_hours;
	at_all_hours.blocked = true;
	check(ncfg_block_device(&settings, other, at_all_hours, &error) &&
	          ncfg_block_of(settings, other).hours.isEmpty() &&
	          ncfg_block_of(settings, phone).hours == QStringLiteral("21:00-07:00") &&
	          settings.forward.rules.size() == 3,
	      "  and another device blocked at all hours leaves it", error);

	said = save(&connection, device, { false, false, false });
	check(said.isEmpty(), "unticked, all three are taken back", said);
	(void)seen(&view, phone, &row);
	check(row.isEmpty(), "  and the tab knows the device no more", row);
	connection.firewall(&settings, &error);
	connection.access_points(&points, &error);
	check(settings.forward.rules.size() == 1 && points.value(0).acl_policy.isEmpty(),
	      "  no empty rule, which would match everybody, and no empty list");
	(void)seen(&view, QStringLiteral("00:aa:00:00:00:01"), &row);
	check(row.startsWith(QStringLiteral("printer|10.9.0.10")), "  and the printer is as it was", row);

	/* An allow list means the other way round. */
	ncfg_access_point_config allowing;
	allowing.id = QStringLiteral("home");
	allowing.acl_policy = QStringLiteral("allow");
	allowing.stations = QStringLiteral("00:aa:00:00:00:01 ") + phone;
	check(!ncfg_kept_off(allowing, phone) && ncfg_keep_off(&allowing, phone, true, &error) &&
	          allowing.stations == QStringLiteral("00:aa:00:00:00:01") && ncfg_kept_off(allowing, phone),
	      "off an allow list is taken off it", allowing.stations);
	check(!ncfg_keep_off(&allowing, QStringLiteral("00:aa:00:00:00:01"), true, &error) &&
	          allowing.acl_policy == QStringLiteral("allow"),
	      "  but not the last one on it");
	settings = ncfg_firewall_settings();
	check(ncfg_block_device(&settings, phone, at_all_hours, &error), "a block without a firewall", error);
	settings.forward.rules[0].from << QStringLiteral("lan0");
	check(!ncfg_block_device(&settings, phone, ncfg_kept_offline(), &error),
	      "  and a rule somebody has changed since is not rewritten");

	connection.close();
	daemon.kill();
	daemon.waitForFinished(2000);

	/* No firewall and one written by hand. */
	check(QFile::remove(files + QStringLiteral("firewall.conf")), "the firewall is taken away");
	QProcess again;
	const QString second = start(&again, work.path());
	if (!connection.open(second, &error)) {
		check(false, "the daemon starts again", error);
	} else {
		device = ncfg_network_device();
		device.interface = QStringLiteral("lan0");
		device.mac = phone;
		said = save(&connection, device, { false, true, false });
		connection.firewall(&settings, &error);
		check(said.isEmpty() && settings.present && ncfg_block_of(settings, phone).blocked &&
		          settings.input.policy == QStringLiteral("accept") &&
		          settings.forward.policy == QStringLiteral("accept"),
		      "with no firewall, one is written that lets all else through", said + error);
		check(put(work.path() + QStringLiteral("/etc/netcfgd.conf"),
		          qPrintable(QStringLiteral("global { control { root = \"any\" } }\n") +
		              text_of(files + QStringLiteral("firewall.conf")))) &&
		          QFile::remove(files + QStringLiteral("firewall.conf")),
		      "the firewall moves into netcfgd.conf");
	}
	connection.close();
	again.kill();
	again.waitForFinished(2000);
	QProcess third;
	if (!connection.open(start(&third, work.path()), &error)) {
		check(false, "the daemon starts a third time", error);
	} else {
		device = seen(&view, phone, &row);
		check(device.block.blocked && device.no_block.contains(QStringLiteral("by hand")),
		      "a firewall written by hand is shown and left alone", device.no_block);
	}
	connection.close();
	third.kill();
	third.waitForFinished(2000);

	fprintf(stderr, "lease_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
