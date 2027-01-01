/*
 * device_load.cpp -- the device dialog saves what it loaded, whole.
 *
 * The device dialog refused to save a block carrying `master` or
 * `bridge_vlans`, or a shaped rate finer than a kbit -- and it refused a port
 * whose bridge listed it in `members`, because the compiler turns that list
 * into `master` on the port, so a cable in a bridge could not have its MTU
 * changed from the window at all. And it never read a radio's `wds`, so a
 * save dropped four-address mode without saying anything (10.613).
 *
 * So this writes each of those by hand, opens the dialog on it, presses Save,
 * and reads the result back through the daemon -- which goes through the
 * compiler, so a block the dialog wrote and netcfgd refused fails here.
 *
 * A real daemon, as `interface_load` starts one: the configuration has to come
 * from somewhere, and the socket round trip is what is under test.
 *
 * HOW IT STOPS: one daemon per case, each killed at the end of its case; the
 * wait for its socket is bounded at ten seconds.
 */

#include "../src/device_dialog.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QCheckBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QComboBox>
#include <QLineEdit>
#include <QMetaObject>
#include <QProcess>
#include <QRegularExpression>
#include <QSpinBox>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

static int failures;

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;
	fprintf(stderr, "device_load: %-56s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "               expected: %s\n", qPrintable(want));
		fprintf(stderr, "               actual:   %s\n", qPrintable(got));
		failures++;
	}
}

/* Start a daemon over `body` and the drop-ins in `owned` -- name to text, each
 * under `conf.d/` -- and hand back its socket. A device the dialog edits lives
 * in its own `device-<name>` drop-in, which is the file its save replaces. */
/* One entry of the document as netcfgd compiles the configuration -- `ncfg
 * show` over the same directory the daemon reads -- by its `name` or `id`.
 * Compared before and after a save (10.631): the reader cannot report a key
 * it drops, and the compiler sees every one. */
static QString compiled(const QString &work, const char *section, const QString &name)
{
	QProcess show;
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), work + QStringLiteral("/etc"));
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), work + QStringLiteral("/run"));
	show.setProcessEnvironment(environment);
	/* `ncfg`, the link beside the daemon: one binary, told which it is by
	 * the name it is run as. */
	show.start(QStringLiteral(NETCFGD_BINARY).section(QLatin1Char('/'), 0, -2) +
	        QStringLiteral("/ncfg"),
	    { QStringLiteral("show") });
	if (!show.waitForFinished(20000)) {
		show.kill();
		show.waitForFinished(2000);
		return QStringLiteral("<ncfg show did not finish>");
	}
	const QJsonArray entries = QJsonDocument::fromJson(show.readAllStandardOutput())
	                               .object()
	                               .value(QString::fromLatin1(section))
	                               .toArray();
	for (const QJsonValue &entry : entries) {
		const QJsonObject object = entry.toObject();
		if (object.value(QStringLiteral("name")).toString() == name ||
		    object.value(QStringLiteral("id")).toString() == name) {
			return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
		}
	}
	return QStringLiteral("<no %1 %2>").arg(QString::fromLatin1(section), name);
}

static QString start(QProcess *daemon, const QString &work, const QString &body,
    const QList<QPair<QString, QString>> &owned)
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
	for (const auto &one : owned) {
		QFile file(etc + QStringLiteral("/conf.d/%1.conf").arg(one.first));
		if (!file.open(QIODevice::WriteOnly)) {
			return QString();
		}
		file.write(one.second.toUtf8());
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

static QString read_file(const QString &path)
{
	QFile file(path);
	return file.open(QIODevice::ReadOnly) ? QString::fromUtf8(file.readAll())
	                                      : QStringLiteral("<no file>");
}

/* Open the dialog on `name`, press Save, and say what the note said: empty
 * where the save went through, which is what `outcome` then reports. */
static QString save(ncfg_connection *connection, const QString &name, const QString &work)
{
	ncfg_device_dialog dialog(connection, name);
	const QString before = compiled(work, "devices", name);
	if (!before.startsWith(QLatin1Char('{'))) {
		/* Not found: comparing two absences would pass for anything. */
		return before;
	}
	QMetaObject::invokeMethod(&dialog, "submit");
	if (!dialog.outcome().isEmpty()) {
		/* Saved, and compiled to the device it was (10.631). */
		const QString after = compiled(work, "devices", name);
		if (after != before) {
			return QStringLiteral("saved, and changed:\n%1\n%2").arg(before, after);
		}
		return QStringLiteral("saved");
	}
	auto *note = dialog.findChild<QLabel *>(QStringLiteral("device_note"));
	return note ? note->text() : QStringLiteral("<no note>");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "device_load: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	QTemporaryDir work;
	QProcess daemon;
	QList<QPair<QString, QString>> owned;
	owned << qMakePair(QStringLiteral("device-eth0"),
	    QStringLiteral("device eth0 { mtu = 1500 }\n"));
	owned << qMakePair(QStringLiteral("device-eth1"),
	    QStringLiteral("device eth1 {\n\tmaster = \"br0\"\n\tisolated = true\n"
	                   "\tvlans = [\"10 pvid untagged\", \"20-22\"]\n}\n"));
	owned << qMakePair(QStringLiteral("device-wlan0"),
	    QStringLiteral("device wlan0 {\n\twifi {\n\t\twds = true\n\t\tbackend = \"iwd\"\n\t}\n}\n"));
	/* A bridge's spanning-tree timing, which a Save deleted until the reader
	 * read it (2026-11-21), and an IPsec tunnel's device, which the dialog
	 * refused until it had the block's four fields (10.903). */
	owned << qMakePair(QStringLiteral("device-br1"),
	    QStringLiteral("device br1 {\n\tbridge {\n\t\tstp = true\n\t\tforward_delay = 4\n"
	                   "\t\thello_time = 2\n\t\tmax_age = 20\n\t\tageing_time = 300\n"
	                   "\t\tpriority = 4096\n\t}\n}\n"));
	owned << qMakePair(QStringLiteral("device-ipsec1"),
	    QStringLiteral("device ipsec1 { xfrm { if_id = 9; connection = \"home\"; "
	                   "child = \"all\" } }\n"));
	owned << qMakePair(QStringLiteral("device-ipsec2"),
	    QStringLiteral("device ipsec2 { xfrm { if_id = 12 } }\n"));
	/* `report_writer` hands the device's reports to an account, which only
	 * uid 0 may write: this test's caller is not, so the save is refused by
	 * the daemon naming it -- which a form that dropped it could not be. */
	owned << qMakePair(QStringLiteral("device-ipsec3"),
	    QStringLiteral("device ipsec3 { xfrm { if_id = 13; report_writer = \"ipsec\" } }\n"));
	/* A radio by its phy, and a mesh point on one: kinds the dialog could
	 * not choose until 10.1011's window pass. */
	owned << qMakePair(QStringLiteral("device-wlan7"),
	    QStringLiteral("device wlan7 { radio { phy = \"phy3\" } }\n"));
	owned << qMakePair(QStringLiteral("device-mesh7"),
	    QStringLiteral("device mesh7 { mesh_point { parent = \"wlan7\" } }\n"));
	/* An htb tree (10.1008), every class key written somewhere. */
	owned << qMakePair(QStringLiteral("device-dum1"),
	    QStringLiteral("device dum1 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"htb\"\n"
	                   "\t\tbandwidth = \"100mbit\"\n\t\tdefault = \"bulk\"\n"
	                   "\t\tclass \"web\" { rate = \"40mbit\"; priority = 1 }\n"
	                   "\t\tclass \"bulk\" { rate = \"10mbit\"; ceil = \"50mbit\"; queue = \"fq\" }\n"
	                   "\t\tclass \"video\" { rate = \"1234567bit\"; parent = \"web\" }\n"
	                   "\t}\n}\n"));
	owned << qMakePair(QStringLiteral("device-dum0"),
	    QStringLiteral("device dum0 {\n\tkind = \"dummy\"\n"
	                   "\tqdisc { kind = \"cake\"; bandwidth = \"1234567bit\" }\n}\n"));
	/* Keys held outside the file store: a reader that kept only the name
	 * would write them back as files (10.628's shape, 10.632). */
	owned << qMakePair(QStringLiteral("device-wg0"),
	    QStringLiteral("device wg0 {\n\twireguard {\n"
	                   "\t\tprivate_key = \"@secret:keyring:wg0\"\n\t\tlisten_port = 51820\n"
	                   "\t\tfwmark = 51820\n"
	                   "\t\tpeer \"office\" {\n"
	                   "\t\t\tpublic_key = \"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\"\n"
	                   "\t\t\tpreshared_key = \"@secret:pass:wg0-office\"\n"
	                   "\t\t\tendpoint = \"vpn.example.com:51820\"\n"
	                   "\t\t\tallowed_ips = [\"10.9.0.0/24\", \"192.168.50.0/24\"]\n"
	                   "\t\t\tkeepalive = 25\n\t\t}\n\t}\n}\n"));
	/* A modem whose context's nameservers replace its lease's (10.1103),
	 * which the reader did not read, so a save put the dead lease's back; one
	 * that follows the default, which a save must leave following it; and a
	 * radio on netcfgd's own station beside one on the default backend. */
	owned << qMakePair(QStringLiteral("device-wwan0"),
	    QStringLiteral("device wwan0 {\n\tmodem {\n\t\tapn = \"im.cxn\"\n"
	                   "\t\troaming = false\n"
	                   "\t\tresolvers = \"context\"\n\t}\n}\n"));
	owned << qMakePair(QStringLiteral("device-wwan1"),
	    QStringLiteral("device wwan1 {\n\tmodem {\n\t\tapn = \"im.cxn\"\n\t}\n}\n"));
	owned << qMakePair(QStringLiteral("device-wlan3"),
	    QStringLiteral("device wlan3 {\n\twifi {\n\t\tbackend = \"netcfgd\"\n\t}\n}\n"));
	owned << qMakePair(QStringLiteral("device-wlan4"),
	    QStringLiteral("device wlan4 {\n\twifi {\n\t\tpowersave = \"off\"\n\t}\n}\n"));
	/* `eth0` joins by the bridge's list, `eth1` by its own `master`; the radio
	 * is in four-address mode; the dummy is shaped at a rate that is not a
	 * whole kbit. */
	const QString socket = start(&daemon, work.path(),
	    QStringLiteral("global { control { root = \"any\" } }\n"
	                   "device br0 { bridge { members = [\"eth0\"]; vlan_filtering = true } }\n"),
	    owned);
	if (socket.isEmpty()) {
		fprintf(stderr, "device_load: the daemon never started\n");
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}
	ncfg_connection connection;
	QString error;
	if (!connection.open(socket, &error)) {
		fprintf(stderr, "device_load: cannot reach the daemon: %s\n", qPrintable(error));
		daemon.kill();
		daemon.waitForFinished(2000);
		return 1;
	}
	const QString conf_d = work.path() + QStringLiteral("/etc/conf.d/");

	/* A port by its own `master`, with VLANs: loaded into the fields, saved,
	 * and read back with the range still a range. */
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("eth1"));
		auto *joins = dialog.findChild<QComboBox *>(QStringLiteral("device_master"));
		auto *table = dialog.findChild<QTableWidget *>(QStringLiteral("device_vlans"));
		check(joins ? joins->currentText() : QStringLiteral("<missing>"), QStringLiteral("br0"),
		    "a port's master loads");
		check(table ? QString::number(table->rowCount()) : QStringLiteral("<missing>"),
		    QStringLiteral("2"), "and its vlans as two rows, the range kept whole");
		auto *kept_apart = dialog.findChild<QCheckBox *>(QStringLiteral("device_isolated"));
		check(kept_apart && kept_apart->isChecked() ? QStringLiteral("isolated")
		                                            : QStringLiteral("not"),
		    QStringLiteral("isolated"), "and that it is isolated (10.912)");
	}
	/* A bridge's members are ticked from the links there are: `lo` is always
	 * one, and offered unticked. */
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("br0"));
		auto *lo = dialog.findChild<QCheckBox *>(QStringLiteral("device_members_lo"));
		check(lo && !lo->isChecked() ? QStringLiteral("offered") : QStringLiteral("<no box>"),
		    QStringLiteral("offered"), "a bridge's members are ticked from the links there are");
	}
	check(save(&connection, QStringLiteral("eth1"), work.path()), QStringLiteral("saved"),
	    "a port with vlans can be saved");
	const QString port = read_file(conf_d + QStringLiteral("device-eth1.conf"));
	check(port.startsWith(QStringLiteral("# Written by netcfgd's gui")) &&
	        port.contains(QStringLiteral("\tmaster = \"br0\"\n")) &&
	        port.contains(QStringLiteral("\tisolated = true\n")) &&
	        port.contains(QStringLiteral("\tvlans = [\"10 pvid untagged\", \"20-22\"]\n"))
	        ? QStringLiteral("written")
	        : port,
	    QStringLiteral("written"), "  written by the dialog, master and vlans");
	ncfg_device_config eth1;
	check(connection.device_config(QStringLiteral("eth1"), &eth1, &error) &&
	        eth1.master == QStringLiteral("br0") && eth1.isolated && eth1.vlans.size() == 2 &&
	        eth1.vlans[0].vids == QStringLiteral("10") && eth1.vlans[0].pvid &&
	        eth1.vlans[0].untagged && eth1.vlans[1].vids == QStringLiteral("20-22")
	        ? QStringLiteral("kept")
	        : QStringLiteral("%1 %2 %3").arg(error, eth1.master).arg(eth1.vlans.size()),
	    QStringLiteral("kept"), "  and netcfgd compiles it back the same");

	/* **A port its bridge lists.** It reads back with a `master` nobody wrote
	 * in its block, and the dialog refused it for that until 10.613. */
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("eth0"));
		auto *joins = dialog.findChild<QComboBox *>(QStringLiteral("device_master"));
		check(joins && joins->currentText() == QStringLiteral("br0") && joins->lineEdit()->isReadOnly()
		        ? QStringLiteral("shown")
		        : QStringLiteral("<%1>").arg(joins ? joins->currentText() : QString()),
		    QStringLiteral("shown"), "a member by the bridge's list shows it, read-only");
	}
	check(save(&connection, QStringLiteral("eth0"), work.path()), QStringLiteral("saved"),
	    "and can be saved");
	const QString member = read_file(conf_d + QStringLiteral("device-eth0.conf"));
	check(member.contains(QStringLiteral("mtu = 1500")) &&
	        !member.contains(QStringLiteral("master"))
	        ? QStringLiteral("written")
	        : member,
	    QStringLiteral("written"), "  without restating the membership");

	check(save(&connection, QStringLiteral("br1"), work.path()), QStringLiteral("saved"),
	    "a bridge saves with its spanning-tree timing unchanged");
	check(save(&connection, QStringLiteral("ipsec1"), work.path()), QStringLiteral("saved"),
	    "an IPsec tunnel's device saves with its id, connection and child");
	check(save(&connection, QStringLiteral("ipsec2"), work.path()), QStringLiteral("saved"),
	    "  and one with only its id saves without the others pinned");
	{
		const QString said = save(&connection, QStringLiteral("ipsec3"), work.path());
		check(said.contains(QStringLiteral("report_writer")) ? QStringLiteral("kept") : said,
		    QStringLiteral("kept"), "  and its updown's account is written back, not dropped");
	}
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("ipsec1"));
		auto *id = dialog.findChild<QSpinBox *>(QStringLiteral("device_xfrm_if_id"));
		auto *child = dialog.findChild<QLineEdit *>(QStringLiteral("device_xfrm_child"));
		check(id && child ? QStringLiteral("%1 %2").arg(id->value()).arg(child->text())
		                  : QStringLiteral("<missing>"),
		    QStringLiteral("9 all"), "  the form shows the id and the child it opened on");
		id->setValue(0);
		QMetaObject::invokeMethod(&dialog, "submit");
		check(dialog.outcome().isEmpty() ? QStringLiteral("refused") : dialog.outcome(),
		    QStringLiteral("refused"), "  and refuses an id of 0, which the kernel would");
	}

	/* Four-address mode, which a save used to drop. */
	check(save(&connection, QStringLiteral("wlan0"), work.path()), QStringLiteral("saved"),
	    "a radio in four-address mode can be saved");
	ncfg_device_config wlan0;
	check(connection.device_config(QStringLiteral("wlan0"), &wlan0, &error) && wlan0.wds
	        ? QStringLiteral("kept")
	        : QStringLiteral("dropped %1").arg(error),
	    QStringLiteral("kept"), "  and keeps it");

	/* `iwd` is no longer offered (10.961), and a radio written with it is not
	 * made something else by saving an unrelated change. */
	check(wlan0.wifi_backend, QStringLiteral("iwd"), "  and the backend it was written with");

	/* A rate finer than a kbit, saved for an unrelated change: exact. */
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("dum0"));
		auto *out = dialog.findChild<QSpinBox *>(QStringLiteral("device_bandwidth"));
		check(out ? QString::number(out->value()) : QStringLiteral("<missing>"),
		    QStringLiteral("1235"), "a rate in bits shows as the nearest kbit");
	}
	check(save(&connection, QStringLiteral("dum0"), work.path()), QStringLiteral("saved"),
	    "a rate finer than a kbit can be saved");
	ncfg_device_config dum0;
	check(connection.device_config(QStringLiteral("dum0"), &dum0, &error)
	        ? QString::number(dum0.bandwidth_bits)
	        : error,
	    QStringLiteral("1234567"), "  and comes back exact rather than rounded");

	/* An htb tree: its classes in the table and its default, saved for no
	 * change and compiled to the device it was (10.1008). */
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("dum1"));
		auto *classes = dialog.findChild<QTableWidget *>(QStringLiteral("device_qdisc_classes"));
		auto *fallback = dialog.findChild<QComboBox *>(QStringLiteral("device_qdisc_default"));
		check(classes ? QString::number(classes->rowCount()) : QStringLiteral("<missing>"),
		    QStringLiteral("3"), "an htb tree's classes load, one row each");
		check(fallback ? fallback->currentText() : QStringLiteral("<missing>"), QStringLiteral("bulk"),
		    "  and its default");
		/* Chosen from the table's classes (the holder, 2026-12-13). */
		check(fallback && fallback->findText(QStringLiteral("bulk")) > 0 ? QStringLiteral("offered")
		                                                               : QStringLiteral("not offered"),
		    QStringLiteral("offered"), "  which is offered from the table's classes");
	}
	check(save(&connection, QStringLiteral("dum1"), work.path()), QStringLiteral("saved"),
	    "  and it saves as the tree it was, a rate finer than a kbit included");

	/* A radio and a mesh point, loaded into their fields and saved as they
	 * were. */
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("wlan7"));
		auto *field = dialog.findChild<QLineEdit *>(QStringLiteral("device_phy"));
		check(field ? field->text() : QStringLiteral("<missing>"), QStringLiteral("phy3"),
		    "a radio's phy loads");
	}
	check(save(&connection, QStringLiteral("wlan7"), work.path()), QStringLiteral("saved"),
	    "  and it saves as the radio it was");
	check(save(&connection, QStringLiteral("mesh7"), work.path()), QStringLiteral("saved"),
	    "a mesh point saves as it was");

	/* The modem's nameservers: loaded as the three-way choice, saved as they
	 * were, and an untouched save of one that follows the default writes
	 * nothing new into its file. */
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("wwan0"));
		auto *choice = dialog.findChild<QComboBox *>(QStringLiteral("device_modem_resolvers"));
		check(choice ? choice->currentData().toString() : QStringLiteral("<missing>"),
		    QStringLiteral("context"), "a modem's context resolvers load as chosen");
		check(choice ? QString::number(choice->count()) : QStringLiteral("<missing>"),
		    QStringLiteral("3"), "  out of Default, the lease's and the context's");
	}
	check(save(&connection, QStringLiteral("wwan0"), work.path()), QStringLiteral("saved"),
	    "  and it saves as the modem it was");
	check(read_file(work.path() + QStringLiteral("/etc/conf.d/device-wwan0.conf"))
	              .contains(QStringLiteral("resolvers = \"context\""))
	          ? QStringLiteral("kept")
	          : QStringLiteral("dropped"),
	    QStringLiteral("kept"), "  with `resolvers` in its file");
	check(read_file(work.path() + QStringLiteral("/etc/conf.d/device-wwan0.conf"))
	              .contains(QStringLiteral("roaming = false"))
	          ? QStringLiteral("kept")
	          : QStringLiteral("dropped"),
	    QStringLiteral("kept"), "  and kept from roaming, which a save must not undo");
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("wwan1"));
		auto *choice = dialog.findChild<QComboBox *>(QStringLiteral("device_modem_resolvers"));
		check(choice ? QString::number(choice->currentIndex()) : QStringLiteral("<missing>"),
		    QStringLiteral("0"), "a modem that does not say follows the default");
	}
	check(save(&connection, QStringLiteral("wwan1"), work.path()), QStringLiteral("saved"),
	    "  and saves as it was");
	check(read_file(work.path() + QStringLiteral("/etc/conf.d/device-wwan1.conf"))
	              .contains(QRegularExpression(QStringLiteral("resolvers|roaming")))
	          ? QStringLiteral("pinned")
	          : QStringLiteral("following"),
	    QStringLiteral("following"), "  writing neither `resolvers` nor `roaming`, so it still follows");
	check(save(&connection, QStringLiteral("wlan3"), work.path()), QStringLiteral("saved"),
	    "a radio on netcfgd's own station saves as it was");
	{
		ncfg_device_dialog dialog(&connection, QStringLiteral("wlan3"));
		auto *said = dialog.findChild<QLabel *>(QStringLiteral("device_wifi_backend_note"));
		check(said && said->text().contains(QStringLiteral("EAP-PWD")) &&
		          said->text().contains(QStringLiteral("no CA"))
		          ? QStringLiteral("said")
		          : QStringLiteral("<not said>"),
		    QStringLiteral("said"), "  and its dialog says what the station leaves out");
	}
	check(save(&connection, QStringLiteral("wlan4"), work.path()), QStringLiteral("saved"),
	    "a radio on the default backend saves as it was");
	check(read_file(work.path() + QStringLiteral("/etc/conf.d/device-wlan4.conf"))
	              .contains(QStringLiteral("backend"))
	          ? QStringLiteral("pinned")
	          : QStringLiteral("following"),
	    QStringLiteral("following"), "  writing no `backend`, so it follows netcfgd's choice");

	/* A WireGuard device whose keys the keyring and `pass` hold. */
	check(save(&connection, QStringLiteral("wg0"), work.path()), QStringLiteral("saved"),
	    "a WireGuard device with keys outside the file store saves unchanged");

	daemon.kill();
	daemon.waitForFinished(2000);

	fprintf(stderr, "device_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
