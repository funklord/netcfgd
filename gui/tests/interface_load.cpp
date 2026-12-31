/*
 * interface_load.cpp -- a dialog that saves must first load.
 *
 * The interface dialog read nothing about the interface it was opened on. Every
 * field sat at its constructed default -- DHCP, no address, no gateway,
 * preference and MTU unset, forwarding and NAT off -- and `submit()` writes the
 * composed block with `replace = true`. So opening a configured interface and
 * pressing Save replaced its drop-in with that empty form: measured, a static
 * address, a default route, a preference, forwarding, NAT and a link probe all
 * gone, with the note reporting that netcfgd had re-read its configuration.
 *
 * Two properties, and the second is the one that cannot be got by loading
 * harder. An `interface` block carries keys this form has no field for --
 * `dns`, `hooks`, `dot1x` and others -- so a dialog that loaded the six it
 * knows and saved the whole block would still delete the rest. It refuses
 * instead, and names them.
 *
 * A real daemon, because the configuration has to come from somewhere and the
 * socket round trip is the thing that was missing.
 */

#include "../src/interface_dialog.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QProcess>
#include <QRegularExpression>
#include <QListWidget>
#include <QSpinBox>
#include <QTableWidget>
#include <QMetaObject>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

static int failures;

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;
	fprintf(stderr, "interface_load: %-48s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "                  expected: %s\n", qPrintable(want));
		fprintf(stderr, "                  actual:   %s\n", qPrintable(got));
		failures++;
	}
}

template <typename T> static T *widget(const QWidget *view, const char *name)
{
	const auto found = view->findChildren<T *>(QString::fromLatin1(name));
	return found.isEmpty() ? nullptr : found.first();
}

static QString text_of(const QWidget *view, const char *name)
{
	auto *edit = widget<QLineEdit>(view, name);
	return edit ? edit->text() : QStringLiteral("<missing>");
}

/* Start a daemon over `body`, and hand back its socket. `drop_in`, where
 * given, is `conf.d/interface-eth0.conf`: the file the interface dialog owns
 * and replaces, which is where an interface it edits lives -- one declared in
 * `netcfgd.conf` instead is a duplicate its save cannot write (10.608). */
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
    const QString &drop_in = QString())
{
	const QString etc = work + QStringLiteral("/etc");
	const QString run = work + QStringLiteral("/run");
	const QString wpa = work + QStringLiteral("/wpa");
	QDir().mkpath(etc);
	QDir().mkpath(run);
	QDir().mkpath(wpa);

	QFile conf(etc + QStringLiteral("/netcfgd.conf"));
	if (!conf.open(QIODevice::WriteOnly)) {
		return QString();
	}
	conf.write(body.toUtf8());
	conf.close();
	if (!drop_in.isEmpty()) {
		QDir().mkpath(etc + QStringLiteral("/conf.d"));
		QFile owned(etc + QStringLiteral("/conf.d/interface-eth0.conf"));
		if (!owned.open(QIODevice::WriteOnly)) {
			return QString();
		}
		owned.write(drop_in.toUtf8());
		owned.close();
	}

	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	// **And the control directory, which is a third path (0224).** Setting the
	// config and run directories reads as complete isolation and is not:
	// wpa_supplicant's control directory defaults to the host's
	// /run/wpa_supplicant, so a daemon started here swept the running machine's
	// reply sockets on startup and left two of its own behind on the way out.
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

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "interface_load: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	/* Everything the form has a field for, and nothing it does not: this half
	 * has to load and be saveable. */
	{
		QTemporaryDir work;
		QProcess daemon;
		/* `admin` open, so the save is a save: with it at `root` the dialog
		 * was refused for permission, and "saveable" could only mean "not
		 * refused for an unmodelled key" (10.608). */
		const QString socket = start(&daemon, work.path(),
		    QStringLiteral("global { control { root = \"any\" } }\n"
		                   "device eth0 { kind = \"physical\" }\n"
		                   "block_list \"ads\" { domain = [\"ads.example\"] }\n"
		                   "block_list \"malware\" { domain = [\"bad.example\"] }\n"),
		    QStringLiteral("interface eth0 {\n"
		                   "\tconfig = [\"dhcp\", \"192.0.2.10/24\"]\n"
		                   "\troutes = [\"default via 192.0.2.1\", "
		                   "\"10.9.0.0/24 via 192.0.2.9\"]\n"
		                   "\tdns { mode = \"write_resolv_conf\" ; "
		                   "servers = [\"192.0.2.53\"] }\n"
		                   "\ton_drift = \"report\"\n"
		                   "\tpreference = 50\n"
		                   "\tforwarding = true\n"
		                   "\tnat = true\n"
		                   /* 10.1007: kept as the kernel prints it. */
		                   "\tnat_address = \"2001:DB8::9\"\n"
		                   /* 0334, which a Save that did not read it would drop. */
		                   "\tclamp_mss = true\n"
		                   "\tdhcp_server { range = \"192.0.2.50-192.0.2.60\"; lease = 3600; "
		                   "dns = [\"192.0.2.53\"]; dns_forward = true; dns_intercept = true; "
		                   /* 0305: the lists it applies, two so the order
		                    * written is the order saved. */
		                   "block = [\"malware\", \"ads\"]; "
		                   /* The standard options (0303), each of which Save
		                    * must write back. */
		                   "gateway = \"192.0.2.254\"; domain = \"home.lan\"; "
		                   "ntp = [\"192.0.2.1\", \"192.0.2.2\"]; boot_file = \"pxelinux.0\"; "
		                   "boot_server = \"192.0.2.5\"; tftp_server = \"tftp.home.lan\"; "
		                   "wpad = \"http://wpad.home.lan/wpad.dat\"; "
		                   "option \"voip\" { code = 150; ip = [\"192.0.2.9\", \"192.0.2.10\"] }; "
		                   "option \"motd\" { code = 224; text = \"hello world\" }; "
		                   "option \"mtu\" { code = 225; u16 = 5 }; "
		                   "option \"flag\" { code = 227; bool = false }; "
		                   "option \"raw\" { code = 228; hex = \"01:a2\" }; "
		                   "host \"tv\" { mac = \"AA:BB:CC:DD:EE:01\"; "
		                   "address = \"192.0.2.20\" } }\n"
		                   /* To the reservation by name (10.618), which Save must
		                    * write back as the name, not as 192.0.2.20. */
		                   "\tport_forward \"web\" { protocol = \"tcp\"; port = 443; "
		                   "to = \"tv\"; to_port = 8443; hairpin = false; "
		                   /* 0336: written with host bits, kept as the network. */
		                   "from = \"203.0.113.9/24\" }\n"
		                   /* 10.1006: a range, and one to this host. */
		                   "\tport_forward \"games\" { protocol = \"udp\"; port = \"27000-27015\"; "
		                   "to = \"tv\" }\n"
		                   "\tport_forward \"proxy\" { protocol = \"tcp\"; port = 80; "
		                   "to = \"@self\"; to_port = 3128 }\n"
		                   "\tipv6_token = \"::5\"\n"
		                   "\tguard = \"nfs root\"\n"
		                   "\tadvertise { backend = \"radvd\"; prefixes = [\"@pd:wan0/1\"]; "
		                   "managed = true; lifetime = 1800 }\n"
		                   "\tdot1x { eap = \"peap\"; identity = \"me@example\"; "
		                   "password = \"@secret:wired\"; ca_cert = \"/etc/ssl/ca.pem\" }\n"
		                   "}\n"));
		if (socket.isEmpty()) {
			fprintf(stderr, "interface_load: the daemon never bound its socket\n");
			daemon.kill();
			daemon.waitForFinished(2000);
			return 1;
		}

		ncfg_connection connection;
		QString error;
		if (!connection.open(socket, &error)) {
			fprintf(stderr, "interface_load: cannot reach the daemon: %s\n",
			    qPrintable(error));
			daemon.kill();
			daemon.waitForFinished(2000);
			return 1;
		}

		ncfg_interface_dialog dialog(&connection, QStringLiteral("eth0"));
		/* **The addressing list, in the document's order.** One combo used to
		 * stand for the whole list, so a composition it did not name -- two
		 * sources, a lease beside a fixed address -- was reported as
		 * unrepresentable and the interface could not be edited at all. */
		auto *sources = widget<QListWidget>(&dialog, "iface_sources");
		check(QString::number(sources ? sources->count() : -1), QStringLiteral("2"),
		    "both addressing sources are loaded");
		/* The block lists there are, ticked; the save below writes them in
		 * the order the document had, not the boxes'. */
		{
			auto *ads = widget<QCheckBox>(&dialog, "iface_dhcp_block_ads");
			auto *malware = widget<QCheckBox>(&dialog, "iface_dhcp_block_malware");
			check(ads && malware && ads->isChecked() && malware->isChecked()
			          ? QStringLiteral("ticked") : QStringLiteral("<not ticked>"),
			    QStringLiteral("ticked"), "the DHCP server's block lists are ticked, not typed");
		}
		/* 802.1X: phase 2 offered from the inner methods, the certificate a
		 * drop-down of stored credentials still holding the path written. */
		{
			auto *inner = widget<QComboBox>(&dialog, "iface_dot1x_phase2");
			auto *ca = widget<QComboBox>(&dialog, "iface_dot1x_ca_cert");
			check(inner && ca && inner->findText(QStringLiteral("auth=MSCHAPV2")) >= 0
			          ? ca->currentText() : QStringLiteral("<not offered>"),
			    QStringLiteral("/etc/ssl/ca.pem"), "802.1X's phase 2 and certificate are offered");
		}
		if (sources && sources->count() == 2) {
			check(sources->item(0)->data(Qt::UserRole).toString(),
			    QStringLiteral("dhcp"), "the first source is the lease");
			check(sources->item(1)->data(Qt::UserRole).toString(),
			    QStringLiteral("static"), "the second is the fixed address");
			check(sources->item(1)->data(Qt::UserRole + 1).toString(),
			    QStringLiteral("192.0.2.10/24"), "with the address beside it");
		}
		auto *routes = widget<QTableWidget>(&dialog, "iface_routes");
		check(QString::number(routes ? routes->rowCount() : -1), QStringLiteral("2"),
		    "both routes are loaded");
		if (routes && routes->rowCount() == 2) {
			/* **In the document's order, which is canonical and not the
			 * order the file was written in**: the compiler sorts routes, so
			 * `10.9.0.0/24` comes before `default`. Asserted as a set for
			 * that reason -- a test that pinned the file's order would be
			 * pinning something netcfgd does not promise. */
			QStringList destinations;
			for (int row = 0; row < routes->rowCount(); row++) {
				destinations << (routes->item(row, 0) ? routes->item(row, 0)->text()
				                                      : QString());
			}
			destinations.sort();
			check(destinations.join(QLatin1Char(' ')),
			    QStringLiteral("10.9.0.0/24 default"),
			    "the default route and the one to another subnet are both there");
		}
		auto *mode = widget<QComboBox>(&dialog, "iface_dns_mode");
		check(mode ? mode->currentData().toString() : QStringLiteral("<missing>"),
		    QStringLiteral("write_resolv_conf"), "the interface's dns mode is loaded");
		check(text_of(&dialog, "iface_dns_servers"), QStringLiteral("192.0.2.53"),
		    "and its nameservers");
		auto *drift = widget<QComboBox>(&dialog, "iface_on_drift");
		check(drift ? drift->currentData().toString() : QStringLiteral("<missing>"),
		    QStringLiteral("report"), "and what it does when the machine drifts");
		auto *preference = widget<QSpinBox>(&dialog, "iface_preference");
		check(QString::number(preference ? preference->value() : -1),
		    QStringLiteral("50"), "the preference is loaded");
		auto *forwarding = widget<QCheckBox>(&dialog, "iface_forwarding");
		check(forwarding && forwarding->isChecked() ? QStringLiteral("yes")
		                                           : QStringLiteral("no"),
		    QStringLiteral("yes"), "forwarding is loaded");
		/* A DHCP server, a field since 10.608 rather than a refusal. */
		auto *serving = widget<QCheckBox>(&dialog, "iface_dhcp_server");
		auto *lease = widget<QSpinBox>(&dialog, "iface_dhcp_lease");
		check(serving && serving->isChecked() ? QStringLiteral("yes") : QStringLiteral("no"),
		    QStringLiteral("yes"), "a DHCP server is loaded");
		check(text_of(&dialog, "iface_dhcp_range"), QStringLiteral("192.0.2.50-192.0.2.60"),
		    "  with its range");
		check(QString::number(lease ? lease->value() : -1), QStringLiteral("3600"),
		    "  its lease");
		check(text_of(&dialog, "iface_dhcp_dns"), QStringLiteral("192.0.2.53"),
		    "  and the DNS server it offers");

		/* **And it can be saved**, which is the half that was broken for
		 * every interface netcfgd writes itself. The refusal used to fire on
		 * any key that was *present*, and a compiled interface carries
		 * `hooks: []` and a `dns` scope whether anybody wrote them or not --
		 * so `ncfg wifi activate`'s own block could not be edited at all. An
		 * empty list is not content. */
		const QString before = compiled(work.path(), "interfaces", QStringLiteral("eth0"));
		/* Found, or the comparison below compares two absences. */
		check(before.startsWith(QLatin1Char('{')) ? QStringLiteral("found") : before,
		    QStringLiteral("found"), "ncfg show compiles the interface");
		QMetaObject::invokeMethod(&dialog, "submit");
		check(compiled(work.path(), "interfaces", QStringLiteral("eth0")), before,
		    "and netcfgd compiles the interface it had, every key");
		auto *note = widget<QLabel>(&dialog, "iface_note");
		const QString said = note ? note->text() : QString();
		check(said.contains(QStringLiteral("would delete")) ? said
		                                                    : QStringLiteral("accepted"),
		    QStringLiteral("accepted"),
		    "and a block whose every key has a field is saveable");
		/* Read back through the daemon, so a DHCP server the dialog wrote and
		 * the compiler refused fails here rather than passing on a note. */
		ncfg_interface_config saved;
		check(connection.interface_config(QStringLiteral("eth0"), &saved, &error) &&
		        saved.dhcp_server && saved.dhcp_range == QStringLiteral("192.0.2.50-192.0.2.60") &&
		        saved.dhcp_lease == 3600 && saved.dhcp_dns == QStringLiteral("192.0.2.53")
		        ? QStringLiteral("kept")
		        : QStringLiteral("%1 %2 %3 %4").arg(error, saved.dhcp_range)
		              .arg(saved.dhcp_lease).arg(saved.dhcp_dns),
		    QStringLiteral("kept"), "  and the DHCP server survives the save");
		/* **Through the dialog's own file**, or the reread above would pass on
		 * the hand-written one it replaces -- which already says all three, so
		 * the header the dialog writes is what proves the save happened. */
		QFile written(work.path() + QStringLiteral("/etc/conf.d/interface-eth0.conf"));
		const QString wrote = written.open(QIODevice::ReadOnly)
		    ? QString::fromUtf8(written.readAll())
		    : QStringLiteral("<no file>");
		check(wrote.startsWith(QStringLiteral("# Written by netcfgd's gui")) &&
		        wrote.contains(QStringLiteral("\tdhcp_server {")) &&
		        wrote.contains(QStringLiteral("range = \"192.0.2.50-192.0.2.60\"")) &&
		        wrote.contains(QStringLiteral("lease = 3600")) &&
		        wrote.contains(QStringLiteral("dns = [\"192.0.2.53\"]")) &&
		        /* 0301: the LAN's forwarder, written back with the rest. */
		        wrote.contains(QStringLiteral("dns_forward = true")) &&
		        wrote.contains(QStringLiteral("dns_intercept = true")) &&
		        wrote.contains(QStringLiteral("block = [\"malware\", \"ads\"]"))
		        ? QStringLiteral("written")
		        : wrote,
		    QStringLiteral("written"), "  written by the dialog, all three of its fields");
		/* 10.612: the reservation, the forward, the token and the guard, which
		 * the dialog refused to save over until it had fields for them. */
		check(wrote.contains(QStringLiteral("host \"tv\" { mac = \"AA:BB:CC:DD:EE:01\"; "
		                                    "address = \"192.0.2.20\" }")) &&
		        wrote.contains(QStringLiteral("port_forward \"web\" { protocol = \"tcp\"; port = "
		                                    "443; to = \"tv\"; to_port = 8443; hairpin = "
		                                    "false; from = \"203.0.113.0/24\" }")) &&
		        wrote.contains(QStringLiteral("port_forward \"games\" { protocol = \"udp\"; "
		                                    "port = \"27000-27015\"; to = \"tv\" }")) &&
		        wrote.contains(QStringLiteral("port_forward \"proxy\" { protocol = \"tcp\"; "
		                                    "port = 80; to = \"@self\"; to_port = 3128 }")) &&
		        wrote.contains(QStringLiteral("nat_address = \"2001:db8::9\"")) &&
		        wrote.contains(QStringLiteral("ipv6_token = \"::5\"")) &&
		        wrote.contains(QStringLiteral("guard = \"nfs root\"")) &&
		        wrote.contains(QStringLiteral("\tadvertise {\n\t\tbackend = \"radvd\"\n"
		                                    "\t\tprefixes = [\"@pd:wan0/1\"]\n"
		                                    "\t\tmanaged = true\n\t\tlifetime = 1800\n\t}")) &&
		        wrote.contains(QStringLiteral("\tdot1x {\n\t\teap = \"peap\"\n\t\tidentity = "
		                                    "\"me@example\"\n\t\tca_cert = \"/etc/ssl/ca.pem\"\n"
		                                    "\t\tpassword = \"@secret:wired\"\n\t}"))
		        ? QStringLiteral("written")
		        : wrote,
		    QStringLiteral("written"),
		    "  and its reservation, port forward, token, guard, advertisement and 802.1X");

		daemon.kill();
		daemon.waitForFinished(2000);
	}

	/* **What Save used to drop or refuse, carried through** (10.615).
	 *
	 * Dropped without a word: a static address's lifetimes, a `dhcp6`
	 * prefix delegation request and SLAAC's privacy -- the reader saw only
	 * the head of each entry, and the form wrote the head back. Refused: a
	 * route's `src`, `table` and `onlink`, a delegated address (whose check
	 * looked for a member the document does not have, so it never fired),
	 * and an exclusive routing domain. Each is written by hand, the dialog
	 * saves it, and both the file and the daemon's reading of it are checked.
	 *
	 * This case used to be the refusal. Nothing the language can write is
	 * refused for an interface now: what is still named -- an exec backend,
	 * a server's port, a route's scope -- has no spelling in it, so no
	 * compiled document carries one. */
	{
		QTemporaryDir work;
		QProcess daemon;
		const QString socket = start(&daemon, work.path(),
		    /* `wan0`, because a delegated address names the interface whose
		     * delegation it comes from, and the compiler refuses one naming an
		     * interface that asks for none. */
		    QStringLiteral("global { control { root = \"any\" } }\n"
		                   "device eth0 { kind = \"physical\" }\n"
		                   "interface wan0 { config = [\"dhcp6 pd\"] }\n"),
		    QStringLiteral("interface eth0 {\n"
		                   /* 10.1071: `nat = true` would come of a Save that dropped it. */
		                   "\tnat = \"ipv4\"\n"
		                   "\tconfig = [\"192.0.2.10/24 preferred_lft 600 valid_lft 900\", "
		                   "\"10.0.0.1/32 peer 10.0.0.2\", \"dhcp6 pd pd_length 56\", "
		                   "\"slaac privacy prefer_temporary\", \"@pd:wan0/1=::1/64\"]\n"
		                   "\troutes = [\"10.9.0.0/24 via 192.0.2.254 src 192.0.2.10 table 100 "
		                   "onlink\"]\n"
		                   "\tdns { mode = \"resolved\"; domains = [\"~corp.example\"]; "
		                   "servers = [\"192.0.2.53:853#dns.example\"]; transport = \"tls\"; "
		                   "dnssec = \"allow\" }\n"
		                   /* DHCPv6 in the delegated prefix (0303). */
		                   "\tdhcp_server { range6 = \"::100-::1ff\" }\n"
		                   /* A static prefix beside the delegated one (0304). */
		                   "\tconfig = [\"fd00:7::1/64\"]\n"
		                   "\tadvertise { prefixes = [\"@pd:wan0/1\", \"fd00:7::/64\"]; "
		                   "managed = true }\n"
		                   "}\n"));
		if (socket.isEmpty()) {
			fprintf(stderr, "interface_load: the second daemon never started\n");
			daemon.kill();
			daemon.waitForFinished(2000);
			return 1;
		}

		ncfg_connection connection;
		QString error;
		if (!connection.open(socket, &error)) {
			fprintf(stderr, "interface_load: cannot reach the second daemon\n");
			daemon.kill();
			daemon.waitForFinished(2000);
			return 1;
		}

		ncfg_interface_config read;
		check(connection.interface_config(QStringLiteral("eth0"), &read, &error)
		        ? read.unmodelled
		        : error,
		    QString(), "netcfgd says the dialog can carry all of it");
		ncfg_interface_dialog dialog(&connection, QStringLiteral("eth0"));
		const QString before = compiled(work.path(), "interfaces", QStringLiteral("eth0"));
		/* Found, or the comparison below compares two absences. */
		check(before.startsWith(QLatin1Char('{')) ? QStringLiteral("found") : before,
		    QStringLiteral("found"), "ncfg show compiles the interface");
		QMetaObject::invokeMethod(&dialog, "submit");
		check(compiled(work.path(), "interfaces", QStringLiteral("eth0")), before,
		    "and netcfgd compiles the interface it had, every key");
		auto *note = widget<QLabel>(&dialog, "iface_note");
		/* The outcome, not the note's wording: a note that said anything but
		 * "would delete" -- a refusal for permission, say -- read as a save. */
		check(!dialog.outcome().isEmpty() ? QStringLiteral("saved")
		                                  : (note ? note->text() : QStringLiteral("<no note>")),
		    QStringLiteral("saved"), "and it is saved");

		QFile written(work.path() + QStringLiteral("/etc/conf.d/interface-eth0.conf"));
		const QString wrote = written.open(QIODevice::ReadOnly)
		    ? QString::fromUtf8(written.readAll())
		    : QStringLiteral("<no file>");
		const QStringList wanted = {
			QStringLiteral("\"192.0.2.10/24 preferred_lft 600 valid_lft 900\""),
			QStringLiteral("\"10.0.0.1/32 peer 10.0.0.2\""),
			QStringLiteral("\"dhcp6 pd pd_length 56\""),
			QStringLiteral("\"slaac privacy prefer_temporary\""),
			QStringLiteral("\"@pd:wan0/1=::1/64\""),
			QStringLiteral("\"10.9.0.0/24 via 192.0.2.254 src 192.0.2.10 table 100 onlink\""),
			QStringLiteral("\"~corp.example\""),
			QStringLiteral("\"192.0.2.53:853#dns.example\""),
			QStringLiteral("transport = \"tls\""),
			QStringLiteral("dnssec = \"allow\""),
		};
		QStringList missing;
		for (const QString &one : wanted) {
			if (!wrote.contains(one)) {
				missing << one;
			}
		}
		check(wrote.startsWith(QStringLiteral("# Written by netcfgd's gui")) && missing.isEmpty()
		        ? QStringLiteral("written")
		        : missing.join(QLatin1Char(' ')) + QStringLiteral("\n") + wrote,
		    QStringLiteral("written"),
		    "  each entry's options, the delegation, the route and the domain, as written");

		ncfg_interface_config saved;
		const bool reread = connection.interface_config(QStringLiteral("eth0"), &saved, &error);
		QStringList options;
		for (const ncfg_address_source_row &source : saved.sources) {
			options << source.options;
		}
		/* Six since 0304: the static fd00:7::1/64 the advertised prefix
		 * needs, which carries no options of its own. */
		check(reread && saved.sources.size() == 6 && saved.routes.size() == 1 &&
		        saved.routes[0].src == QStringLiteral("192.0.2.10") &&
		        saved.routes[0].table == 100 && saved.routes[0].onlink &&
		        saved.dns.domains == QStringLiteral("~corp.example")
		        ? options.join(QLatin1Char('|'))
		        : QStringLiteral("%1 sources, %2 routes, %3").arg(saved.sources.size())
		              .arg(saved.routes.size()).arg(error),
		    QStringLiteral("preferred_lft 600 valid_lft 900|peer 10.0.0.2|pd pd_length 56|"
		                   "privacy prefer_temporary||"),
		    "  and netcfgd compiles it back the same");

		daemon.kill();
		daemon.waitForFinished(2000);
	}

	/* Where a tunnel is not wanted (10.1186): ticked, written, read back, and kept by a
	 * save that touched nothing -- a place this form does not list included. */
	{
		QTemporaryDir work;
		QProcess daemon;
		const QString socket = start(&daemon, work.path(),
		    QStringLiteral("global { control { root = \"any\" } }\n"
		                   "device eth0 { kind = \"physical\" }\n"
		                   "device wg0 { wireguard { private_key = \"@secret:wg\" } }\n"
		                   "network \"Home net\" { wifi { psk = \"@secret:home\" } }\n"),
		    QString());
		ncfg_connection connection;
		QString error;
		if (socket.isEmpty() || !connection.open(socket, &error)) {
			fprintf(stderr, "interface_load: no daemon for the tunnel: %s\n", qPrintable(error));
			daemon.kill();
			daemon.waitForFinished(2000);
			return 1;
		}
		{
			ncfg_interface_dialog wired(&connection, QStringLiteral("eth0"));
			check(wired.findChildren<QCheckBox *>(QRegularExpression(
			          QStringLiteral("^iface_away_from_"))).isEmpty()
			        ? QStringLiteral("none") : QStringLiteral("offered"),
			    QStringLiteral("none"), "a cable is not offered places to stay down at");
		}
		/* A data plan's month (10.1190): written as typed, and read back whole. */
		{
			const auto month = [&work] {
				QFile file(work.path() + QStringLiteral("/etc/conf.d/interface-eth0.conf"));
				return file.open(QIODevice::ReadOnly) ? QString::fromUtf8(file.readAll())
				                                      : QStringLiteral("<no file>");
			};
			const auto says = [&month] {
				const QString text = month();
				return text.contains(QStringLiteral("data_limit = \"1500MB\""))
				        && text.contains(QStringLiteral("data_limit_day = 15"))
				    ? QStringLiteral("both") : text;
			};
			{
				ncfg_interface_dialog dialog(&connection, QStringLiteral("eth0"));
				auto *limit = widget<QLineEdit>(&dialog, "iface_data_limit");
				auto *day = widget<QSpinBox>(&dialog, "iface_data_limit_day");
				check(limit && day && !day->isEnabled() ? QStringLiteral("off") : QStringLiteral("on"),
				    QStringLiteral("off"), "no limit, and no day it starts over");
				if (limit && day) {
					limit->setText(QStringLiteral("1500MB"));
					day->setValue(15);
				}
				QMetaObject::invokeMethod(&dialog, "submit");
				check(says(), QStringLiteral("both"), "  a data plan's month is written");
			}
			{
				ncfg_interface_dialog dialog(&connection, QStringLiteral("eth0"));
				QMetaObject::invokeMethod(&dialog, "submit");
				check(says(), QStringLiteral("both"), "  and a save that touched nothing keeps it");
			}
		}
		const QString path = work.path() + QStringLiteral("/etc/conf.d/interface-wg0.conf");
		const auto read = [&path] {
			QFile file(path);
			return file.open(QIODevice::ReadOnly) ? QString::fromUtf8(file.readAll())
			                                      : QStringLiteral("<no file>");
		};
		{
			ncfg_interface_dialog dialog(&connection, QStringLiteral("wg0"));
			auto *home = widget<QCheckBox>(&dialog, "iface_away_from_Home net");
			check(home && !home->isChecked() ? QStringLiteral("offered") : QStringLiteral("<not>"),
			    QStringLiteral("offered"), "a tunnel is offered the networks known, none ticked");
			if (home) {
				home->click();
			}
			QMetaObject::invokeMethod(&dialog, "submit");
			auto *note = widget<QLabel>(&dialog, "iface_note");
			check(!dialog.outcome().isEmpty() ? QStringLiteral("saved")
			                                  : (note ? note->text() : QStringLiteral("<no note>")),
			    QStringLiteral("saved"), "  and one ticked is saved");
			check(read().contains(QStringLiteral("away_from = [\"Home net\"]"))
			        ? QStringLiteral("written") : read(),
			    QStringLiteral("written"), "  as the network's name");
		}
		check(connection.config_put(QStringLiteral("interface-wg0"),
		          read().replace(QStringLiteral("[\"Home net\"]"),
		              QStringLiteral("[\"Home net\", \"Cabin\"]")), true, &error)
		        ? QStringLiteral("taken") : error,
		    QStringLiteral("taken"), "  another place is written by hand");
		{
			ncfg_interface_dialog dialog(&connection, QStringLiteral("wg0"));
			QMetaObject::invokeMethod(&dialog, "submit");
			check(read().contains(QStringLiteral("away_from = [\"Home net\", \"Cabin\"]"))
			        ? QStringLiteral("kept") : read(),
			    QStringLiteral("kept"), "  and a save that touched nothing keeps both places");
		}
		daemon.kill();
		daemon.waitForFinished(2000);
	}

	fprintf(stderr, "interface_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
