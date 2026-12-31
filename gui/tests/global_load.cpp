/*
 * global_load.cpp -- the global tab pins the country, and unpins it; and it
 * turns UPnP on and off (0310).
 *
 * 0296: a machine follows the country its radios hear unless one is pinned.
 * The tab writes the pin to its own drop-in so that unpinning is removing the
 * file, and this drives both through a real daemon: pinned, the document
 * says so; unpinned, it says nothing and the machine follows again.
 *
 * HOW IT STOPS: one daemon, killed at the end; the wait for its socket is
 * bounded at ten seconds.
 */

#include "../src/global_view.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QTableWidget>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QProcess>
#include <QRadioButton>
#include <QSpinBox>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <csignal>
#include <cstdio>
#include <cstring>

#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

/* A pane reads off the window's thread (10.1110): wait, bounded, for its read
 * and the one a write sets off to be drawn. */
template <typename view_t>
static void settle(const view_t &view)
{
	QElapsedTimer waited;

	waited.start();
	while (view.reading() && waited.elapsed() < 8000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
}

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;
	fprintf(stderr, "global_load: %-56s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "               expected: %s\n", qPrintable(want));
		fprintf(stderr, "               actual:   %s\n", qPrintable(got));
		failures++;
	}
}

/* A daemon over `body`; `drop_in`, where not empty, as `conf.d/other.conf`. */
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
		QFile file(etc + QStringLiteral("/conf.d/other.conf"));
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

/*
 * A daemon double that answers every request with an empty status, three
 * seconds after it is asked: a process group, a child per connection, each ending by
 * itself after ten seconds. Stopped by `stop_double`.
 */
static pid_t slow_double(const QByteArray &path)
{
	struct sockaddr_un address;
	int                listener = socket(AF_UNIX, SOCK_STREAM, 0);

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	if (listener < 0 || (size_t)path.size() >= sizeof(address.sun_path)) {
		return -1;
	}
	memcpy(address.sun_path, path.constData(), (size_t)path.size() + 1u);
	(void)unlink(path.constData());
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
	alarm(10);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGCHLD, SIG_IGN);
	static const char answer[] = "{\"response\":\"status\",\"links\":[]}\n";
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
		for (;;) {
			char   line[1024];
			size_t got = 0;

			while (got < sizeof(line) && read(fd, line + got, 1) == 1 && line[got++] != '\n') {
			}
			if (got == 0 || line[got - 1] != '\n') {
				_exit(0);
			}
			sleep(3);
			(void)!write(fd, answer, sizeof(answer) - 1u);
		}
	}
}

static void stop_double(pid_t daemon)
{
	if (daemon > 0) {
		kill(-daemon, SIGTERM);
		waitpid(daemon, nullptr, 0);
	}
}

static QString country_of(ncfg_connection *connection)
{
	ncfg_globals globals;
	QString      error;
	if (!connection->globals(&globals, &error)) {
		return error;
	}
	return globals.regdom.isEmpty() ? QStringLiteral("<follows>") : globals.regdom;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "global_load: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	/* **Made without asking the daemon** (10.1122): the UPnP choices were three
	 * statuses read here, on the window's thread, before the window could show
	 * -- 24 calls of a phone's host one after another. They come with the
	 * tab's read now. Against a daemon three seconds slow, made in less: one
	 * question asked here is past the bound, which leaves room for a loaded
	 * machine making the widgets (708 ms once, under strace). */
	{
		QTemporaryDir   scratch;
		const QByteArray path = (scratch.path() + QStringLiteral("/slow.sock")).toUtf8();
		const pid_t     slow = slow_double(path);
		ncfg_connection slow_connection;
		QString         why;
		QElapsedTimer   made;

		if (slow <= 0 || !slow_connection.open(QString::fromUtf8(path), &why)) {
			check(why, QStringLiteral("opened"), "a connection to a slow daemon double opens");
		} else {
			made.start();
			{
				ncfg_global_view slow_view(&slow_connection);
			}
			const qint64 took = made.elapsed();

			check(took < 2500 ? QStringLiteral("at once") : QStringLiteral("%1 ms").arg(took),
			    QStringLiteral("at once"), "the tab is made without asking the daemon");
			slow_connection.close();
		}
		stop_double(slow);
	}

	QTemporaryDir work;
	QProcess      daemon;
	const QString socket = start(&daemon, work.path(),
	    QStringLiteral("global {\n\tcontrol { root = \"any\" }\n"
	                   "\tremote { visitors = \"view\" }\n}\n"),
	    QString());
	ncfg_connection connection;
	QString         error;
	if (socket.isEmpty() || !connection.open(socket, &error)) {
		fprintf(stderr, "global_load: the daemon never started\n");
		stop(&daemon);
		return 1;
	}

	check(country_of(&connection), QStringLiteral("<follows>"), "a machine with no pin follows");

	ncfg_global_view view(&connection);
	view.refresh();
	settle(view);

	/* 10.1047: how far a visitor goes is read, and shown beside the remote
	 * tiers it is not one of. */
	{
		ncfg_globals globals;
		QString      why;
		auto        *shown = view.findChild<QTableWidget *>();
		QString      row;

		check(connection.globals(&globals, &why) ? globals.remote_visitors : why,
		    QStringLiteral("view"), "`visitors` is read from the configuration");
		for (int at = 0; shown && at < shown->rowCount(); at++) {
			if (shown->item(at, 0) &&
			    shown->item(at, 0)->text() == QStringLiteral("visitors from outside the estate")) {
				row = shown->item(at, 1) ? shown->item(at, 1)->text() : QString();
			}
		}
		check(row, QStringLiteral("view"), "  and shown in the table");
		/* No `connectivity` key: the default is said, where the row read
		 * ", not counting the built-in list". */
		row.clear();
		for (int at = 0; shown && at < shown->rowCount(); at++) {
			if (shown->item(at, 0) &&
			    shown->item(at, 0)->text() == QStringLiteral("connected when")) {
				row = shown->item(at, 1) ? shown->item(at, 1)->text() : QString();
			}
		}
		check(row, QStringLiteral("a default route, not counting the built-in list"),
		    "connected when, with nothing chosen, says the default");
		row.clear();
		for (int at = 0; shown && at < shown->rowCount(); at++) {
			if (shown->item(at, 0) && shown->item(at, 0)->text() == QStringLiteral("hostname")) {
				row = shown->item(at, 1) ? shown->item(at, 1)->text() : QString();
			}
		}
		check(row, QStringLiteral("left alone"), "a hostname nobody set is left alone, in words");
	}
	auto *country = view.findChild<QComboBox *>(QStringLiteral("global_country"));
	check(country && country->findText(QStringLiteral("SE")) > 0 ? QStringLiteral("offered")
	                                                         : QStringLiteral("not offered"),
	    QStringLiteral("offered"), "the country box offers the codes, SE among them");
	country->setEditText(QStringLiteral("se"));
	QMetaObject::invokeMethod(&view, "set_country");
	settle(view);
	check(country_of(&connection), QStringLiteral("SE"), "a country typed is pinned, in capitals");
	check(country->currentText(), QStringLiteral("SE"), "  and the field shows the pin");

	country->setEditText(QStringLiteral("1"));
	QMetaObject::invokeMethod(&view, "set_country");
	settle(view);
	check(country_of(&connection), QStringLiteral("SE"), "one character is not a country");

	country->setEditText(QString());
	QMetaObject::invokeMethod(&view, "set_country");
	settle(view);
	check(country_of(&connection), QStringLiteral("<follows>"), "a blank unpins it");
	check(QFile::exists(work.path() + QStringLiteral("/etc/conf.d/50-regdom.conf"))
	        ? QStringLiteral("left") : QStringLiteral("removed"),
	    QStringLiteral("removed"), "  by removing the drop-in");

	/* Flow offload (0319): chosen, written to its own file, and off by
	 * removing it rather than by writing the default out. */
	{
		auto *offload = view.findChild<QComboBox *>(QStringLiteral("global_offload"));
		auto  offload_of = [&connection]() {
			ncfg_globals globals;
			QString      why;
			if (!connection.globals(&globals, &why)) {
				return why;
			}
			return globals.flow_offload.isEmpty() ? QStringLiteral("<off>")
			                                      : globals.flow_offload;
		};
		const QString file = work.path() + QStringLiteral("/etc/conf.d/50-offload.conf");
		check(offload_of(), QStringLiteral("<off>"), "flow offload starts off");
		offload->setCurrentIndex(offload->findData(QStringLiteral("software")));
		QMetaObject::invokeMethod(&view, "set_offload");
		settle(view);
		check(offload_of(), QStringLiteral("software"), "software flow offload is set");
		offload->setCurrentIndex(0);
		QMetaObject::invokeMethod(&view, "set_offload");
		settle(view);
		check(offload_of(), QStringLiteral("<off>"), "and off again");
		check(QFile::exists(file) ? QStringLiteral("left") : QStringLiteral("removed"),
		    QStringLiteral("removed"), "  by removing its file, not by writing off");
	}

	/* Hostname, confirm window and drift (10.901): each chosen into its own
	 * file, read back through the daemon, and back to the default by
	 * removing the file. */
	{
		auto *name = view.findChild<QSpinBox *>(QStringLiteral("global_confirm"));
		auto *host = view.findChild<QLineEdit *>(QStringLiteral("global_hostname"));
		auto *drift = view.findChild<QComboBox *>(QStringLiteral("global_on_drift"));
		auto  globals_of = [&connection]() {
			ncfg_globals globals;
			QString      why;
			if (!connection.globals(&globals, &why)) {
				return why;
			}
			return QStringLiteral("%1 %2 %3")
			    .arg(globals.hostname, QString::number(globals.confirm), globals.on_drift);
		};
		const QString etc = work.path() + QStringLiteral("/etc/conf.d/");
		check(globals_of(), QStringLiteral("none 0 reconcile"), "no hostname, window or drift chosen");
		auto *named = view.findChild<QRadioButton *>(QStringLiteral("global_hostname_static"));
		check(named && !host->isEnabled() ? QStringLiteral("a choice")
		                                  : QStringLiteral("<a text field>"),
		    QStringLiteral("a choice"), "the hostname is a choice of three, its name typed last");
		if (named) {
			named->setChecked(true);
		}
		host->setText(QStringLiteral("gateway.home"));
		QMetaObject::invokeMethod(&view, "set_hostname");
		settle(view);
		name->setValue(90);
		QMetaObject::invokeMethod(&view, "set_confirm");
		settle(view);
		drift->setCurrentIndex(drift->findData(QStringLiteral("report")));
		QMetaObject::invokeMethod(&view, "set_drift");
		settle(view);
		check(globals_of(), QStringLiteral("gateway.home 90 report"),
		    "a hostname, a window and a drift policy are each written");
		check(host->text() + QLatin1Char(' ') + QString::number(name->value()) +
		        QLatin1Char(' ') + drift->currentData().toString(),
		    QStringLiteral("gateway.home 90 report"), "  and the fields show them");
		host->setText(QStringLiteral("not a name!"));
		QMetaObject::invokeMethod(&view, "set_hostname");
		settle(view);
		check(globals_of(), QStringLiteral("gateway.home 90 report"),
		    "  a hostname the compiler refuses is not written");
		if (auto *lease = view.findChild<QRadioButton *>(QStringLiteral("global_hostname_dhcp"))) {
			lease->setChecked(true);
		}
		QMetaObject::invokeMethod(&view, "set_hostname");
		settle(view);
		check(globals_of(), QStringLiteral("from_dhcp 90 report"), "  and from DHCP is the lease's");
		if (auto *alone = view.findChild<QRadioButton *>(QStringLiteral("global_hostname_none"))) {
			alone->setChecked(true);
		}
		QMetaObject::invokeMethod(&view, "set_hostname");
		settle(view);
		name->setValue(0);
		QMetaObject::invokeMethod(&view, "set_confirm");
		settle(view);
		drift->setCurrentIndex(0);
		QMetaObject::invokeMethod(&view, "set_drift");
		settle(view);
		check(globals_of(), QStringLiteral("none 0 reconcile"), "and each back to the default");
		check(QString::number(QFile::exists(etc + QStringLiteral("50-hostname.conf"))) +
		        QString::number(QFile::exists(etc + QStringLiteral("50-confirm.conf"))) +
		        QString::number(QFile::exists(etc + QStringLiteral("50-drift.conf"))),
		    QStringLiteral("000"), "  by removing their files, not by writing the default");
	}

	/* Locks (10.550) and what counts as connected (0243), each its own file,
	 * and the default by removing it -- the built-in ignore list kept as the
	 * placeholder rather than written out. */
	{
		auto *locks = view.findChild<QLineEdit *>(QStringLiteral("global_locked"));
		auto *requires_box =
		    view.findChild<QComboBox *>(QStringLiteral("global_connectivity_requires"));
		auto *ignore = view.findChild<QLineEdit *>(QStringLiteral("global_connectivity_ignore"));
		auto  globals_of = [&connection]() {
			ncfg_globals globals;
			QString      why;
			if (!connection.globals(&globals, &why)) {
				return why;
			}
			return QStringLiteral("%1|%2|%3")
			    .arg(globals.locked.join(QLatin1Char(',')), globals.connectivity_requires,
			        globals.connectivity_ignore.join(QLatin1Char(',')));
		};
		const QString etc = work.path() + QStringLiteral("/etc/conf.d/");
		const QString before = globals_of();
		check(ignore && ignore->text().isEmpty() ? QStringLiteral("blank")
		                                         : QStringLiteral("<not so>"),
		    QStringLiteral("blank"), "the built-in ignore list is followed, not written out");
		locks->setText(QStringLiteral("mtu:eth0, addr:eth0/192.0.2.5/24"));
		QMetaObject::invokeMethod(&view, "set_locked");
		settle(view);
		requires_box->setCurrentIndex(requires_box->findData(QStringLiteral("probe")));
		ignore->setText(QStringLiteral("docker* veth*"));
		QMetaObject::invokeMethod(&view, "set_connectivity");
		settle(view);
		check(globals_of(), QStringLiteral("mtu:eth0,addr:eth0/192.0.2.5/24|probe|docker*,veth*"),
		    "locks and connectivity are each written");
		locks->clear();
		QMetaObject::invokeMethod(&view, "set_locked");
		settle(view);
		requires_box->setCurrentIndex(0);
		ignore->clear();
		QMetaObject::invokeMethod(&view, "set_connectivity");
		settle(view);
		check(globals_of(), before, "and each back to the default");
		check(QString::number(QFile::exists(etc + QStringLiteral("50-locked.conf"))) +
		        QString::number(QFile::exists(etc + QStringLiteral("50-connectivity.conf"))),
		    QStringLiteral("00"), "  by removing their files");
	}

	/* What keeps a link from being cut (10.1042): a choice written as itself,
	 * the others left to the default, and the default by removing the file. */
	{
		auto *ssh = view.findChild<QComboBox *>(QStringLiteral("global_in_use_ssh"));
		auto  in_use_of = [&connection]() {
			ncfg_globals globals;
			QString      why;
			if (!connection.globals(&globals, &why)) {
				return why;
			}
			return QStringLiteral("%1 %2 %3")
			    .arg(globals.in_use_nfs).arg(globals.in_use_ssh).arg(globals.in_use_estate);
		};
		const QString file = work.path() + QStringLiteral("/etc/conf.d/50-in-use.conf");

		check(in_use_of(), QStringLiteral("-1 -1 -1"), "nothing chooses what keeps a link");
		ssh->setCurrentIndex(ssh->findData(0));
		QMetaObject::invokeMethod(&view, "set_in_use");
		settle(view);
		check(in_use_of(), QStringLiteral("-1 0 -1"), "ssh not kept is a choice, alone");
		QFile written(file);
		const QString text = written.open(QIODevice::ReadOnly)
		    ? QString::fromUtf8(written.readAll()) : QString();
		check(text.contains(QStringLiteral("ssh = false")) && !text.contains(QStringLiteral("nfs"))
		        ? QStringLiteral("only ssh") : text,
		    QStringLiteral("only ssh"), "  and only it is written");
		view.refresh();
		settle(view);
		check(ssh->currentData().toString(), QStringLiteral("0"), "  and the chooser shows it");
		ssh->setCurrentIndex(0);
		QMetaObject::invokeMethod(&view, "set_in_use");
		settle(view);
		check(in_use_of() + (QFile::exists(file) ? QStringLiteral(" left") : QString()),
		    QStringLiteral("-1 -1 -1"), "and back to the default by removing its file");
	}

	stop(&daemon);

	/* UPnP: an uplink without NAT first, which the compiler refuses and the
	 * tab must not write; then one with it. */
	QTemporaryDir   router;
	QProcess        routed;
	ncfg_connection upnp_connection;
	const QString   lan_wan = QStringLiteral(
	    "global { control { root = \"any\" } }\n"
	    "interface lan0 { config = \"192.168.1.1/24\" }\n"
	    "interface iot0 { config = \"192.168.2.1/24\" }\n"
	    "interface wan0 { config = \"81.0.0.1/24\"\n%1 }\n");
	const QString upnp_socket = start(&routed, router.path(), lan_wan.arg(QString()), QString());
	if (upnp_socket.isEmpty() || !upnp_connection.open(upnp_socket, &error)) {
		fprintf(stderr, "global_load: the router daemon never started\n");
		stop(&routed);
		return 1;
	}
	ncfg_global_view upnp_view(&upnp_connection);
	upnp_view.refresh();
	settle(upnp_view);
	auto *uplink = upnp_view.findChild<QComboBox *>(QStringLiteral("global_upnp_uplink"));
	auto *lans = upnp_view.findChild<QCheckBox *>(QStringLiteral("global_upnp_lan_lan0"));
	const QString drop_in = router.path() + QStringLiteral("/etc/conf.d/50-upnp.conf");
	auto upnp_of = [&upnp_connection]() {
		ncfg_globals globals;
		QString      why;
		if (!upnp_connection.globals(&globals, &why)) {
			return why;
		}
		return globals.upnp_uplink.isEmpty()
		           ? QStringLiteral("<off>")
		           : globals.upnp_uplink + QStringLiteral(" for ") + globals.upnp_lan;
	};
	check(upnp_of(), QStringLiteral("<off>"), "UPnP starts off");
	/* At a phone's width every LAN box is still on screen: inside the row's
	 * flow they were cut to its first line, and eth0 could not be ticked. */
	{
		QStringList hidden;
		int         boxes = 0;

		upnp_view.resize(412, 1400);
		upnp_view.show();
		QApplication::processEvents();
		for (QCheckBox *box : upnp_view.findChildren<QCheckBox *>()) {
			if (!box->objectName().startsWith(QStringLiteral("global_upnp_lan_"))) {
				continue;
			}
			boxes++;
			if (box->visibleRegion().isEmpty()) {
				hidden << box->text();
			}
		}
		upnp_view.hide();
		check(boxes > 1 && hidden.isEmpty() ? QStringLiteral("all shown")
		                                     : QStringLiteral("%1 of %2 cut: %3")
		                                           .arg(hidden.size())
		                                           .arg(boxes)
		                                           .arg(hidden.join(QLatin1Char(' '))),
		    QStringLiteral("all shown"), "every UPnP LAN box is on screen at a phone's width");
	}

	uplink->setEditText(QStringLiteral("wan0"));
	check(lans ? QStringLiteral("offered") : QStringLiteral("<no box>"), QStringLiteral("offered"),
	    "UPnP's LAN interfaces are ticked from the links");
	if (lans) {
		lans->setChecked(true);
	}
	QMetaObject::invokeMethod(&upnp_view, "write_upnp");
	settle(upnp_view);
	check(QFile::exists(drop_in) ? QStringLiteral("written") : QStringLiteral("refused"),
	    QStringLiteral("refused"), "an uplink without NAT is refused by the compiler");
	check(upnp_of(), QStringLiteral("<off>"), "  and UPnP stays off");
	stop(&routed);

	/* A directory of its own: the killed daemon's socket file is still in
	 * the first, and the wait for one would end before this one binds. */
	QTemporaryDir nat_router;
	const QString routed_socket =
	    start(&routed, nat_router.path(), lan_wan.arg(QStringLiteral("nat = true")), QString());
	const QString nat_drop_in = nat_router.path() + QStringLiteral("/etc/conf.d/50-upnp.conf");
	if (routed_socket.isEmpty() || !upnp_connection.open(routed_socket, &error)) {
		fprintf(stderr, "global_load: the router daemon never started again\n");
		stop(&routed);
		return 1;
	}
	upnp_view.refresh();
	settle(upnp_view);
	/* mDNS between networks (10.1176): one is told, two are written, none removes it, and
	 * the uplink is the compiler's to refuse. */
	{
		const QString mdns_file = nat_router.path() + QStringLiteral("/etc/conf.d/50-mdns.conf");
		QString       said;
		auto          tick = [&upnp_view](const char *name, bool on) {
			auto *box = upnp_view.findChild<QCheckBox *>(QStringLiteral("global_mdns_") + QLatin1String(name));

			if (box) {
				box->setChecked(on);
			}
			return box != nullptr;
		};
		auto between = [&upnp_connection]() {
			ncfg_globals globals;
			QString      why;

			if (!upnp_connection.globals(&globals, &why)) {
				return why;
			}
			/* In the boxes' order, the links', which says nothing here. */
			globals.mdns_between.sort();
			return globals.mdns_between.join(QLatin1Char(' '));
		};
		auto listen = QObject::connect(&upnp_view, &ncfg_global_view::reported,
		    [&said](const QString &text) { said = text; });

		check(tick("lan0", true) ? QStringLiteral("offered") : QStringLiteral("<no box>"),
		    QStringLiteral("offered"), "the networks mDNS is carried between are ticked");
		QMetaObject::invokeMethod(&upnp_view, "set_mdns");
		settle(upnp_view);
		check(said, QStringLiteral("tick two networks or more, or none to carry nothing"),
		    "  one alone is told");
		(void)tick("lan0", true);
		(void)tick("iot0", true);
		QMetaObject::invokeMethod(&upnp_view, "set_mdns");
		settle(upnp_view);
		check(between(), QStringLiteral("iot0 lan0"), "  two are written");
		(void)tick("wan0", true);
		QMetaObject::invokeMethod(&upnp_view, "set_mdns");
		settle(upnp_view);
		check(said.contains(QStringLiteral("leads out")) ? QStringLiteral("refused") : said,
		    QStringLiteral("refused"), "  the uplink is refused, in the compiler's words");
		check(between(), QStringLiteral("iot0 lan0"), "  and what was written stands");
		(void)tick("lan0", false);
		(void)tick("iot0", false);
		(void)tick("wan0", false);
		QMetaObject::invokeMethod(&upnp_view, "set_mdns");
		settle(upnp_view);
		check(between() + (QFile::exists(mdns_file) ? QStringLiteral(" left") : QString()), QString(),
		    "  and none removes it, and its file");
		QObject::disconnect(listen);
	}
	/* A provider's television (10.1178): both ends or neither, and the compiler's say. */
	{
		const QString iptv_file = nat_router.path() + QStringLiteral("/etc/conf.d/50-iptv.conf");
		auto         *from = upnp_view.findChild<QComboBox *>(QStringLiteral("global_iptv_uplink"));
		auto         *box = upnp_view.findChild<QCheckBox *>(QStringLiteral("global_iptv_lan0"));
		QString       said;
		auto          carried = [&upnp_connection]() {
			ncfg_globals globals;
			QString      why;

			(void)upnp_connection.globals(&globals, &why);
			return globals.iptv_uplink + QStringLiteral(">") + globals.iptv_lan.join(QLatin1Char(' '));
		};
		auto listen = QObject::connect(&upnp_view, &ncfg_global_view::reported,
		    [&said](const QString &text) { said = text; });

		check(from && box ? QStringLiteral("offered") : QStringLiteral("<missing>"),
		    QStringLiteral("offered"), "television from the provider is offered");
		if (from && box) {
			from->setEditText(QStringLiteral("wan0"));
			QMetaObject::invokeMethod(&upnp_view, "set_iptv");
			check(said.startsWith(QStringLiteral("tick the networks")) ? QStringLiteral("told") : said,
			    QStringLiteral("told"), "  with no network ticked it is told");
			box->setChecked(true);
			QMetaObject::invokeMethod(&upnp_view, "set_iptv");
			settle(upnp_view);
			check(carried(), QStringLiteral("wan0>lan0"), "  from one link to another it is written");
			from->setEditText(QString());
			box->setChecked(false);
			QMetaObject::invokeMethod(&upnp_view, "set_iptv");
			settle(upnp_view);
			check(carried() + (QFile::exists(iptv_file) ? QStringLiteral(" left") : QString()),
			    QStringLiteral(">"), "  and emptied it is removed, and its file");
		}
		QObject::disconnect(listen);
	}
	/* The uplink's /64 shared (10.1179), by the same hands. */
	{
		const QString relay_file = nat_router.path() + QStringLiteral("/etc/conf.d/50-ipv6-relay.conf");
		auto         *from = upnp_view.findChild<QComboBox *>(QStringLiteral("global_ipv6_relay_uplink"));
		auto         *box = upnp_view.findChild<QCheckBox *>(QStringLiteral("global_ipv6_relay_lan0"));
		QString       said;
		auto          carried = [&upnp_connection]() {
			ncfg_globals globals;
			QString      why;

			(void)upnp_connection.globals(&globals, &why);
			return globals.ipv6_relay_uplink + QStringLiteral(">") + globals.ipv6_relay_lan.join(QLatin1Char(' '));
		};
		auto listen = QObject::connect(&upnp_view, &ncfg_global_view::reported,
		    [&said](const QString &text) { said = text; });

		check(from && box ? QStringLiteral("offered") : QStringLiteral("<missing>"),
		    QStringLiteral("offered"), "sharing the uplink's IPv6 network is offered");
		if (from && box) {
			from->setEditText(QStringLiteral("wan0"));
			QMetaObject::invokeMethod(&upnp_view, "set_ipv6_relay");
			check(said.startsWith(QStringLiteral("tick the networks")) ? QStringLiteral("told") : said,
			    QStringLiteral("told"), "  with no network ticked it is told");
			box->setChecked(true);
			QMetaObject::invokeMethod(&upnp_view, "set_ipv6_relay");
			settle(upnp_view);
			check(carried(), QStringLiteral("wan0>lan0"), "  from one link to another it is written");
			from->setEditText(QString());
			box->setChecked(false);
			QMetaObject::invokeMethod(&upnp_view, "set_ipv6_relay");
			settle(upnp_view);
			check(carried() + (QFile::exists(relay_file) ? QStringLiteral(" left") : QString()),
			    QStringLiteral(">"), "  and emptied it is removed, and its file");
		}
		QObject::disconnect(listen);
	}
	/* 10.787: an empty form is said before the question, not after it. A
	 * question that did come up is answered No by the timer, so the old
	 * order fails this check rather than hanging on a box nobody closes. */
	{
		bool asked = false;
		QTimer poll;
		poll.setInterval(20);
		QObject::connect(&poll, &QTimer::timeout, [&asked]() {
			if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
				asked = true;
				box->reject();
			}
		});
		poll.start();
		uplink->setEditText(QStringLiteral("wan0"));
		if (lans) {
			lans->setChecked(false);
		}
		QMetaObject::invokeMethod(&upnp_view, "toggle_upnp");
		settle(upnp_view);
		QApplication::processEvents();
		poll.stop();
		check(asked ? QStringLiteral("asked") : QStringLiteral("told"), QStringLiteral("told"),
		    "a form with no LAN is refused before anybody is asked to open the router");
	}
	uplink->setEditText(QStringLiteral("wan0"));
	if (lans) {
		lans->setChecked(true);
	}
	QMetaObject::invokeMethod(&upnp_view, "write_upnp");
	settle(upnp_view);
	check(upnp_of(), QStringLiteral("wan0 for lan0"), "with NAT on the uplink, UPnP is on");
	check(QFile::exists(nat_drop_in) ? QStringLiteral("written") : QStringLiteral("absent"),
	    QStringLiteral("written"), "  from its own drop-in");
	check(uplink->isEnabled() ? QStringLiteral("editable") : QStringLiteral("fixed"),
	    QStringLiteral("fixed"), "  and the fields show it, not to be edited while on");

	QMetaObject::invokeMethod(&upnp_view, "write_upnp");
	settle(upnp_view);
	check(upnp_of(), QStringLiteral("<off>"), "turned off");
	check(QFile::exists(nat_drop_in) ? QStringLiteral("left") : QStringLiteral("removed"),
	    QStringLiteral("removed"), "  by removing the drop-in");
	stop(&routed);

	fprintf(stderr, "global_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
