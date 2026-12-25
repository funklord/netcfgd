/*
 * switch_tab.cpp -- the switches and unifi tabs, and their dialogs (10.1123).
 *
 * WHAT IT HOLDS
 *   Against a daemon double, so the observation is one written here: the
 *   switches tab lists each block with what its switch holds, and under it
 *   the chosen switch's ports -- link, PVID, the VLANs each carries untagged
 *   and tagged, PoE, and what it hears over LLDP; the unifi tab says when a
 *   controller is not the one pinned and which certificate it showed, and
 *   lists a reached one's devices, networks and WiFi broadcasts.
 *
 *   Against a real daemon (the C one, as every window test): a switch block
 *   read back, saved unchanged, a port moved into a new VLAN through the
 *   dialog and read back so, a VLAN with no port and a membership in a VLAN
 *   the block does not set refused by the dialog, a new switch saved and
 *   deleted; a controller saved with an access point added, a VLAN outside
 *   UniFi's range refused, and its certificate asked of the daemon -- of a
 *   port nothing answers, then, where openssl is installed, of a TLS server
 *   started here, whose certificate the dialog offers and takes.
 *
 * Nothing is applied: the daemon starts with --no-apply-on-start, and no
 * dialog here applies. No switch or controller is reached.
 *
 * HOW IT STOPS: every wait is bounded (10 s); the double's processes end by
 * themselves after 30 s; the daemon and the TLS server are killed at the end,
 * and the server takes two connections at most.
 */
#include "../src/ncfg_connection.h"
#include "../src/switch_dialog.h"
#include "../src/switches_view.h"
#include "../src/unifi_dialog.h"
#include "../src/unifi_view.h"

#include <QApplication>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QProcess>
#include <QPushButton>
#include <QStandardPaths>
#include <QTableWidget>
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

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "switch_tab: %-66s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

/* ---------------------------------------------------------------- the double */

static const char double_show[] =
    "{\"response\":\"document\",\"schema_version\":1,\"managed_switches\":[{\"name\":\"core\","
    "\"address\":\"10.0.0.2\",\"snmp_user\":\"netcfgd\",\"auth_secret\":{\"provider\":\"file\","
    "\"name\":\"core-auth\"},\"privacy_secret\":{\"provider\":\"file\",\"name\":\"core-privacy\"},"
    "\"vlans\":[\"1: p1 p8\",\"10: p3 p8t\"],\"uplinks\":[\"p1\"]}],"
    "\"unifi\":[{\"name\":\"lab\",\"url\":\"https://192.0.2.2\",\"api_key\":{\"provider\":\"file\","
    "\"name\":\"k\"},\"certificate\":\"sha256:aa\",\"site\":\"default\"},{\"name\":\"office\","
    "\"url\":\"https://192.0.2.1\",\"api_key\":{\"provider\":\"file\",\"name\":\"k\"},"
    "\"certificate\":\"sha256:aa\",\"site\":\"default\"},{\"name\":\"newer\","
    "\"url\":\"https://192.0.2.3\",\"api_key\":{\"provider\":\"file\",\"name\":\"k\"},"
    "\"certificate\":\"sha256:aa\",\"site\":\"default\"}]}\n";
static const char double_status[] =
    "{\"response\":\"status\",\"links\":[],\"managed_switches\":[{\"name\":\"core\","
    "\"reachable\":true,\"age\":4,\"object_id\":\"1.3.6.1.4.1.11\",\"system_name\":\"sw-core\","
    "\"standard_vlans\":true,\"vlans\":[\"1: p1 p8\",\"10: p3 p8t\"],\"ports\":["
    "{\"name\":\"p1\",\"alias\":\"uplink\",\"enabled\":1,\"poe\":-1,\"pvid\":1,\"link\":1},"
    "{\"name\":\"p3\",\"alias\":\"printer\",\"enabled\":1,\"poe\":1,\"pvid\":10,\"link\":1},"
    "{\"name\":\"p8\",\"alias\":\"\",\"enabled\":1,\"poe\":0,\"pvid\":1,\"link\":0}],"
    "\"neighbours\":[{\"port\":\"p3\",\"system_name\":\"printer-7\",\"port_id\":\"name eth0\","
    "\"chassis\":\"mac 02:00:00:00:00:07\"}]}],"
    "\"unifi\":[{\"name\":\"lab\",\"reached\":true,\"version\":\"10.1.84\",\"certificate_matches\":1,"
    "\"vlans\":[{\"name\":\"Default\",\"vlan_id\":1,\"enabled\":true,\"management\":\"GATEWAY\"},"
    "{\"name\":\"staff\",\"vlan_id\":10,\"enabled\":true,\"management\":\"GATEWAY\"}],"
    "\"access_points\":[{\"name\":\"Office\",\"security\":\"WPA2_PERSONAL\",\"vlan\":\"staff\","
    "\"bands\":[\"2.4\",\"5\"],\"enabled\":true,\"passphrase_matches\":1}],"
    "\"owned\":[\"vlan staff\",\"access_point Office\"],"
    "\"devices\":[{\"name\":\"Hall AP\",\"model\":\"U7 Pro\",\"state\":\"ONLINE\","
    "\"firmware\":\"8.0.19\",\"firmware_updatable\":true,\"address\":\"192.0.2.31\"}],"
    "\"private_read\":true,\"radios\":[{\"device\":\"02:00:00:00:00:a1\",\"device_name\":"
    "\"Hall AP\",\"radio\":\"na\",\"band\":\"5\",\"channel\":36,\"clients\":7,"
    "\"utilisation\":12},{\"device\":\"02:00:00:00:00:a1\",\"device_name\":\"Hall AP\","
    "\"radio\":\"ng\",\"band\":\"2.4\",\"channel\":6,\"clients\":-1,\"utilisation\":-1}],"
    "\"bssids\":[{\"device\":\"02:00:00:00:00:a1\",\"device_name\":\"Hall AP\",\"bssid\":"
    "\"02:00:00:00:a1:20\",\"essid\":\"Office\",\"radio\":\"na\",\"band\":\"5\","
    "\"channel\":36,\"clients\":4}],"
    "\"ports\":[{\"device\":\"02:00:00:00:00:b1\",\"device_name\":\"Rack switch\",\"port\":1,"
    "\"name\":\"Port 1\",\"link\":1,\"speed\":1000,\"poe_capable\":1,\"poe_mode\":\"auto\","
    "\"poe_watts\":\"4.32\",\"networks_from\":\"override\",\"native\":\"Default\","
    "\"tagging\":\"custom\",\"tagged\":[\"staff\"]},{\"device\":\"02:00:00:00:00:b1\","
    "\"device_name\":\"Rack switch\",\"port\":8,\"name\":\"Uplink\",\"link\":-1,"
    "\"speed\":-1,\"poe_capable\":0,\"networks_from\":\"Uplink trunk\",\"native\":"
    "\"Default\",\"tagging\":\"custom\",\"excluded\":[\"guest\"]},{\"device\":"
    "\"02:00:00:00:00:b1\",\"device_name\":\"Rack switch\",\"port\":9,\"link\":0}]},"
    "{\"name\":\"newer\",\"reached\":true,\"version\":\"11.1.65\",\"certificate_matches\":1,"
    "\"private_read\":false,\"private_note\":\"not read: Network 11.1.65 is not one this "
    "reads (it reads 10.1 up to 11.0)\"},"
    "{\"name\":\"office\",\"reached\":false,\"problem\":\"the controller at https://192.0.2.1 is "
    "not the one recognised\",\"certificate_matches\":0,\"presented\":\"sha256:bb\"}]}\n";

/* A daemon double answering `show` and `status` with the lines above: a child
 * per connection, each ending by itself after 30 s. */
static pid_t serve(const QByteArray &path)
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
	alarm(30);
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
		for (;;) {
			char   line[4096];
			size_t got = 0;
			while (got < sizeof(line) - 1u && read(fd, line + got, 1) == 1 && line[got++] != '\n') {
			}
			if (got == 0 || line[got - 1] != '\n') {
				_exit(0);
			}
			line[got] = '\0';
			const char *answer = strstr(line, "\"show\"")     ? double_show
			                     : strstr(line, "\"status\"") ? double_status
			                                                  : "{\"response\":\"error\",\"message\":"
			                                                    "\"not this double's\"}\n";
			(void)!write(fd, answer, strlen(answer));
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

/* The table inside the ncfg_table_view named OBJECT. */
static QTableWidget *table_in(QWidget *view, const char *object)
{
	auto *holder = view->findChild<QWidget *>(QString::fromLatin1(object));
	return holder ? holder->findChild<QTableWidget *>() : nullptr;
}

static QString cell(QTableWidget *table, int row, int column)
{
	auto *item = table && row < table->rowCount() ? table->item(row, column) : nullptr;
	return item ? item->text() : QStringLiteral("<none>");
}

/* The row whose first cell is FIRST, or -1. */
static int row_of(QTableWidget *table, const QString &first)
{
	for (int row = 0; table && row < table->rowCount(); row++) {
		if (cell(table, row, 0) == first) {
			return row;
		}
	}
	return -1;
}

static QString note_of(QWidget *view, const char *object)
{
	auto *label = view->findChild<QLabel *>(QString::fromLatin1(object));
	return label ? label->text() : QStringLiteral("<no note>");
}

static void select_row(QWidget *view, const char *object, int row)
{
	if (QTableWidget *table = table_in(view, object)) {
		table->selectRow(row);
	}
}

static void against_the_double(const QTemporaryDir &dir)
{
	const QByteArray path = (dir.path() + QStringLiteral("/double.sock")).toUtf8();
	const pid_t      daemon = serve(path);
	ncfg_connection  connection;
	QString          error;

	check(daemon > 0 && connection.open(QString::fromUtf8(path), &error),
	      "a connection opens on the daemon double", error);

	ncfg_switches_view switches(&connection);
	switches.refresh();
	switches.wait_read();
	QTableWidget *list = table_in(&switches, "switches_table");
	check(cell(list, 0, 0) == QStringLiteral("core") && cell(list, 0, 2) == QStringLiteral("sw-core") &&
	          cell(list, 0, 4) == QStringLiteral("2 of 3 up"),
	      "the switches tab lists a block with what its switch holds",
	      cell(list, 0, 2) + QStringLiteral(" | ") + cell(list, 0, 4));
	select_row(&switches, "switches_table", 0);
	QTableWidget *ports = table_in(&switches, "switch_ports");
	const int     p3 = row_of(ports, QStringLiteral("p3"));
	const int     p8 = row_of(ports, QStringLiteral("p8"));
	check(p3 >= 0 && cell(ports, p3, 1) == QStringLiteral("up") && cell(ports, p3, 2) == QStringLiteral("10") &&
	          cell(ports, p3, 3) == QStringLiteral("10") && cell(ports, p3, 5) == QStringLiteral("on") &&
	          cell(ports, p3, 7) == QStringLiteral("printer-7 on name eth0"),
	      "  a port's link, PVID, untagged VLAN, PoE and LLDP neighbour",
	      QStringList({ cell(ports, p3, 1), cell(ports, p3, 2), cell(ports, p3, 3), cell(ports, p3, 5),
	                    cell(ports, p3, 7) })
	          .join(QStringLiteral(" | ")));
	check(p8 >= 0 && cell(ports, p8, 1) == QStringLiteral("down") && cell(ports, p8, 3) == QStringLiteral("1") &&
	          cell(ports, p8, 4) == QStringLiteral("10") && cell(ports, p8, 5) == QStringLiteral("off"),
	      "  and one with no link, untagged in 1 and carrying 10 tagged",
	      QStringList({ cell(ports, p8, 1), cell(ports, p8, 3), cell(ports, p8, 4), cell(ports, p8, 5) })
	          .join(QStringLiteral(" | ")));
	check(note_of(&switches, "switch_ports_note").contains(QStringLiteral("1 neighbour")),
	      "  and how many neighbours it hears", note_of(&switches, "switch_ports_note"));

	ncfg_unifi_view unifi(&connection);
	unifi.refresh();
	unifi.wait_read();
	QTableWidget *controllers = table_in(&unifi, "unifi_table");
	const int     office = row_of(controllers, QStringLiteral("office"));
	const int     lab = row_of(controllers, QStringLiteral("lab"));
	check(office >= 0 && cell(controllers, office, 3).contains(QStringLiteral("NOT the one pinned")) &&
	          cell(controllers, office, 3).contains(QStringLiteral("sha256:bb")),
	      "a controller showing another certificate is said so, and which",
	      cell(controllers, office, 3));
	select_row(&unifi, "unifi_table", office);
	check(note_of(&unifi, "unifi_devices_note").contains(QStringLiteral("Compare it")),
	      "  and its details say to compare it before taking it", note_of(&unifi, "unifi_devices_note"));
	check(lab >= 0 && cell(controllers, lab, 2) == QStringLiteral("Network 10.1.84") &&
	          cell(controllers, lab, 3) == QStringLiteral("the one pinned"),
	      "a reached controller: its version, and the pin matches", cell(controllers, lab, 2));
	select_row(&unifi, "unifi_table", lab);
	QTableWidget *devices = table_in(&unifi, "unifi_devices");
	QTableWidget *networks = table_in(&unifi, "unifi_networks");
	QTableWidget *broadcasts = table_in(&unifi, "unifi_broadcasts");
	check(cell(devices, 0, 0) == QStringLiteral("Hall AP") && cell(devices, 0, 1) == QStringLiteral("U7 Pro") &&
	          cell(devices, 0, 3).contains(QStringLiteral("update")),
	      "  its devices, with a firmware update waiting", cell(devices, 0, 3));
	const int staff = row_of(networks, QStringLiteral("staff"));
	check(staff >= 0 && cell(networks, staff, 1) == QStringLiteral("10") &&
	          cell(networks, staff, 4) == QStringLiteral("made by netcfgd") &&
	          cell(networks, row_of(networks, QStringLiteral("Default")), 4).isEmpty(),
	      "  its networks, and which netcfgd made", cell(networks, staff, 4));
	check(cell(broadcasts, 0, 0) == QStringLiteral("Office") && cell(broadcasts, 0, 2) == QStringLiteral("staff") &&
	          cell(broadcasts, 0, 5) == QStringLiteral("the store's"),
	      "  and its WiFi broadcasts, the passphrase compared and not shown", cell(broadcasts, 0, 5));
	QTableWidget *air = table_in(&unifi, "unifi_air");
	QTableWidget *port_rows = table_in(&unifi, "unifi_ports");
	check(air && air->rowCount() == 2 && cell(air, 0, 1) == QStringLiteral("Office") &&
	          cell(air, 0, 2) == QStringLiteral("02:00:00:00:a1:20") &&
	          cell(air, 0, 3) == QStringLiteral("5 GHz") && cell(air, 0, 5) == QStringLiteral("4") &&
	          cell(air, 0, 6) == QStringLiteral("7") && cell(air, 0, 7) == QStringLiteral("12 %"),
	      "  each BSSID's WiFi network, with its radio's clients and how busy it is (10.1115)",
	      air ? cell(air, 0, 7) : QString());
	check(air && cell(air, 1, 3) == QStringLiteral("2.4 GHz") && cell(air, 1, 1).isEmpty() &&
	          cell(air, 1, 6).isEmpty() && cell(air, 1, 7).isEmpty(),
	      "  a radio with no BSSID still shown, what was not given left empty",
	      air ? cell(air, 1, 6) : QString());
	check(port_rows && port_rows->rowCount() == 3 && cell(port_rows, 0, 0) == QStringLiteral("Rack switch") &&
	          cell(port_rows, 0, 3) == QStringLiteral("up, 1000 Mbit/s") &&
	          cell(port_rows, 0, 4) == QStringLiteral("auto, 4.32 W") &&
	          cell(port_rows, 0, 5) == QStringLiteral("Default") &&
	          cell(port_rows, 0, 6) == QStringLiteral("staff") && cell(port_rows, 1, 3).isEmpty() &&
	          cell(port_rows, 1, 4) == QStringLiteral("none"),
	      "  each switch port as it stands: link, PoE and its networks",
	      port_rows ? QStringList({ cell(port_rows, 0, 3), cell(port_rows, 0, 4), cell(port_rows, 1, 3) })
	                  .join(QStringLiteral(" | "))
	            : QString());
	check(port_rows && cell(port_rows, 0, 7) == QStringLiteral("its override") &&
	          cell(port_rows, 1, 7) == QStringLiteral("Uplink trunk") &&
	          cell(port_rows, 1, 5) == QStringLiteral("Default") &&
	          cell(port_rows, 1, 6) == QStringLiteral("all but guest") &&
	          cell(port_rows, 2, 5).isEmpty() && cell(port_rows, 2, 6).isEmpty() &&
	          cell(port_rows, 2, 7).isEmpty(),
	      "  where each port's networks are from: its override, its profile, or nothing said",
	      port_rows ? QStringList({ cell(port_rows, 0, 7), cell(port_rows, 1, 7), cell(port_rows, 1, 6) })
	                  .join(QStringLiteral(" | "))
	            : QString());
	check(unifi.findChild<QWidget *>(QStringLiteral("unifi_air"))->findChildren<QPushButton *>().isEmpty() &&
	          unifi.findChild<QWidget *>(QStringLiteral("unifi_ports"))->findChildren<QPushButton *>().isEmpty(),
	      "  and nothing there writes: neither has a button");
	select_row(&unifi, "unifi_table", row_of(controllers, QStringLiteral("newer")));
	check(air && air->rowCount() == 0 && port_rows && port_rows->rowCount() == 0 &&
	          note_of(&unifi, "unifi_air_note").contains(
	              QStringLiteral("not read: Network 11.1.65 is not one this reads")),
	      "a Network the daemon does not read: no rows, and the note says so",
	      note_of(&unifi, "unifi_air_note"));
	stop_double(daemon);
}

/* ------------------------------------------------------------ a real daemon */

static QString start(QProcess *daemon, const QString &work, const QString &body,
                     const QList<QPair<QString, QString>> &drop_ins)
{
	const QString etc = work + QStringLiteral("/etc");
	const QString run = work + QStringLiteral("/run");
	const QString wpa = work + QStringLiteral("/wpa");
	QDir().mkpath(etc + QStringLiteral("/conf.d"));
	QDir().mkpath(etc + QStringLiteral("/secrets"));
	QDir().mkpath(run);
	QDir().mkpath(wpa);
	QFile conf(etc + QStringLiteral("/netcfgd.conf"));
	if (!conf.open(QIODevice::WriteOnly)) {
		return QString();
	}
	conf.write(body.toUtf8());
	conf.close();
	for (const auto &drop_in : drop_ins) {
		QFile file(etc + QStringLiteral("/conf.d/%1.conf").arg(drop_in.first));
		if (!file.open(QIODevice::WriteOnly)) {
			return QString();
		}
		file.write(drop_in.second.toUtf8());
	}

	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), wpa);
	daemon->setProcessEnvironment(environment);
	daemon->setProcessChannelMode(QProcess::ForwardedErrorChannel);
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

static ncfg_managed_switch_row switch_named(ncfg_connection *connection, const QString &name)
{
	QList<ncfg_managed_switch_row> rows;
	QString                        error;
	connection->managed_switches(&rows, &error);
	for (const ncfg_managed_switch_row &row : rows) {
		if (row.name == name) {
			return row;
		}
	}
	return ncfg_managed_switch_row();
}

static ncfg_unifi_row controller_named(ncfg_connection *connection, const QString &name)
{
	QList<ncfg_unifi_row> rows;
	QString               error;
	connection->unifis(&rows, &error);
	for (const ncfg_unifi_row &row : rows) {
		if (row.name == name) {
			return row;
		}
	}
	return ncfg_unifi_row();
}

/* Save, waited for: "saved" where it went through, else the note. */
template <typename dialog_t>
static QString save(dialog_t *dialog, const char *button, const char *note)
{
	QDialog *window = dialog;
	window->findChild<QPushButton *>(QString::fromLatin1(button))->click();
	dialog->wait_write();
	if (window->result() == QDialog::Accepted && !dialog->outcome().isEmpty()) {
		return QStringLiteral("saved");
	}
	auto *label = window->findChild<QLabel *>(QString::fromLatin1(note));
	return label ? label->text() : QStringLiteral("<no note>");
}

static void set_cell(QTableWidget *table, int row, int column, const QString &text)
{
	if (!table->item(row, column)) {
		table->setItem(row, column, new QTableWidgetItem());
	}
	table->item(row, column)->setText(text);
}

/* A self-signed certificate and a TLS server on PORT that takes two
 * connections; the SHA-256 of its DER leaf, or empty where openssl is not
 * here to make one. */
static QString tls_server(QProcess *server, const QString &work, int port)
{
	const QString openssl = QStandardPaths::findExecutable(QStringLiteral("openssl"));
	if (openssl.isEmpty()) {
		return QString();
	}
	const QString key = work + QStringLiteral("/tls.key");
	const QString pem = work + QStringLiteral("/tls.pem");
	if (QProcess::execute(openssl, { QStringLiteral("req"), QStringLiteral("-x509"), QStringLiteral("-newkey"),
	                                 QStringLiteral("ec"), QStringLiteral("-pkeyopt"),
	                                 QStringLiteral("ec_paramgen_curve:prime256v1"), QStringLiteral("-nodes"),
	                                 QStringLiteral("-subj"), QStringLiteral("/CN=switch-tab"),
	                                 QStringLiteral("-days"), QStringLiteral("1"), QStringLiteral("-keyout"), key,
	                                 QStringLiteral("-out"), pem }) != 0) {
		return QString();
	}
	QProcess der;
	der.start(openssl, { QStringLiteral("x509"), QStringLiteral("-in"), pem, QStringLiteral("-outform"),
	                     QStringLiteral("DER") });
	if (!der.waitForFinished(10000)) {
		return QString();
	}
	const QByteArray leaf = der.readAllStandardOutput();
	server->setProcessChannelMode(QProcess::SeparateChannels);
	server->start(openssl, { QStringLiteral("s_server"), QStringLiteral("-quiet"), QStringLiteral("-naccept"),
	                         QStringLiteral("2"), QStringLiteral("-accept"),
	                         QStringLiteral("127.0.0.1:%1").arg(port), QStringLiteral("-cert"), pem,
	                         QStringLiteral("-key"), key });
	if (!server->waitForStarted(5000)) {
		return QString();
	}
	QThread::msleep(500);
	return QStringLiteral("sha256:") +
	       QString::fromLatin1(QCryptographicHash::hash(leaf, QCryptographicHash::Sha256).toHex());
}

static void against_a_daemon(const QTemporaryDir &dir)
{
	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "switch_tab: skipping the daemon's half: %s is not built\n", NETCFGD_BINARY);
		return;
	}
	QProcess      daemon;
	const QString hand_block = QStringLiteral(
	    "global { control { root = \"any\" } }\n"
	    "managed_switch \"hand\" { address = \"127.0.0.3\"; snmp { version = \"2c\"; "
	    "community_secret = \"@secret:hand\" } }\n");
	const QString core_block = QStringLiteral(
	    "managed_switch \"core\" {\n\taddress = \"127.0.0.1\"\n"
	    "\tsnmp { port = 9; user = \"netcfgd\"; auth_secret = \"@secret:core-auth\"; "
	    "privacy_secret = \"@secret:core-privacy\" }\n"
	    "\tuplinks = [\"p1\"]\n\tvlans = [\"1: p1 p2 p3\"]\n"
	    "\tport \"p2\" { alias = \"desk\"; poe = false }\n}\n");
	const QString office_block = QStringLiteral(
	    "unifi \"office\" {\n\turl = \"https://127.0.0.1:9\"\n"
	    "\tapi_key = \"@secret:unifi-key\"\n"
	    "\tcertificate = \"sha256:3b1f00112233445566778899aabbccddeeff00112233445566778899aabbccdd\"\n"
	    "\tvlan \"staff\" { id = 10 }\n"
	    "\taccess_point \"Office\" { vlan = \"staff\"; wifi { psk = \"@secret:office-psk\" } }\n}\n");
	QList<QPair<QString, QString>> drop_ins;
	drop_ins << qMakePair(QStringLiteral("managed_switch-core"), core_block)
	         << qMakePair(QStringLiteral("unifi-office"), office_block);
	const QString socket = start(&daemon, dir.path() + QStringLiteral("/d"), hand_block, drop_ins);
	ncfg_connection connection;
	QString         error;
	if (socket.isEmpty() || !connection.open(socket, &error)) {
		check(false, "the daemon starts", error);
		daemon.kill();
		daemon.waitForFinished(2000);
		return;
	}

	/* 10.778: a block written by hand is shown, never saved over. */
	{
		ncfg_switches_view view(&connection);
		view.refresh();
		view.wait_read();
		check(view.written_by_hand(QStringLiteral("hand")) && !view.written_by_hand(QStringLiteral("core")),
		      "a switch written in netcfgd.conf is by hand, one in its drop-in is not");
		QTableWidget *list = table_in(&view, "switches_table");
		list->selectRow(row_of(list, QStringLiteral("hand")));
		bool read_only = false;
		QTimer::singleShot(200, [&read_only]() {
			if (auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget())) {
				auto *save = dialog->findChild<QPushButton *>(QStringLiteral("switch_save_button"));
				read_only = dialog->findChild<QLabel *>(QStringLiteral("hand_written")) && save &&
				            !save->isVisibleTo(dialog);
				dialog->reject();
			}
		});
		view.findChild<QPushButton *>(QStringLiteral("edit_switch"))->click();
		check(read_only, "  and opens to be read, with no Save");
	}

	ncfg_managed_switch_row core = switch_named(&connection, QStringLiteral("core"));
	check(core.vlans == QStringList({ QStringLiteral("1: p1 p2 p3") }) && core.ports.size() == 1 &&
	          core.ports.at(0).alias == QStringLiteral("desk") && core.ports.at(0).poe == 0 &&
	          core.auth_secret == QStringLiteral("@secret:core-auth"),
	      "a switch block reads back, its secrets by reference", core.vlans.join(QLatin1Char(';')));
	{
		ncfg_switch_dialog dialog(&connection, core, {});
		check(dialog.findChild<QLineEdit *>(QStringLiteral("switch_name"))->isReadOnly(),
		      "  its name is fixed, since the drop-in is named by it");
		check(save(&dialog, "switch_save_button", "switch_note") == QStringLiteral("saved"),
		      "  and it saves unchanged");
	}
	const ncfg_managed_switch_row again = switch_named(&connection, QStringLiteral("core"));
	check(again.vlans == core.vlans && again.ports.size() == 1 && again.ports.at(0).alias == QStringLiteral("desk") &&
	          again.uplinks == core.uplinks && again.snmp_user == core.snmp_user && again.port == 9,
	      "  and netcfgd compiles back the same switch", again.vlans.join(QLatin1Char(';')));

	{
		ncfg_switch_dialog dialog(&connection, again, {});
		auto              *vlans = dialog.findChild<QTableWidget *>(QStringLiteral("switch_vlans"));
		auto              *ports = dialog.findChild<QTableWidget *>(QStringLiteral("switch_ports"));
		dialog.findChild<QPushButton *>(QStringLiteral("switch_vlan_add"))->click();
		set_cell(vlans, vlans->rowCount() - 1, 0, QStringLiteral("10"));
		set_cell(vlans, vlans->rowCount() - 1, 1, QStringLiteral("staff"));
		check(save(&dialog, "switch_save_button", "switch_note").contains(QStringLiteral("VLAN 10 has no port")),
		      "a VLAN no port is in, said to exist, is refused by the dialog");
		const int p3 = row_of(ports, QStringLiteral("p3"));
		set_cell(ports, p3, 2, QStringLiteral("20"));
		check(save(&dialog, "switch_save_button", "switch_note").contains(QStringLiteral("not a VLAN this block sets")),
		      "  and so is a port carrying a VLAN the block does not set");
		set_cell(ports, p3, 2, QString());
		set_cell(ports, p3, 1, QStringLiteral("10"));
		set_cell(ports, row_of(ports, QStringLiteral("p1")), 2, QStringLiteral("10"));
		check(save(&dialog, "switch_save_button", "switch_note") == QStringLiteral("saved"),
		      "p3 moved untagged into a new VLAN 10, p1 carrying it tagged, saves");
	}
	const ncfg_managed_switch_row moved = switch_named(&connection, QStringLiteral("core"));
	check(moved.vlans == QStringList({ QStringLiteral("1: p1 p2"), QStringLiteral("10: p3 p1t") }) &&
	          moved.vlan_names == QStringList({ QStringLiteral("10: staff") }),
	      "  and reads back as the block's VLAN lines, named",
	      moved.vlans.join(QLatin1Char(';')) + QStringLiteral(" / ") + moved.vlan_names.join(QLatin1Char(';')));

	{
		ncfg_switch_dialog dialog(&connection, ncfg_managed_switch_row(), { QStringLiteral("edge-auth") });
		dialog.findChild<QLineEdit *>(QStringLiteral("switch_name"))->setText(QStringLiteral("edge"));
		dialog.findChild<QLineEdit *>(QStringLiteral("switch_address"))->setText(QStringLiteral("127.0.0.2"));
		dialog.findChild<QLineEdit *>(QStringLiteral("switch_user"))->setText(QStringLiteral("netcfgd"));
		auto *auth = dialog.findChild<QComboBox *>(QStringLiteral("switch_auth_secret"));
		auth->setEditText(QStringLiteral("edge-auth"));
		auto *privacy = dialog.findChild<QComboBox *>(QStringLiteral("switch_privacy"));
		privacy->setCurrentIndex(privacy->findData(QStringLiteral("none")));
		check(save(&dialog, "switch_save_button", "switch_note") == QStringLiteral("saved"),
		      "a new switch saves, its credential named from the store");
	}
	const ncfg_managed_switch_row edge = switch_named(&connection, QStringLiteral("edge"));
	check(edge.auth_secret == QStringLiteral("@secret:edge-auth") && edge.snmp_privacy == QStringLiteral("none"),
	      "  and reads back with its secret a reference", edge.auth_secret);
	check(connection.config_delete(QStringLiteral("managed_switch-edge"), &error) &&
	          switch_named(&connection, QStringLiteral("edge")).name.isEmpty(),
	      "  and its drop-in is what its delete takes away", error);

	/* The controller. */
	ncfg_unifi_row office = controller_named(&connection, QStringLiteral("office"));
	check(office.access_points.size() == 1 && office.access_points.at(0).passphrase == QStringLiteral("@secret:office-psk") &&
	          office.vlans.size() == 1 && office.vlans.at(0).id == 10,
	      "a unifi block reads back, its passphrase by reference");
	{
		ncfg_unifi_dialog dialog(&connection, office, {});
		auto             *vlans = dialog.findChild<QTableWidget *>(QStringLiteral("unifi_vlans"));
		set_cell(vlans, 0, 1, QStringLiteral("4090"));
		check(save(&dialog, "unifi_save", "unifi_note").contains(QStringLiteral("2 to 4009")),
		      "  a VLAN UniFi cannot have is refused by the dialog");
		set_cell(vlans, 0, 1, QStringLiteral("10"));
		ncfg_unifi_access_point_row guest;
		guest.name = QStringLiteral("Guest");
		guest.security = QStringLiteral("owe");
		guest.bands = { QStringLiteral("5") };
		guest.hidden = 0;
		dialog.add_access_point(guest);
		check(save(&dialog, "unifi_save", "unifi_note") == QStringLiteral("saved"),
		      "  and with an OWE network added it saves");
	}
	office = controller_named(&connection, QStringLiteral("office"));
	bool guest_back = false;
	for (const ncfg_unifi_access_point_row &point : office.access_points) {
		guest_back = guest_back || (point.name == QStringLiteral("Guest") && point.security == QStringLiteral("owe") &&
		                            point.bands == QStringList({ QStringLiteral("5") }) && point.hidden == 0 &&
		                            point.fast_roaming == -1);
	}
	check(office.access_points.size() == 2 && guest_back,
	      "  and reads back with both, what it leaves left to the controller");

	{
		ncfg_unifi_dialog dialog(&connection, office, {});
		dialog.findChild<QPushButton *>(QStringLiteral("unifi_ask_certificate"))->click();
		dialog.wait_write();
		const QString said = dialog.findChild<QLabel *>(QStringLiteral("unifi_offer"))->text();
		check(said.startsWith(QStringLiteral("No certificate")) &&
		          !dialog.findChild<QPushButton *>(QStringLiteral("unifi_take_certificate"))->isVisibleTo(&dialog),
		      "asking a port nothing answers gives no certificate, and nothing to take", said);
	}
	QProcess      server;
	const int     port = 20000 + (int)(getpid() % 20000);
	const QString expected = tls_server(&server, dir.path(), port);
	if (expected.isEmpty()) {
		fprintf(stderr, "switch_tab: skipping the certificate from a TLS server: no openssl\n");
	} else {
		ncfg_unifi_dialog dialog(&connection, office, {});
		dialog.findChild<QLineEdit *>(QStringLiteral("unifi_url"))
		    ->setText(QStringLiteral("https://127.0.0.1:%1").arg(port));
		dialog.findChild<QPushButton *>(QStringLiteral("unifi_ask_certificate"))->click();
		dialog.wait_write();
		const QString said = dialog.findChild<QLabel *>(QStringLiteral("unifi_offer"))->text();
		auto         *take = dialog.findChild<QPushButton *>(QStringLiteral("unifi_take_certificate"));
		check(said.contains(expected) && said.contains(QStringLiteral("Compare it")) && take->isVisibleTo(&dialog),
		      "the certificate a TLS server shows is offered, to compare before taking", said);
		take->click();
		check(dialog.findChild<QLineEdit *>(QStringLiteral("unifi_certificate"))->text() == expected,
		      "  and taken into the form only when asked");
		server.kill();
		server.waitForFinished(2000);
	}
	daemon.kill();
	daemon.waitForFinished(2000);
}

int main(int argc, char **argv)
{
	QTemporaryDir dir;
	setenv("XDG_RUNTIME_DIR", qPrintable(dir.path()), 1);
	setenv("XDG_DATA_HOME", qPrintable(dir.path()), 1);
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	{
		/* The double's socket is not a run directory's, so nothing looks for
		 * a fuzznet beside it. */
		setenv("NCFG_RUN_DIR", qPrintable(dir.path()), 1);
		against_the_double(dir);
		unsetenv("NCFG_RUN_DIR");
	}
	against_a_daemon(dir);

	fprintf(stderr, "switch_tab: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
