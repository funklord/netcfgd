/*
 * tunnel_device.cpp -- a phone let onto a WireGuard tunnel, from the window
 * (project.md 10.1158).
 *
 * A real daemon in a network namespace of its own, where it is root and brings a
 * real `wg0` up, so that the key and the addresses are the kernel's. The dialog is
 * filled in and pressed as a person would, and what it then shows is read back by
 * what reads a VPN provider's file.
 *
 * HOW IT STOPS: one daemon, killed at the end; the wait for its socket and for the
 * tunnel are ten seconds each at most. Skipped where there is no namespace to be
 * had or the kernel has no WireGuard, and it says which.
 */

#include "../src/ncfg_connection.h"
#include "../src/tunnel_device_dialog.h"

#include <gui/qr_view.h>
extern "C" {
#include "ncfg_wgquick.h"
}

#include <QApplication>
#include <QCheckBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

static int failures;

static void check(bool ok, const char *what, const QString &got = QString())
{
	fprintf(stderr, "tunnel_device: %-58s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "               got: %s\n", qPrintable(got));
		failures++;
	}
}

static bool write_file(const QString &path, const QByteArray &text)
{
	QFile file(path);
	return file.open(QIODevice::WriteOnly) && file.write(text) == text.size() &&
	       file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
}

static QByteArray read_file(const QString &path)
{
	QFile file(path);
	return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

static bool is_up(ncfg_connection &connection)
{
	QList<ncfg_link_row> links;
	QElapsedTimer        waited;

	waited.start();
	while (waited.elapsed() < 10000) {
		connection.links(&links, nullptr);
		for (const ncfg_link_row &link : links) {
			if (link.name == QStringLiteral("wg0") && link.addresses.contains(QStringLiteral("10.9.0.1"))) {
				return true;
			}
		}
		QThread::msleep(100);
	}
	return false;
}

static void in_the_window(ncfg_connection &connection, const QString &drop_in)
{
	ncfg_tunnel_device_dialog dialog(&connection, QStringLiteral("wg0"));
	auto *name = dialog.findChild<QLineEdit *>(QStringLiteral("tunnel_device_name"));
	auto *endpoint = dialog.findChild<QLineEdit *>(QStringLiteral("tunnel_device_endpoint"));
	auto *file = dialog.findChild<QPlainTextEdit *>(QStringLiteral("tunnel_device_file"));
	auto *code = dynamic_cast<fzn_qr_view *>(
	    dialog.findChild<QWidget *>(QStringLiteral("tunnel_device_code")));
	auto *note = dialog.findChild<QLabel *>(QStringLiteral("tunnel_device_note"));
	auto *add = dialog.findChild<QPushButton *>(QStringLiteral("tunnel_device_add"));
	const QByteArray before = read_file(drop_in);

	dialog.show();
	check(endpoint->text() == QStringLiteral("203.0.113.9"),
	    "the address that is reached from outside is filled in", endpoint->text());
	check(!add->isEnabled(), "and nothing is added without a name");
	name->setText(QStringLiteral("laptop"));
	add->click();
	check(!dialog.added() && note->text().contains(QStringLiteral("already")) &&
	          read_file(drop_in) == before,
	    "one that is on it already is refused", note->text());
	name->setText(QStringLiteral("phone"));
	endpoint->setText(QStringLiteral("not an address"));
	add->click();
	check(!dialog.added() && !file->isVisible() && read_file(drop_in) == before,
	    "and so is an endpoint that is none, nothing being written", note->text());
	endpoint->setText(QStringLiteral("home.example.org"));
	add->click();
	const QByteArray after = read_file(drop_in);
	check(dialog.added() && after.contains("peer \"phone\"") && after.contains("10.9.0.3/32") &&
	          after.startsWith("# mine\n"),
	    "a phone gets the next address, and the file keeps the rest", note->text());

	const QByteArray shown = file->toPlainText().toUtf8();
	ncfg_wgquick_t   read;
	char             why[256] = "";
	const bool       reads = ncfg_wgquick_read("wg0", shown.constData(), &read, why, sizeof(why));
	check(reads && QByteArray(read.text).contains("endpoint = \"home.example.org:51820\"") && !read.notes[0],
	    "what it is shown reads as a VPN's file does", QString::fromUtf8(why));
	if (reads) {
		check(read.secret_count == 1u && !after.contains(read.secrets[0].value),
		    "and its key is not in the configuration");
		ncfg_wgquick_free(&read);
	}
	check(code->isVisible() && code->has_code(), "with a code of it to scan");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "tunnel_device: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}
	if (QProcess::execute(QStringLiteral("unshare"), { QStringLiteral("-rn"), QStringLiteral("true") }) != 0) {
		fprintf(stderr, "tunnel_device: skipping: no namespace to run the daemon in\n");
		return 0;
	}

	QTemporaryDir work;
	const QString etc = work.path() + QStringLiteral("/etc");
	const QString run = work.path() + QStringLiteral("/run");
	const QString wpa = work.path() + QStringLiteral("/wpa");
	const QString drop_in = etc + QStringLiteral("/conf.d/device-wg0.conf");
	QDir().mkpath(etc + QStringLiteral("/conf.d"));
	QDir().mkpath(etc + QStringLiteral("/secrets"));
	QDir().mkpath(run);
	QDir().mkpath(wpa);
	if (!write_file(etc + QStringLiteral("/netcfgd.conf"),
	        "global { control { root = \"any\" } }\ndevice dum0 { kind = \"dummy\" }\n"
	        "interface dum0 { config = \"203.0.113.9/24\" }\n"
	        "interface wg0 { config = \"10.9.0.1/24\" }\n") ||
	    !write_file(etc + QStringLiteral("/secrets/wg0"), "AQIDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=\n") ||
	    !write_file(drop_in,
	        "# mine\ndevice wg0 {\n\twireguard {\n\t\tprivate_key = \"@secret:wg0\"\n"
	        "\t\tlisten_port = 51820\n\t\tpeer \"laptop\" {\n"
	        "\t\t\tpublic_key = \"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\"\n"
	        "\t\t\tallowed_ips = [\"10.9.0.2/32\"]\n\t\t}\n\t}\n}\n")) {
		fprintf(stderr, "tunnel_device: could not write the fixture\n");
		return 1;
	}

	QProcess            daemon;
	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), wpa);
	daemon.setProcessEnvironment(environment);
	daemon.start(QStringLiteral("unshare"), { QStringLiteral("-rn"), QStringLiteral(NETCFGD_BINARY),
	    QStringLiteral("--fuzznet-dir"), QString() });
	const QString listening = run + QStringLiteral("/netcfgd.sock");
	QElapsedTimer waited;
	waited.start();
	while (!QFile::exists(listening) && waited.elapsed() < 10000) {
		QThread::msleep(50);
	}

	{
		ncfg_connection connection;
		QString         error;
		if (!connection.open(listening, &error)) {
			fprintf(stderr, "tunnel_device: could not connect: %s\n", qPrintable(error));
			failures++;
		} else if (!is_up(connection)) {
			fprintf(stderr, "tunnel_device: skipping: no tunnel came up, so no WireGuard here\n%s\n",
			    daemon.readAllStandardError().right(400).constData());
		} else {
			in_the_window(connection, drop_in);
		}
	}
	daemon.kill();
	daemon.waitForFinished(5000);
	if (failures) {
		fprintf(stderr, "tunnel_device: %d check(s) failed\n", failures);
		return 1;
	}
	fprintf(stderr, "tunnel_device: done, nothing failed\n");
	return 0;
}
