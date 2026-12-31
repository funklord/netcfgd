/*
 * wifi_code.cpp -- a network shared as a code, and one taken from a code
 * (project.md 10.1156).
 *
 * Shared: what the dialog draws is grabbed off the screen and read back by the
 * recogniser a phone build uses, so the check is of the picture and not of the
 * text behind it. Refused: a second daemon with the same store gives this caller
 * every tier but `root`, and nothing is drawn, the daemon's own words standing
 * where the code would have (0328).
 *
 * Taken: a code fills in the form and adds nothing. What is asserted there is the
 * directory: no file until somebody presses Add.
 *
 * HOW IT STOPS: two daemons, one after the other, each killed at the end of its
 * half; the wait for a socket is bounded at ten seconds, and a dialog is closed
 * by a timer that fires once.
 */

#include "../src/add_network_dialog.h"
#include "../src/ncfg_connection.h"
#include "../src/wifi_code_dialog.h"
#include "../src/wifi_view.h"
#include "../src/phone/scan_dialog.h"

#include <gui/qr_frame.h>
#include <gui/qr_view.h>

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QProcess>
#include <QPushButton>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <cstdio>
#include <functional>
#include <unistd.h>

static int failures;

static void check(bool condition, const char *what, const QString &got = QString())
{
	fprintf(stderr, "wifi_code: %-66s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		fprintf(stderr, "              got: %s\n", qPrintable(got));
		failures++;
	}
}

static bool write_file(const QString &path, const QByteArray &text)
{
	QFile file(path);
	return file.open(QIODevice::WriteOnly) && file.write(text) == text.size() &&
	       file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
}

/* What a camera would read off `widget`. */
static QByteArray read_off(QWidget *widget)
{
	fzn_qr_frame_reader reader;
	return reader.read(widget->grab().toImage(), 4096);
}

static QImage picture_of(const char *text)
{
	fzn_qr_view view;
	view.show_text(QString::fromUtf8(text), FZN_QR_LEVEL_M);
	view.resize(view.preferred_side() * 2, view.preferred_side() * 2);
	return view.grab().toImage();
}

/* Once the dialog called `T` is up, `look` at it and close it. */
template <typename T>
static void on_dialog(const std::function<void(T *)> &look)
{
	QTimer::singleShot(0, [look]() {
		for (QWidget *widget : QApplication::topLevelWidgets()) {
			if (T *dialog = qobject_cast<T *>(widget)) {
				if (dialog->isVisible()) {
					look(dialog);
					dialog->reject();
				}
			}
		}
	});
}

struct daemon_run {
	QTemporaryDir   work;
	QProcess        process;
	ncfg_connection connection;
	QString         etc = work.path() + QStringLiteral("/etc");

	bool start(const char *tiers)
	{
		const QString run = work.path() + QStringLiteral("/run");
		const QString wpa = work.path() + QStringLiteral("/wpa");
		QDir().mkpath(etc + QStringLiteral("/secrets"));
		QDir().mkpath(etc + QStringLiteral("/conf.d"));
		QDir().mkpath(run);
		QDir().mkpath(wpa);
		QFile::setPermissions(etc + QStringLiteral("/secrets"),
		    QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
		if (!write_file(etc + QStringLiteral("/netcfgd.conf"),
		        QByteArray("global { control { ") + tiers + " } }\n"
		        "network \"Guest\" { wifi { psk = \"@secret:guest\" } }\n"
		        "network \"Attic\" { \n\thidden = true\n\twifi { open = true }\n}\n"
		        "device wlan0 { }\n"
		        "access_point \"Cafe\" {\n\tdevice = \"wlan0\"\n"
		        "\twifi {\n\t\tpsk = \"@secret:cafe\"\n\t\tproto = \"wpa2\"\n\t}\n"
		        "\tkey \"ann\" { passphrase = \"@secret:ann\" }\n}\n") ||
		    !write_file(etc + QStringLiteral("/secrets/guest"), "cafe:au;lait") ||
		    !write_file(etc + QStringLiteral("/secrets/cafe"), "served here") ||
		    !write_file(etc + QStringLiteral("/secrets/ann"), "anns own one")) {
			return false;
		}
		QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
		environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
		environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
		// The control directory too, or the daemon sweeps the host's (0224).
		environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), wpa);
		process.setProcessEnvironment(environment);
		process.setStandardErrorFile(work.path() + QStringLiteral("/log"));
		process.start(QStringLiteral(NETCFGD_BINARY), { QStringLiteral("--no-apply-on-start") });
		QElapsedTimer waited;
		waited.start();
		while (!QFile::exists(run + QStringLiteral("/fuzznet.sock")) && waited.elapsed() < 10000) {
			QThread::msleep(50);
		}
		QString error;
		if (!connection.open(run + QStringLiteral("/netcfgd.sock"), &error)) {
			fprintf(stderr, "wifi_code: could not connect: %s\n", qPrintable(error));
			return false;
		}
		return true;
	}
	~daemon_run()
	{
		process.terminate();
		if (!process.waitForFinished(5000)) {
			process.kill();
			process.waitForFinished(2000);
		}
	}
};

static void wait_for(ncfg_wifi_view &view)
{
	QElapsedTimer waited;
	view.refresh();
	waited.start();
	while (view.reading() && waited.elapsed() < 10000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
}

/* Choose `name` in the table called `table` and press `button`; what the share
 * dialog then shows, as a camera and as an eye would have it. */
static bool share(ncfg_wifi_view &view, const char *table, const char *name, const char *button,
                  QByteArray *code, QString *note, int which = -1)
{
	auto *rows = view.findChild<QTableWidget *>(QString::fromLatin1(table));
	auto *press = view.findChild<QPushButton *>(QString::fromLatin1(button));
	bool  seen = false;

	code->clear();
	note->clear();
	if (!rows || !press) {
		return false;
	}
	for (int row = 0; row < rows->rowCount(); row++) {
		if (rows->item(row, 0) && rows->item(row, 0)->text() == QLatin1String(name)) {
			rows->selectRow(row);
		}
	}
	on_dialog<ncfg_wifi_code_dialog>([&](ncfg_wifi_code_dialog *dialog) {
		if (auto *choice = dialog->findChild<QComboBox *>(QStringLiteral("code_which"))) {
			if (which >= 0) {
				choice->setCurrentIndex(which);
			}
		}
		if (dialog->shown()) {
			*code = read_off(dialog);
		}
		*note = dialog->findChild<QLabel *>(QStringLiteral("code_note"))->text();
		seen = true;
	});
	press->click();
	return seen;
}

static void take(ncfg_wifi_view &view, const QByteArray &code,
                 const std::function<void(ncfg_add_network_dialog *)> &look, bool *seen)
{
	*seen = false;
	on_dialog<ncfg_add_network_dialog>([&](ncfg_add_network_dialog *dialog) {
		*seen = true;
		look(dialog);
	});
	view.take_code(code);
	QCoreApplication::processEvents();
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "wifi_code: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}
	QByteArray code;
	QString    note;
	{
		daemon_run held;
		if (!held.start("root = \"any\"")) {
			return 1;
		}
		ncfg_wifi_view view(&held.connection);
		view.show();
		wait_for(view);
		auto *button = view.findChild<QPushButton *>(QStringLiteral("code_saved"));
		check(button && !button->isEnabled(), "with nothing chosen there is nothing to share");
		check(share(view, "saved_networks", "Guest", "code_saved", &code, &note) &&
		          code == "WIFI:T:WPA;S:Guest;P:cafe\\:au\\;lait;;",
		    "a saved network is drawn, and reads back with its passphrase", QString::fromUtf8(code) + note);
		check(note.contains(QStringLiteral("has that too")) && !note.contains(QStringLiteral("lait")),
		    "and it says so, and does not spell it out", note);
		check(share(view, "saved_networks", "Attic", "code_saved", &code, &note) &&
		          code == "WIFI:T:nopass;S:Attic;H:true;;",
		    "a hidden open one says both", QString::fromUtf8(code) + note);
		check(share(view, "access_points", "Cafe", "code_access_point", &code, &note) &&
		          code == "WIFI:T:WPA;S:Cafe;P:served here;;",
		    "an access point this machine runs is one too", QString::fromUtf8(code) + note);
		check(share(view, "access_points", "Cafe", "code_access_point", &code, &note, 1) &&
		          code == "WIFI:T:WPA;S:Cafe;P:anns own one;;",
		    "and a password of its own, chosen", QString::fromUtf8(code) + note);

		const auto passphrase = [](QWidget *dialog) {
			for (QLineEdit *field : dialog->findChildren<QLineEdit *>()) {
				if (field->echoMode() == QLineEdit::Password) {
					return field->text();
				}
			}
			return QStringLiteral("<no field>");
		};
		const auto says = [](QWidget *dialog, const QString &text) {
			for (QLabel *label : dialog->findChildren<QLabel *>()) {
				if (label->text() == text) {
					return true;
				}
			}
			return false;
		};
		const auto generation = [](QWidget *dialog) {
			auto *choice = dialog->findChild<QComboBox *>();
			return choice ? choice->currentData().toString() : QStringLiteral("<none>");
		};
		bool seen = false;
		take(view, "WIFI:T:WPA;S:Upstairs;P:a\\;b c d e;H:true;;", [&](ncfg_add_network_dialog *dialog) {
			check(says(dialog, QStringLiteral("Upstairs")) &&
			          passphrase(dialog) == QStringLiteral("a;b c d e") && generation(dialog).isEmpty() &&
			          dialog->findChild<QCheckBox *>(QStringLiteral("hidden"))->isChecked(),
			    "a code fills in the name, the passphrase and that it is hidden", passphrase(dialog));
		}, &seen);
		check(seen, "in the form somebody presses Add in");
		check(QDir(held.etc + QStringLiteral("/conf.d")).entryList(QDir::Files).isEmpty(),
		    "and nothing is written until they do");
		take(view, "WIFI:T:SAE;S:Three;P:12345678;;", [&](ncfg_add_network_dialog *dialog) {
			check(generation(dialog) == QStringLiteral("wpa3"), "WPA3's says WPA3 only", generation(dialog));
		}, &seen);
		check(seen, "and is a form too");
		take(view, QByteArray("WIFI:T:nopass;S:<b>\xff;;"), [&](ncfg_add_network_dialog *dialog) {
			check(says(dialog, QStringLiteral("hex:3c623eff")) &&
			          passphrase(dialog) == QStringLiteral("<no field>"),
			    "a name that is no text is shown as its bytes, and an open one asks for nothing");
		}, &seen);
		check(seen, "and is a form as well");
		QString said;
		QObject::connect(&view, &ncfg_wifi_view::reported, [&said](const QString &text) { said = text; });
		take(view, "WIFI:T:WPA2-EAP;S:work;E:PEAP;P:x;;", [](ncfg_add_network_dialog *) {}, &seen);
		check(!seen && said.contains(QStringLiteral("802.1X")), "a login's is refused in words, with no form",
		    said);
	}
	{
		ncfg_scan_dialog dialog;
		auto            *say = dialog.findChild<QLabel *>(QStringLiteral("scan_note"));
		check(!dialog.take_picture(QImage(320, 240, QImage::Format_Grayscale8)) && dialog.code().isEmpty(),
		    "a picture of nothing is no code");
		check(!dialog.take_picture(picture_of("https://example.org/")) &&
		          say->text().contains(QStringLiteral("something else")),
		    "one of something else is said to be, and looked past", say->text());
		check(!dialog.take_picture(picture_of("WIFI:T:WPA2-EAP;S:work;E:PEAP;P:x;;")) &&
		          say->text().contains(QStringLiteral("802.1X")),
		    "a login's in its own words", say->text());
		check(dialog.take_picture(picture_of("WIFI:T:WPA;S:Guest;P:12345678;;")) &&
		          dialog.code() == "WIFI:T:WPA;S:Guest;P:12345678;;" && dialog.result() == QDialog::Accepted,
		    "and a network's ends it", QString::fromUtf8(dialog.code()));
	}
	if (geteuid() == 0) {
		fprintf(stderr, "wifi_code: skipping the refusal: root is refused nothing\n");
	} else {
		daemon_run below;
		if (!below.start("root = \"root\"; laptop = \"any\"; view = \"any\"")) {
			return 1;
		}
		ncfg_wifi_view view(&below.connection);
		view.show();
		wait_for(view);
		check(share(view, "saved_networks", "Guest", "code_saved", &code, &note) && code.isEmpty() &&
		          note.contains(QStringLiteral("not permitted")),
		    "without `root` nothing is drawn, and the daemon says why", QString::fromUtf8(code) + note);
		check(share(view, "access_points", "Cafe", "code_access_point", &code, &note, 1) && code.isEmpty() &&
		          note.contains(QStringLiteral("not permitted")),
		    "nor for an access point's own password", QString::fromUtf8(code) + note);
		check(share(view, "saved_networks", "Attic", "code_saved", &code, &note) && !code.isEmpty(),
		    "and one with no passphrase still is", note);
	}
	if (failures) {
		fprintf(stderr, "wifi_code: %d check(s) failed\n", failures);
		return 1;
	}
	fprintf(stderr, "wifi_code: all checks passed\n");
	return 0;
}
