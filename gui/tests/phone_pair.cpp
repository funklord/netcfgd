/*
 * phone_pair.cpp -- the phone's first screen, on real nodes (doc/journal.md 10.720,
 * 10.1122).
 *
 * WHY THIS EXISTS
 *   Everything a phone does hangs off this screen, and the camera is the one
 *   part that needs a phone. So the rest is held here: a code as a host draws
 *   it is read back from an image, at a width whose rows are padded; a code
 *   nobody issued is refused and never reaches the node; and a code taken by
 *   the view joins a real node, started the way the app starts it, to a
 *   real host, ending in `paired` with the host's key. The joining is fuzznet's view, under
 *   netcfgd's page; what is held here is what netcfgd relies on of it, and that
 *   the page asks the node off the window's thread (10.1104).
 *
 * HOW IT STOPS
 *   Every wait is a bounded event loop or a count of looks. The host is under
 *   `timeout` and killed at the end, and the phone's node is this process's
 *   child. The directory is a QTemporaryDir, removed on the way out.
 *
 *   No ncfg built: it says so and fails, since `make -C c` is what makes
 *   one, and a screen not tested is no pass.
 */

#include "../src/another_host_dialog.h"
#include "../src/pair_code.h"
#include "../src/phone/pair_page.h"
#include "../src/layout.h"
#include "../src/phone/phone_host.h"
#include <gui/pair_view.h>
#include <gui/qr_frame.h>
extern "C" {
#include "ncfg_fuzznet.h"
}

#include <qtkit/qtkit_fit.h>
#include <qtkit/qtkit_sheet.h>

#include <QApplication>
#include <QDialog>
#include <QFormLayout>
#include <QMessageBox>
#include <QScreen>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QProcess>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <functional>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

extern "C" {
#include "qr/qr.h"
}

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "%-68s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

/* A code as `ncfg pair` draws one, `scale` pixels a module, with its quiet
 * zone, onto a white page `extra` wider. */
static QImage drawn(const QByteArray &text, int scale, int extra)
{
	std::vector<uint8_t> modules(32768);
	size_t               size = 0;

	if (fzn_qr_encode(text.constData(), (size_t)text.size(), FZN_QR_LEVEL_L, modules.data(),
	                  modules.size(), &size) != FZN_QR_OK) {
		return QImage();
	}
	const int side = ((int)size + 2 * (int)FZN_QR_QUIET) * scale;
	QImage    image(side + extra, side, QImage::Format_RGB32);

	image.fill(Qt::white);
	for (int y = 0; y < (int)size; y++) {
		for (int x = 0; x < (int)size; x++) {
			if (!modules[(size_t)y * size + (size_t)x]) {
				continue;
			}
			for (int dy = 0; dy < scale; dy++) {
				for (int dx = 0; dx < scale; dx++) {
					image.setPixelColor((x + (int)FZN_QR_QUIET) * scale + dx,
					                    (y + (int)FZN_QR_QUIET) * scale + dy, Qt::black);
				}
			}
		}
	}
	return image;
}

/* The text of the first code in `image`, as the page's view reads a frame. */
static QByteArray read_image(const QImage &image)
{
	fzn_qr_frame_reader reader;

	return reader.read(image, 4096u);
}

/*
 * A node that takes `answer_ms` to answer each line, on a socket at `path`,
 * counting the lines it was asked, until `stop`. Bounded: it accepts for as long
 * as `stop` is false, each accept waiting at most 100 ms.
 */
struct slow_node {
	std::atomic<bool> stop{false};
	std::atomic<int>  asked{0};
	std::thread       serving;

	slow_node(const QByteArray &path, int answer_ms)
	{
		int                listener = socket(AF_UNIX, SOCK_STREAM, 0);
		struct sockaddr_un where;

		memset(&where, 0, sizeof(where));
		where.sun_family = AF_UNIX;
		strncpy(where.sun_path, path.constData(), sizeof(where.sun_path) - 1u);
		if (listener < 0 || bind(listener, (struct sockaddr *)&where, sizeof(where)) != 0 ||
		    listen(listener, 4) != 0) {
			fprintf(stderr, "phone_pair: the slow node could not listen at %s\n", path.constData());
			if (listener >= 0) {
				close(listener);
			}
			return;
		}
		struct timeval tick = {0, 100000};

		setsockopt(listener, SOL_SOCKET, SO_RCVTIMEO, &tick, sizeof(tick));
		serving = std::thread([this, listener, answer_ms]() {
			while (!stop) {
				int  client = accept(listener, nullptr, nullptr);
				char line[600];

				if (client < 0) {
					continue;
				}
				if (read(client, line, sizeof(line)) > 0) {
					asked++;
					usleep((useconds_t)answer_ms * 1000u);
					(void)!write(client, "error nothing here\n", 19);
				}
				close(client);
			}
			close(listener);
		});
	}
	~slow_node()
	{
		stop = true;
		if (serving.joinable()) {
			serving.join();
		}
	}
};

/* Until fuzznet's view has nothing out, at most `ms`: what it asked lands on
 * this thread's event loop. Whether it settled. */
static bool settled(fzn_pair_view *view, int ms = 15000)
{
	QElapsedTimer waited;

	waited.start();
	while (view->busy() && waited.elapsed() < ms) {
		QApplication::processEvents(QEventLoop::AllEvents, 20);
		QThread::msleep(10);
	}
	QApplication::processEvents();
	return !view->busy();
}

static QString ask(const QString &socket, const QString &line)
{
	char             reply[2048];
	char             why[256];
	int              silent = 0;
	const QByteArray path = QFile::encodeName(socket);

	if (!ncfg_fuzznet_ask(path.constData(), line.toUtf8().constData(), reply, sizeof(reply),
	                      5000, &silent, why, sizeof(why))) {
		return QStringLiteral("no answer: ") + QString::fromUtf8(why);
	}
	return QString::fromUtf8(reply);
}

int main(int argc, char **argv)
{
	QApplication application(argc, argv);

	/* ---- the reader, on what a host draws ---- */
	QByteArray card("FZN4:");

	while (card.size() < 700) {
		card += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	}
	check(read_image(drawn(card, 4, 0)) == card,
	      "a card's length of code is read back from its image");
	check(read_image(drawn(card, 3, 1)) == card,
	      "and at a width whose rows are padded");
	check(read_image(drawn(card, 9, 0)) == card,
	      "and from an image wider than a frame is looked at");
	/* What `ncfg pair` prints, read as the desktop's dialog reads it. */
	{
		std::vector<uint8_t> modules(32768);
		size_t               size = 0;
		QByteArray           printed("cruft\n");

		(void)fzn_qr_encode(card.constData(), (size_t)card.size(), FZN_QR_LEVEL_L, modules.data(),
		                    modules.size(), &size);
		const int side = (int)size + 8;
		auto      dark = [&](int x, int y) {
			return x >= 4 && y >= 4 && x < (int)size + 4 && y < (int)size + 4 &&
			       modules[(size_t)(y - 4) * size + (size_t)(x - 4)];
		};

		for (int y = 0; y < side; y += 2) {
			printed += "\033[30;47m";
			for (int x = 0; x < side; x++) {
				const bool top = dark(x, y);
				const bool bottom = y + 1 < side && dark(x, y + 1);

				printed += top ? (bottom ? "\xe2\x96\x88" : "\xe2\x96\x80")
				               : (bottom ? "\xe2\x96\x84" : " ");
			}
			printed += "\033[0m\n";
		}
		printed += "\nScan this.\n";
		check(read_image(ncfg_pair_code_image(printed, 4)) == card,
		      "the desktop's picture of what ncfg printed reads back as the code");
		check(ncfg_pair_code_image("no code here\n", 4).isNull(),
		      "and output with no code in it is no picture");
	}
	check(read_image(drawn(card, 4, 0).mirrored(false, true)) == card,
	      "and mirrored, as a camera may give it");
	QImage blank(300, 300, QImage::Format_RGB32);

	blank.fill(Qt::white);
	check(read_image(blank).isEmpty(), "and an image with no code gives none");

	/* ---- a dialog on a phone ---- */
	{
		ncfg_mobile_fit fit;
		QDialog        dialog;
		auto          *form = new QFormLayout(&dialog);

		auto          *plain = new QLineEdit(&dialog);
		auto          *secret = new QLineEdit(&dialog);

		secret->setEchoMode(QLineEdit::Password);
		const Qt::InputMethodHints hidden = secret->inputMethodHints();

		form->addRow(QStringLiteral("a label of some length"), new QLabel(&dialog));
		form->addRow(QStringLiteral("a name"), plain);
		form->addRow(QStringLiteral("a password"), secret);
		application.installEventFilter(&fit);
		dialog.show();
		check(form->rowWrapPolicy() == QFormLayout::WrapAllRows, "a form's labels go over their fields");
		/* Filling the screen is qtkit's since 10.1125, and only for one that
		 * asks for most of it: a few rows keep their size. */
		check(!(dialog.windowState() & Qt::WindowMaximized), "and a dialog of a few rows keeps its size");
		check((plain->inputMethodHints() & Qt::ImhNoAutoUppercase) &&
		          (plain->inputMethodHints() & Qt::ImhNoPredictiveText),
		      "and what is typed in a field is kept as typed, not corrected");
		check(hidden != Qt::ImhNone && secret->inputMethodHints() == hidden,
		      "  a password's own hints left to it");
		dialog.hide();
		QMessageBox box(QMessageBox::Information, QStringLiteral("t"), QStringLiteral("x"));

		box.show();
		check(!(box.windowState() & Qt::WindowMaximized), "and a message box stays a message box");
		box.hide();

		/* One that asks for most of a phone's screen gets all of it, as
		 * qtkit_start() has it on a phone. */
		qtkit_set_in_window(true);
		qtkit_fill_screen_by_dialogs(application);
		QDialog large;

		large.resize(large.screen()->availableGeometry().size() * 4 / 5);
		large.show();
		check(large.windowState() & Qt::WindowMaximized, "and a dialog that asks for most of the screen fills it");
		large.hide();
		qtkit_set_in_window(false);
		application.removeEventFilter(&fit);
	}

	/* ---- the layout ---- */
	check(ncfg_layout_resolve(QStringLiteral("mobile")) == ncfg_layout::mobile &&
	          ncfg_layout_resolve(QStringLiteral("desktop")) == ncfg_layout::desktop,
	      "the layout is what was asked for, on any device", QString());
	check(ncfg_layout_resolve(QStringLiteral("auto")) == ncfg_layout_for_device() &&
	          ncfg_layout_resolve(QStringLiteral("nonsense")) == ncfg_layout_for_device(),
	      "and otherwise the device's", QString());

	/* ---- the nodes ---- */
	/* From this binary, not the directory it was run in: `make test` runs it from
	 * gui/, a person from beside it. */
	const QString ncfg = QDir(QCoreApplication::applicationDirPath() +
	                          QStringLiteral("/../../../../c"))
	                         .absoluteFilePath(QStringLiteral("ncfg"));

	if (!QFile::exists(ncfg)) {
		check(false, "an ncfg to pair with", QStringLiteral("none at %1: `make -C c`").arg(ncfg));
		return 1;
	}
	QTemporaryDir scratch(QStringLiteral("/tmp/ncf.XXXXXX"));
	const QString base = scratch.path();
	/* The app runs its node as a program of its own, which is `ncfg host`'s
	 * core with no `node` to type. */
	const QString program = base + QStringLiteral("/node");
	{
		QFile script(program);

		script.open(QIODevice::WriteOnly);
		script.write(QStringLiteral("#!/bin/sh\nexec '%1' host \"$@\"\n").arg(ncfg).toUtf8());
		script.close();
		script.setPermissions(script.permissions() | QFile::ExeOwner);
	}
	QString       why;

	check(ncfg_phone_host_start(program, base + QStringLiteral("/phone"), &application, &why),
	      "the phone's node starts as the app starts it", why);
	char socket[1100];

	check(ncfg_fuzznet_user_socket(socket, sizeof(socket)) != 0 &&
	          QString::fromUtf8(socket).startsWith(base),
	      "and the client's own lookup finds it, in the app's directory");
	const QString phone = QString::fromUtf8(socket);

	check(ncfg_phone_host_start(program, base + QStringLiteral("/phone"), &application, &why),
	      "started again, the node already answering is the node", why);
	check(ncfg_pair_page::joined_host(phone).isEmpty(), "a new phone has joined nothing");

	/* The host, its own socket and port. */
	QProcess host;
	const QString host_socket = base + QStringLiteral("/host.sock");
	const int     port = 34000 + (int)(QCoreApplication::applicationPid() % 400);

	QDir().mkpath(base + QStringLiteral("/host"));
	(void)QFile::setPermissions(base + QStringLiteral("/host"),
	                            QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
	host.setProgram(QStringLiteral("timeout"));
	host.setArguments({QStringLiteral("-k"), QStringLiteral("5"), QStringLiteral("120"), program,
	                   QStringLiteral("--fuzznet-dir=%1/host").arg(base),
	                   QStringLiteral("--socket=%1").arg(host_socket),
	                   QStringLiteral("--no-log-file"), QStringLiteral("--udp-port=%1").arg(port),
	                   QStringLiteral("--fuzznet-service=%1").arg(NCFG_FUZZNET_SERVICE),
	                   QStringLiteral("--fuzznet-product=%1").arg(NCFG_FUZZNET_PRODUCT)});
	host.setStandardOutputFile(QProcess::nullDevice());
	host.setStandardErrorFile(QProcess::nullDevice());
	host.start();
	for (int look = 0; look < 100 && !QFile::exists(host_socket); look++) {
		QThread::msleep(100);
	}
	check(QFile::exists(host_socket), "a host's node serves");

	/* ---- closed with nothing paired ---- */
	{
		QString       left_host = QStringLiteral("unset");
		QTimer::singleShot(200, &application, []() {
			for (QWidget *top : QApplication::topLevelWidgets()) {
				if (qobject_cast<ncfg_pair_page *>(top)) {
					top->close();
				}
			}
		});
		QTimer stuck;

		stuck.setSingleShot(true);
		/* The child and the directory by hand, since `_exit` runs no destructor:
		 * a node left behind holds the port the next run needs. */
		QObject::connect(&stuck, &QTimer::timeout, [&]() {
			fprintf(stderr, "phone_pair: closing the view left the app waiting\n");
			for (QProcess *node : application.findChildren<QProcess *>()) {
				node->kill();
				node->waitForFinished(2000);
			}
			host.terminate();
			host.waitForFinished(3000);
			(void)scratch.remove();
			_exit(1);
		});
		stuck.start(5000);
		left_host = ncfg_phone_host(phone);
		stuck.stop();
		check(left_host.isEmpty(), "closing the first screen ends the wait, with no host");
	}

	/* ---- off the window's thread (10.1104) ---- */
	{
		const QByteArray slow_path = QFile::encodeName(base + QStringLiteral("/slow.sock"));
		slow_node        slow(slow_path, 1000);
		ncfg_pair_page   page(QString::fromUtf8(slow_path));
		int              ticks = 0;
		QTimer           ticking;

		ticking.setInterval(50);
		QObject::connect(&ticking, &QTimer::timeout, [&]() { ticks++; });
		ticking.start();
		QElapsedTimer handed;

		handed.start();
		page.take_code("FZI1:FIRST");
		const qint64 took = handed.elapsed();

		check(took < 300 && page.pairing()->busy(),
		      "a code for a node a second slow to answer is handed over at once",
		      QStringLiteral("%1 ms").arg(took));
		check(settled(page.pairing()) && ticks >= 15,
		      "  and the window's thread runs while the node is asked",
		      QStringLiteral("%1 ticks of 50 ms").arg(ticks));
		ticking.stop();
		check(slow.asked >= 1 && !page.pairing()->joining(), "  and a node that refused it is no join",
		      page.pairing()->status());
	}

	/* ---- the page ---- */
	ncfg_pair_page view(phone);
	fzn_pair_view *pairing = view.pairing();

	view.take_code("hello");
	check(pairing->status().contains(QStringLiteral("not a join code")) && !pairing->joining(),
	      "a code nobody issued is refused in words", pairing->status());
	check(pairing->status().contains(QStringLiteral("ncfg pair")),
	      "  which say where a code comes from in netcfgd's", pairing->status());
	view.take_code("FZI1:AB CD");
	check(settled(pairing) &&
	          pairing->status().contains(QStringLiteral("not a join code")) && !pairing->joining(),
	      "and a code with a space, which would be two words to the node", pairing->status());

	const QString set = ask(host_socket,
	                        QStringLiteral("set setting host net/address 127.0.0.1 %1").arg(port));
	const QString answer = ask(host_socket, QStringLiteral("add invite delegable"));

	check(answer.startsWith(QStringLiteral("ok FZI1:")), "the host makes a code for a phone",
	      answer + QStringLiteral(" / ") + set);
	check(read_image(drawn(answer.mid(3).toUtf8(), 4, 0)) == answer.mid(3).toUtf8(),
	      "and the real code is read back from its image");

	QString    paired;
	QEventLoop wait;
	QObject::connect(&view, &ncfg_pair_page::paired, &wait, [&](const QString &host_key) {
		paired = host_key;
		wait.quit();
	});
	QTimer::singleShot(40000, &wait, &QEventLoop::quit);
	/* A camera's frame, as the view is handed one: the code read and joined with. */
	check(pairing->scan_frame(drawn(answer.mid(3).toUtf8(), 4, 0)) && pairing->joining(),
	      "a frame with the code in it is read and joined with", pairing->status());
	wait.exec();
	check(paired.size() == 64, "the code joins the phone, and `paired` names the host",
	      pairing->status());
	check(!paired.isEmpty() && ncfg_pair_page::joined_host(phone) == paired,
	      "and the next start of the app finds it joined");
	const QString open_codes = ask(host_socket, QStringLiteral("get invite"));

	check(open_codes == QStringLiteral("ok 0"), "and the code is used up", open_codes);

	/* ---- starting over ---- */
	check(ncfg_phone_host_forget(base + QStringLiteral("/phone"), &application, &why),
	      "forgetting the host stops the node and takes its store", why);
	check(!QDir(base + QStringLiteral("/phone/node")).exists(), "and the store is gone");
	check(ncfg_phone_host_start(program, base + QStringLiteral("/phone"), &application, &why),
	      "and the next start has a node", why);
	check(ncfg_pair_page::joined_host(phone).isEmpty(), "which has joined nothing, so it pairs");

	/* ---- somebody else's machine (10.1049) ---- */
	{
		/* `ncfg visitor` asks the node a daemon serves in a run directory, which
		 * this host's socket stands in for. */
		QDir().mkpath(base + QStringLiteral("/run"));
		QFile::link(host_socket, base + QStringLiteral("/run/fuzznet.sock"));
		QProcess let;

		let.start(ncfg, {QStringLiteral("visitor"), QStringLiteral("let"), QStringLiteral("al"),
		                 QStringLiteral("--run-dir"), base + QStringLiteral("/run"),
		                 QStringLiteral("--config-dir"), base + QStringLiteral("/run")});
		let.waitForFinished(20000);
		const QString said = QString::fromUtf8(let.readAllStandardOutput());
		const QString visit_code = said.section(QStringLiteral("code      "), 1).section(QLatin1Char('\n'), 0, 0);
		const QString password = said.section(QStringLiteral("password  "), 1).section(QLatin1Char('\n'), 0, 0);

		check(visit_code.startsWith(QStringLiteral("FZL1:")) && !password.isEmpty(),
		      "the owner lets somebody in", said + QString::fromUtf8(let.readAllStandardError()));
		ncfg_pair_page visitor(phone);
		QLabel        *line = visitor.findChild<QLabel *>(QStringLiteral("visit_status"));
		QPushButton   *visit = visitor.findChild<QPushButton *>(QStringLiteral("visit"));
		QString        there;
		QString        chosen;
		auto           fill = [&](const QString &word) {
			QTimer::singleShot(500, &application, [word, &chosen]() {
				for (QWidget *top : QApplication::topLevelWidgets()) {
					if (auto *dialog = qobject_cast<ncfg_another_host_dialog *>(top)) {
						QLineEdit *name = dialog->findChild<QLineEdit *>(QStringLiteral("login_name"));

						if (name->text().isEmpty()) {
							name->setText(QStringLiteral("al"));
						}
						dialog->findChild<QLineEdit *>(QStringLiteral("password"))->setText(word);
						chosen = dialog->where();
						dialog->accept();
					}
				}
			});
		};
		auto wait_until = [&](std::function<bool()> done) {
			for (int look = 0; look < 1000 && !done(); look++) {
				QApplication::processEvents(QEventLoop::AllEvents, 20);
				QThread::msleep(20);
			}
			return done();
		};

		QObject::connect(&visitor, &ncfg_pair_page::paired, &visitor,
		                 [&](const QString &key) { there = key; });
		visitor.show();
		check(visit && !visit->isHidden(), "a phone is offered a login at somebody else's machine");
		/* A join code given there instead is the view's to join with: one the
		 * node refuses, so that this phone stays in no estate. */
		QTimer::singleShot(500, &application, []() {
			for (QWidget *top : QApplication::topLevelWidgets()) {
				if (auto *dialog = qobject_cast<ncfg_another_host_dialog *>(top)) {
					dialog->findChild<QLineEdit *>(QStringLiteral("code"))->setText(
					    QStringLiteral("FZI1:NOTACODE"));
					dialog->accept();
				}
			}
		});
		visit->click();
		check(settled(visitor.pairing()) && !visitor.pairing()->status().isEmpty() &&
		          !visitor.pairing()->joining() && there.isEmpty(),
		      "  where a join code is given, the view is handed it and says what came of it",
		      visitor.pairing()->status());
		fill(QStringLiteral("not-the-password-given"));
		visitor.take_code(visit_code.toUtf8());
		check(wait_until([&]() { return line->text().contains(QStringLiteral("not let in")); }) &&
		          there.isEmpty(),
		      "another password is refused in words, and the screen stays", line->text());
		fill(password);
		/* Read off a picture, as a camera would: fuzznet's view offers it to
		 * the page first, which takes it. */
		check(visitor.pairing()->scan_frame(drawn(visit_code.toUtf8(), 4, 0)),
		      "a visit code read by the camera is taken by the page");
		check(wait_until([&]() { return !there.isEmpty(); }) && there.size() == 64,
		      "  the code, a name and the password log in, and `paired` names the machine",
		      line->text());
		check(ncfg_pair_page::joined_host(phone).isEmpty(), "  which the phone has not joined");
		QApplication::processEvents();
		check(ask(phone, QStringLiteral("list visit")).contains(there + QStringLiteral(",login:al")) &&
		          ask(phone, QStringLiteral("list visit")).contains(QStringLiteral(",in,")),
		      "  and the visit outlives the first screen", ask(phone, QStringLiteral("list visit")));

		const QString first = there;
		ncfg_pair_page later(phone);

		later.show();
		visit = later.findChild<QPushButton *>(QStringLiteral("visit"));
		there.clear();
		chosen.clear();
		QObject::connect(&later, &ncfg_pair_page::paired, &later,
		                 [&](const QString &key) { there = key; });
		fill(password);
		visit->click();
		check(chosen == first, "the next time, the machine from before is chosen", chosen);
		check(wait_until([&]() { return !there.isEmpty(); }), "  and goes by the password alone",
		      later.findChild<QLabel *>(QStringLiteral("visit_status"))->text());
	}

	host.terminate();
	host.waitForFinished(8000);
	fprintf(stderr, "%s\n", failures ? "phone_pair: FAILED" : "phone_pair: all checks passed");
	return failures ? 1 : 0;
}
