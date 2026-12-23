/*
 * fleet_view.cpp -- every node of the estate at once (doc/journal.md 10.710).
 *
 * WHY THIS EXISTS
 *   The tab has one job a person relies on without checking: it says which
 *   node is down, and it says it while the window goes on working. So what
 *   must hold is that a node answering, a node refusing and a node off the air
 *   read as three different rows; that the one off the air costs a wait in a
 *   child and not in the window; that a node which stops answering keeps its
 *   name; and that the estate is asked a few nodes at a time.
 *
 *   A stand-in `ncfg` on PATH answers by key, so no estate is needed: the
 *   real command is in `c/tests/node_fleet.sh`. HOW IT STOPS: every round is
 *   waited for under a 15-second timer, and the stand-in's slowest answer is
 *   killed by the view's own shortened wait.
 */

#include "../src/fleet_view.h"
#include "../src/main_window.h"
#include "../src/ncfg_connection.h"
#include "../src/together_dialog.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTimer>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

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

/* One round to its end, and false if it never got there. */
static bool round_of(ncfg_fleet_view *view)
{
	QEventLoop loop;
	QTimer     limit;
	bool       done = false;

	limit.setSingleShot(true);
	QObject::connect(&limit, &QTimer::timeout, &loop, &QEventLoop::quit);
	QObject::connect(view, &ncfg_fleet_view::finished_round, &loop, [&]() {
		done = true;
		loop.quit();
	});
	limit.start(15000);
	view->refresh();
	loop.exec();
	return done;
}

static QString cell(QTableWidget *cells, int row, int column)
{
	QTableWidgetItem *item = cells->item(row, column);

	return item ? item->text() : QString();
}

int main(int argc, char **argv)
{
	QTemporaryDir bin;
	QFile         script(bin.path() + QStringLiteral("/ncfg"));
	const QString log = bin.path() + QStringLiteral("/log");

	setenv("XDG_RUNTIME_DIR", qPrintable(bin.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(bin.path()), 1);
	setenv("PATH", qPrintable(bin.path() + QStringLiteral(":") + QString::fromUtf8(getenv("PATH"))),
	       1);
	setenv("FLEET_LOG", qPrintable(log), 1);
	setenv("FLEET_MODE", "up", 1);
	check(script.open(QIODevice::WriteOnly), "the stand-in ncfg is written");
	script.write("#!/bin/sh\n"
	             "case \"$1\" in\n"
	             "reload|hosts|secret|hold|release|turn-on|turn-off)\n"
	             "  [ \"$2\" = let ] && { echo \"$*\" > \"$FLEET_LOG.let\"; echo 'a may look at the others'; exit 0; }\n"
	             "  echo \"$*\" >> \"$FLEET_LOG.acts\"\n"
	             "  [ \"$1\" = secret ] && cat >> \"$FLEET_LOG.input\"\n"
	             "  [ \"$FLEET_MODE\" = refuse ] && { echo 'ncfg: group has no members' >&2; "
	             "exit 1; }\n"
	             "  echo 'first line'; echo '1 of 1 netcfgd node(s) carried it out'; exit 0;;\n"
	             "alarms)\n"
	             "  echo 'aaaaaaaaaaaaaaaa warning netcfgd.drift unseen: 1 thing(s) differ'\n"
	             "  echo 'aaaaaaaaaaaaaaaa error netcfgd.config seen: the configuration does not "
	             "compile'; exit 0;;\n"
	             "holds)\n"
	             "  [ \"$2\" = --json ] || { echo 'asked without --json' >&2; exit 1; }\n"
	             "  printf '{\"holds\":[{\"machine\":\"aaaaaaaaaaaaaaaa\",\"holder\":"
	             "\"1111111111111111\",\"tag\":\"funk_backup\",\"from\":0,\"for\":3600,"
	             "\"every\":0,\"until\":4102444800},{\"machine\":\"bbbbbbbbbbbbbbbb\","
	             "\"holder\":\"1111111111111111\",\"tag\":\"old_x\",\"from\":0,\"for\":60,"
	             "\"every\":0,\"until\":1}]}\\n'; exit 0;;\n"
	             "config)\n"
	             "  [ \"$2\" = compare ] && { echo 'network \"Office\" metric'; echo '    a, c: 50'; "
	             "echo '    b: 60'; echo 'ncfg: 1 of the estate'\\''s 2 settings differ between the 3 hosts read' >&2; "
	             "exit 1; }\n"
	             "  [ \"$2\" = publish ] && { echo \"$*\" > \"$FLEET_LOG.publish\"; "
	             "echo 'published 7ad9cb975c31; each host takes it within a minute or two'; exit 0; }\n"
	             "  [ \"$2\" = get ] || exit 2\n"
	             "  case \"$5\" in aa*) printf 'interface eth0 {\\n\\tconfig = \"10.0.0.1/24\"\\n}\\n'; exit 0;; esac\n"
	             "  [ -z \"$4\" ] && { printf 'interface eth0 { }\\n'; exit 0; }\n"
	             "  echo \"ncfg: there is no $3 there\" >&2; exit 1;;\n"
	             "together)\n"
	             "  ( cd \"$2\" && find . -type f | sort | while read -r f; do echo \"$f\"; cat \"$f\"; done ) > \"$FLEET_LOG.together\"\n"
	             "  echo \"$*\" >> \"$FLEET_LOG.together\"\n"
	             "  echo '  here  could do it: 1 action'; echo 'all 2 make the change in 5 s'; echo 'it stands on every host'; exit 0;;\n"
	             "esac\n"
	             "echo + >> \"$FLEET_LOG\"\n"
	             "case \"$3\" in\n"
	             "aa*) [ \"$FLEET_MODE\" = up ] || { echo 'cannot reach it' >&2; "
	             "echo - >> \"$FLEET_LOG\"; exit 1; }\n"
	             "  printf '{\"hostname\":\"router-1\",\"connectivity\":{\"rung\":\"online\","
	             "\"primary\":{\"interface\":\"wan0\"}},\"links\":[{\"carrier\":true},"
	             "{\"carrier\":false}]}\\n';;\n"
	             "bb*) echo 'ncfg: the answer is not a page of the status: denied: this "
	             "needs the view tier' >&2; "
	             "echo - >> \"$FLEET_LOG\"; exit 1;;\n"
	             "cc*) exec sleep 30;;\n"
	             "*) sleep 0.2;;\n"
	             "esac\n"
	             "echo - >> \"$FLEET_LOG\"\n");
	script.close();
	script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

	QApplication app(argc, argv);
	const QString up = QString(64, QLatin1Char('a'));
	const QString refuses = QString(64, QLatin1Char('b'));
	const QString dead = QString(64, QLatin1Char('c'));
	QStringList   members { up, refuses, dead };

	ncfg_fleet_view view([&members]() { return members; });
	auto           *cells = view.findChild<QTableWidget *>();

	view.set_wait(1500);
	check(cells != nullptr, "the view has a table");
	QElapsedTimer spent;
	spent.start();
	check(round_of(&view), "a round ends, one node never answering");
	check(spent.elapsed() < 10000, "  by the view's own wait, not the stand-in's 30 seconds");
	check(cell(cells, 0, 0) == QStringLiteral("router-1") &&
	          cell(cells, 0, 1) == QStringLiteral("answering") &&
	          cell(cells, 0, 2) == QStringLiteral("online") &&
	          cell(cells, 0, 3) == QStringLiteral("wan0") &&
	          cell(cells, 0, 4) == QStringLiteral("1 of 2"),
	      "a node answering shows its name, rung, primary link and links up",
	      cell(cells, 0, 0) + QStringLiteral(" / ") + cell(cells, 0, 1));
	check(cell(cells, 1, 1).startsWith(QStringLiteral("refused: denied")) &&
	          cell(cells, 1, 1).contains(QStringLiteral("view")),
	      "a node refusing is refused, in its own words", cell(cells, 1, 1));
	check(cell(cells, 2, 1).startsWith(QStringLiteral("no answer")) &&
	          cell(cells, 2, 5) == QStringLiteral("never"),
	      "a node off the air is no answer, and never answered", cell(cells, 2, 1));
	check(cell(cells, 2, 0) == dead.left(16), "  and a node with no name yet shows its key");

	setenv("FLEET_MODE", "down", 1);
	check(round_of(&view), "a second round ends");
	check(cell(cells, 0, 0) == QStringLiteral("router-1") &&
	          cell(cells, 0, 1).startsWith(QStringLiteral("no answer")) &&
	          cell(cells, 0, 5) != QStringLiteral("never"),
	      "a node that stops answering keeps its name and when it last did",
	      cell(cells, 0, 1));
	/* What it said is the cell's tooltip, not the cell: the same long sentence on
	 * every row took half the table's width and put the columns after it off a
	 * phone. */
	check(cell(cells, 0, 1) == QStringLiteral("no answer") && cells->item(0, 1) &&
	          cells->item(0, 1)->toolTip() == QStringLiteral("cannot reach it"),
	      "  and says why in the cell's tooltip, the cell kept short",
	      cell(cells, 0, 1) + QStringLiteral(" / ") +
	          (cells->item(0, 1) ? cells->item(0, 1)->toolTip() : QString()));
	/* The holds (10.1022), read once a round by `ncfg holds`: one standing,
	 * one long past its window, which holds nothing. */
	check(cell(cells, 0, 6) == QStringLiteral("1: funk_backup") && cell(cells, 1, 6).isEmpty(),
	      "the machine a hold stands on says whose, and one whose hold ended says none",
	      cell(cells, 0, 6) + QStringLiteral(" / ") + cell(cells, 1, 6));
	/* Its alarms (10.1026), by `ncfg alarms`: how many, the worst whole. */
	check(cell(cells, 0, 7) ==
	              QStringLiteral("2: error netcfgd.config: the configuration does not compile") &&
	          cell(cells, 1, 7).isEmpty(),
	      "a machine's alarms say how many, the worst first", cell(cells, 0, 7));
	setenv("FLEET_MODE", "up", 1);

	QStringList seen;
	QObject::connect(&view, &ncfg_fleet_view::opened, &view,
	                 [&seen](const QString &key) { seen << key; });
	cells->selectRow(1);
	if (auto *open = view.findChild<QPushButton *>(QStringLiteral("fleet_open"))) {
		open->click();
	}
	check(seen == QStringList { refuses }, "Open asks for the selected node, by its whole key");

	/* Whether the estate's settings are the same everywhere (10.1085): what `ncfg config
	 * compare` says, the differences as it writes them and its last word above them. */
	if (auto *compare = view.findChild<QPushButton *>(QStringLiteral("fleet_compare"))) {
		compare->click();
		QDialog       *shown = nullptr;
		QPlainTextEdit *text = nullptr;
		QElapsedTimer  waited;

		waited.start();
		while (!(text && text->isVisible()) && waited.elapsed() < 10000) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
			shown = view.findChild<QDialog *>(QStringLiteral("fleet_compare_dialog"));
			text = shown ? shown->findChild<QPlainTextEdit *>(QStringLiteral("run_text")) : nullptr;
		}
		auto *said = shown ? shown->findChild<QLabel *>(QStringLiteral("run_said")) : nullptr;
		check(text && text->isVisible() && text->toPlainText().contains(QStringLiteral("    b: 60")) && said &&
		          said->text() == QStringLiteral("1 of the estate's 2 settings differ between the 3 hosts read"),
		      "Compare settings shows where the machines differ, and how many",
		      said ? said->text() : QStringLiteral("no dialog"));
		if (shown) {
			shown->close();
		}
	} else {
		check(false, "the fleet tab has Compare settings");
	}

	/* A phone asks its own host, whose rows are fuzznet's, and shows the same columns. */
	{
		const QList<QByteArray> alarms {
			"aaaaaaaaaaaaaaaa,fzn.silent.b,warning,1766340000000,0,host%20b%20is%20silent",
			"aaaaaaaaaaaaaaaa,diskcfgd.x,critical,1766340000000,1,3%20uncorrectable%20sectors" };
		const QList<QByteArray> holds { "bbbbbbbbbbbbbbbb,1111111111111111,funk_backup,0,3600,0,4102444800",
			"cccccccccccccccc,1111111111111111,old_x,0,60,0,1" };
		const QHash<QString, QString> wrong = ncfg_fleet_view::read_alarms(ncfg_fleet_view::alarm_lines(alarms));
		const QHash<QString, QString> held = ncfg_fleet_view::read_holds(ncfg_fleet_view::hold_json(holds), 1000);
		const QString                 key(64, QLatin1Char('d'));

		check(wrong.value(QStringLiteral("aaaaaaaaaaaaaaaa")) ==
		          QStringLiteral("2: critical diskcfgd.x: 3 uncorrectable sectors"),
		      "a phone's own list of the alarms shows the worst first",
		      wrong.value(QStringLiteral("aaaaaaaaaaaaaaaa")));
		check(held.value(QStringLiteral("bbbbbbbbbbbbbbbb")) == QStringLiteral("1: funk_backup") && held.size() == 1,
		      "  and its list of the holds those that stand");
		check(ncfg_fleet_view::host_line({ QStringLiteral("hold"), key, QStringLiteral("60"), QStringLiteral("window") }) ==
		              "add hostup dddddddddddddddd phone_window 3600" &&
		          ncfg_fleet_view::host_line({ QStringLiteral("release"), key, QStringLiteral("window") }) ==
		              "remove hostup dddddddddddddddd phone_window" &&
		          ncfg_fleet_view::host_line({ QStringLiteral("turn-on"), key }) == "set hostup dddddddddddddddd on" &&
		          ncfg_fleet_view::host_line({ QStringLiteral("turn-off"), key }) == "set hostup dddddddddddddddd off" &&
		          ncfg_fleet_view::host_line({ QStringLiteral("reload") }).isEmpty(),
		      "  and it holds, lets go and switches a machine by its own host");
	}

	/* The estate's file published (0350): `ncfg config publish FILE` through what asks for
	 * root, here a stand-in pkexec that runs what it is given. */
	{
		QFile pkexec(bin.path() + QStringLiteral("/pkexec"));

		check(pkexec.open(QIODevice::WriteOnly) && pkexec.write("#!/bin/sh\nexec \"$@\"\n") > 0,
		      "a stand-in pkexec is written");
		pkexec.close();
		pkexec.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
		view.publish_file(QStringLiteral("/tmp/site.conf"));
		QDialog      *shown = nullptr;
		QLabel       *said = nullptr;
		QElapsedTimer waited;

		waited.start();
		while (!(said && said->text().startsWith(QStringLiteral("published"))) && waited.elapsed() < 10000) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
			shown = view.findChild<QDialog *>(QStringLiteral("fleet_publish_dialog"));
			said = shown ? shown->findChild<QLabel *>(QStringLiteral("run_said")) : nullptr;
		}
		QFile handed(log + QStringLiteral(".publish"));
		const QByteArray got = handed.open(QIODevice::ReadOnly) ? handed.readAll() : QByteArray();
		check(said && said->text().startsWith(QStringLiteral("published 7ad9cb975c31")) &&
		          got.trimmed() == "config publish /tmp/site.conf",
		      "Publish shared settings hands the file to `ncfg config publish` as root, and says what came of it",
		      QString::fromUtf8(got));
		if (shown) {
			shown->close();
		}

		/* What a machine may do on the others (10.1088): asked of the one selected. */
		auto *cells = view.findChild<QTableWidget *>();
		auto *let = view.findChild<QPushButton *>(QStringLiteral("fleet_let"));

		check(cells && let, "the fleet tab has What it may do");
		if (cells && let) {
			const QString key = QString(64, QLatin1Char('a'));

			for (int row = 0; row < cells->rowCount(); row++) {
				if (cells->item(row, cells->columnCount() - 1)->text().startsWith(QStringLiteral("aaaa"))) {
					cells->selectRow(row);
				}
			}
			QTimer::singleShot(200, &view, [&view]() {
				auto *ask = view.findChild<QDialog *>(QStringLiteral("fleet_let_ask"));
				auto *choice = ask ? ask->findChild<QComboBox *>(QStringLiteral("let_choice")) : nullptr;

				if (choice) {
					choice->setCurrentIndex(choice->findData(QStringLiteral("view")));
					ask->accept();
				} else if (ask) {
					ask->reject();
				}
			});
			let->click();
			said = nullptr;
			waited.restart();
			while (!(said && said->text().contains(QStringLiteral("may look"))) && waited.elapsed() < 10000) {
				QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
				shown = view.findChild<QDialog *>(QStringLiteral("fleet_let_dialog"));
				said = shown ? shown->findChild<QLabel *>(QStringLiteral("run_said")) : nullptr;
			}
			QFile told(log + QStringLiteral(".let"));
			const QByteArray argv = told.open(QIODevice::ReadOnly) ? told.readAll() : QByteArray();
			check(said && said->text().contains(QStringLiteral("may look")) &&
			          argv.trimmed() == "hosts let " + key.toUtf8() + " view",
			      "  and hands the choice to `ncfg hosts let` as root, and says what came of it",
			      QString::fromUtf8(argv));
			if (shown) {
				shown->close();
			}
		}
		pkexec.remove();
	}

	/* What an operator does to many: `ncfg`'s verbs, the value off the argv. */
	{
		const QString secret = QStringLiteral("hunter2-never-on-argv");
		bool          worked = false;
		QString       said;
		QEventLoop    loop;
		QTimer        limit;

		limit.setSingleShot(true);
		QObject::connect(&limit, &QTimer::timeout, &loop, &QEventLoop::quit);
		QObject::connect(&view, &ncfg_fleet_view::acted, &loop,
		                 [&](bool ok, const QString &text) {
			worked = ok;
			said = text;
			loop.quit();
		});
		auto wait = [&]() {
			limit.start(10000);
			loop.exec();
		};
		check(view.reload_all(), "reload all starts");
		check(!view.reload_all(), "  and a second waits for it");
		wait();
		check(worked && said.startsWith(QStringLiteral("1 of 1")),
		      "  and says how many nodes carried it out, its last line", said);
		QLabel *note = view.findChild<QLabel *>(QStringLiteral("fleet_note"));
		check(note && note->text().contains(QStringLiteral("1 of 1")),
		      "  under the table", note ? note->text() : QString());
		check(view.add_member(up, QStringLiteral("zone1")), "add to group starts");
		wait();
		check(view.seal(QStringLiteral("zone1"), QStringLiteral("wg/key"), secret),
		      "seal starts");
		wait();
		setenv("FLEET_MODE", "refuse", 1);
		check(view.seal(QStringLiteral("zone1"), QStringLiteral("wg/key"), secret),
		      "a refused seal starts");
		wait();
		check(!worked && said.contains(QStringLiteral("no members")),
		      "  and reads as a failure, in ncfg's own words", said);
		setenv("FLEET_MODE", "up", 1);
		/* The selected machine held for an hour and let go (10.1022). */
		cells->selectRow(0);
		const QString held = cell(cells, 0, 8);
		check(view.hold_selected(60), "keep it up for an hour starts", held);
		wait();
		check(view.hold_selected(0), "let it go starts");
		wait();
		check(view.switch_selected(true), "turn on starts");
		wait();
		check(view.switch_selected(false), "turn off starts");
		wait();
		QFile acts(log + QStringLiteral(".acts"));
		QFile input(log + QStringLiteral(".input"));
		const QByteArray asked = acts.open(QIODevice::ReadOnly) ? acts.readAll() : QByteArray();
		const QByteArray given = input.open(QIODevice::ReadOnly) ? input.readAll() : QByteArray();
		check(asked.contains("reload --at estate") &&
		          asked.contains(("hosts member " + up + " zone1").toUtf8()) &&
		          asked.contains("secret seal zone1 wg/key") &&
		          asked.contains(("hold " + held + " 60 window").toUtf8()) &&
		          asked.contains(("release " + held + " window").toUtf8()) &&
		          asked.contains(("turn-on " + held + "\n").toUtf8()) &&
		          asked.contains(("turn-off " + held + "\n").toUtf8()),
		      "each is ncfg's own verb", QString::fromUtf8(asked));
		check(given.startsWith(secret.toUtf8() + '\n'), "the value goes to standard input");
		check(!asked.contains(secret.toUtf8()), "  and is on no command line");
	}

	/* A wide estate, one answer slow: never more than four asked at once. */
	members.clear();
	for (char at = 'd'; at <= 'm'; at++) {
		members << QString(64, QLatin1Char(at));
	}
	QFile::remove(log);
	check(round_of(&view), "a round of ten nodes ends");
	QFile record(log);
	int   depth = 0;
	int   deepest = 0;
	int   lines = 0;
	if (record.open(QIODevice::ReadOnly)) {
		for (const QByteArray &line : record.readAll().split('\n')) {
			if (line == "+") {
				depth++;
				lines++;
			} else if (line == "-") {
				depth--;
			}
			deepest = qMax(deepest, depth);
		}
	}
	check(lines == 10 && deepest >= 2 && deepest <= 4,
	      "ten nodes are all asked, at most four at once",
	      QStringLiteral("%1 asked, %2 deepest").arg(lines).arg(deepest));
	members.removeLast();
	check(round_of(&view) && cells->rowCount() == 9, "a node gone from the estate leaves the table");

	/* A refresh asked for during a round is kept, not dropped (10.1046): the
	 * window's Refresh, pressed while a round ran, did nothing at all. Two
	 * asked back to back make two rounds. */
	{
		QEventLoop loop;
		QTimer     limit;
		int        rounds = 0;

		limit.setSingleShot(true);
		QObject::connect(&limit, &QTimer::timeout, &loop, &QEventLoop::quit);
		auto counted = QObject::connect(&view, &ncfg_fleet_view::finished_round, &loop, [&]() {
			if (++rounds == 2) {
				loop.quit();
			}
		});
		limit.start(30000);
		view.refresh();
		view.refresh();
		loop.exec();
		QObject::disconnect(counted);
		check(rounds == 2, "a refresh asked for during a round runs when that round ends",
		      QStringLiteral("%1 round(s)").arg(rounds));
	}

	/* Closed with a node still being asked, which a window now does from its
	 * first moment: the process ends with it and nobody hears it end. */
	{
		const QString slow(64, QLatin1Char('c'));
		auto         *leaving = new ncfg_fleet_view([&slow]() { return QStringList { slow }; });
		bool          heard = false;

		QObject::connect(leaving, &ncfg_fleet_view::finished_round, leaving,
		                 [&heard]() { heard = true; });
		leaving->refresh();
		delete leaving;
		check(!heard, "a view closed in the middle of a round goes quietly");
	}

	/* A machine that does not say its name, being off or closed, is shown by the one
	 * the estate has for it, which this user's host knows: a stand-in answers that. */
	{
		const QString folder = bin.path() + QStringLiteral("/fuzznet");
		sockaddr_un   address = {};
		const int     listener = ::socket(AF_UNIX, SOCK_STREAM, 0);

		address.sun_family = AF_UNIX;
		snprintf(address.sun_path, sizeof(address.sun_path), "%s/fuzznetd.sock", qPrintable(folder));
		check(QDir().mkpath(folder) && listener >= 0 &&
		          ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 &&
		          ::listen(listener, 4) == 0, "a stand-in for this user's host listens");
		std::thread host([listener]() {
			for (int fd; (fd = ::accept(listener, nullptr, nullptr)) >= 0; ::close(fd)) {
				char          line[256];
				const ssize_t got = ::read(fd, line, sizeof(line));
				const bool    asked = got > 21 && strncmp(line, "get setting host=bbbb", 21) == 0;
				const char   *says = asked ? "ok host nas-07\n" : "ok absent\n";

				(void)!::write(fd, says, strlen(says));
			}
		});
		const QString   off(64, QLatin1Char('b'));
		ncfg_fleet_view dark([&off]() { return QStringList { off }; });
		QString         named;

		QObject::connect(&dark, &ncfg_fleet_view::named, &dark,
		                 [&named](const QString &, const QString &name) { named = name; });
		check(round_of(&dark), "a round of a node that tells nothing ends");
		auto *shown = dark.findChild<QTableWidget *>();
		check(named == QStringLiteral("nas-07") && cell(shown, 0, 0) == named &&
		          cell(shown, 0, 1).startsWith(QStringLiteral("refused")),
		      "  and it is shown by the estate's name for it", cell(shown, 0, 0));
		::shutdown(listener, SHUT_RDWR);
		host.join();
		::close(listener);
		::unlink(address.sun_path);
	}

	/* One change on two machines at the same moment (0349): this one and a node, each
	 * page read from it, the node's changed, and `ncfg together` handed both. */
	{
		const QString                  up(64, QLatin1Char('a'));
		QList<QPair<QString, QString>> machines { { QString(), QString() }, { up, QStringLiteral("router-1") },
			                                     { QString(64, QLatin1Char('d')), QStringLiteral("off") } };
		ncfg_together_dialog           dialog(machines);
		bool                           ended = false, stood = false;

		QObject::connect(&dialog, &ncfg_together_dialog::ended, &dialog, [&](bool stands) {
			ended = true;
			stood = stands;
		});
		dialog.show();
		auto *go = dialog.findChild<QPushButton *>(QStringLiteral("together_go"));
		dialog.findChild<QLineEdit *>(QStringLiteral("together_name"))->setText(QStringLiteral("lan"));
		check(go && !go->isEnabled(), "nothing is changed together before a machine is chosen and read");
		dialog.findChild<QCheckBox *>(QStringLiteral("together_here"))->setChecked(true);
		dialog.findChild<QCheckBox *>(QStringLiteral("together_") + up)->setChecked(true);
		dialog.findChild<QPushButton *>(QStringLiteral("together_read"))->click();
		QElapsedTimer waited;
		waited.start();
		while (!(go && go->isEnabled()) && waited.elapsed() < 10000) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		}
		auto *there = dialog.findChild<QPlainTextEdit *>(QStringLiteral("together_text_") + up);
		check(go && go->isEnabled() && there && there->toPlainText().contains(QStringLiteral("10.0.0.1/24")),
		      "each chosen machine's file is read onto a page of its own");
		if (there) {
			there->setPlainText(QStringLiteral("interface eth0 {\n\tconfig = \"10.0.1.1/24\"\n}\n"));
		}
		if (go) {
			go->click();
		}
		waited.restart();
		while (!ended && waited.elapsed() < 10000) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		}
		QFile handed(log + QStringLiteral(".together"));
		const QByteArray got = handed.open(QIODevice::ReadOnly) ? handed.readAll() : QByteArray();
		check(ended && stood && got.contains(("./" + up + "/lan.conf\ninterface eth0 {\n\tconfig = \"10.0.1.1/24\"").toUtf8()) &&
		          got.contains("./here/lan.conf\ninterface eth0 { }") && !got.contains("dddd") && got.contains("--in 10"),
		      "  and `ncfg together` is handed each as changed, for the chosen ones alone",
		      QString::fromUtf8(got));
		check(dialog.said() == QStringLiteral("it stands on every host"), "  and says what came of it", dialog.said());
	}

	/* The tab is the fleet's: none for somebody with one machine. */
	{
		ncfg_connection  home;
		ncfg_main_window window(&home);
		bool             there = false;
		auto            *tabs = window.findChild<QTabWidget *>();

		for (int at = 0; tabs && at < tabs->count(); at++) {
			there = there || tabs->tabText(at) == QStringLiteral("fleet");
		}
		check(tabs && !there, "with no estate there is no fleet tab");
	}
	{
		ncfg_connection  node;
		QString          error;
		check(node.open_at(up, &error), "a connection opens on a node", error);
		ncfg_main_window window(&node);
		auto            *fleet = window.findChild<ncfg_fleet_view *>();
		auto            *tabs = window.findChild<QTabWidget *>();

		check(fleet != nullptr, "a window on a node has one");
		auto *box = window.findChild<QComboBox *>(QStringLiteral("hosts"));
		const int shown = box ? box->findData(up) : -1;
		check(shown >= 0 && box->itemText(shown) == up,
		      "the box lists a host by its key until it has said its name");
		if (fleet && round_of(fleet)) {
			check(shown >= 0 && box->itemText(shown) ==
			          QStringLiteral("router-1 (%1)").arg(up.left(16)),
			      "  and then by that name, with the start of the key beside it",
			      box ? box->itemText(shown) : QString());
			check(box && box->itemData(shown).toString() == up,
			      "  and choosing it still means that key");
		}
		if (fleet && tabs) {
			tabs->setCurrentWidget(fleet);
			emit fleet->opened(up);
			check(tabs->currentWidget() != fleet,
			      "and opening the node it is on goes to that node's tabs");
		}
	}

	if (failures == 0) {
		fprintf(stderr, "fleet_tab: all checks passed\n");
	} else {
		fprintf(stderr, "fleet_tab: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
