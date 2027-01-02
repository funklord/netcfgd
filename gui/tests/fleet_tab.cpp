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
 *
 *   NO CHECK HERE IS A WALL-CLOCK BOUND TAKEN FROM AN IDLE MACHINE (dirigent
 *   82): the machine this runs on may stand at a load of 100. A property of
 *   ORDER (a name came, the window's timer ticked while a slow answer was
 *   out, the quick action was said before the slow one) is measured as order;
 *   a property that is a rate (the round runs in parallel) is judged against
 *   a baseline timed in the same run; and every other number is a guard
 *   against hanging, GUARD_MS, far past anything a slow machine takes.
 */

#include "../src/fleet_view.h"
#include "../src/main_window.h"
#include "../src/ncfg_connection.h"
#include "../src/together_dialog.h"

#include <gui/estate_tree.h>
#include <qtkit/qtkit_style.h>
#include <qtkit/qtkit_start.h>

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QHash>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QTreeWidget>
#include <QTest>
#include <QTemporaryDir>
#include <QTimer>

#include <QProcess>
#include <QThread>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <thread>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

extern "C" {
#include "ncfg_fuzznet.h"
}

static int failures;

/* How long a wait may last before it is given up as hung: a guard against a
 * test that never ends, not a claim about speed. */
static const int GUARD_MS = 90000;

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
	limit.start(GUARD_MS);
	view->refresh();
	loop.exec();
	return done;
}

/* What fuzznet's machine list shows under column TITLE in the row of PEER, in
 * its peers view: every node a row of its own. */
static QString cell_of(fzn_estate_tree *tree, const QString &peer, const QString &title)
{
	auto *rows = tree ? tree->findChild<QTreeWidget *>() : nullptr;
	int   column = -1;

	if (!rows) {
		return QStringLiteral("<no tree>");
	}
	for (int at = 0; at < rows->columnCount(); at++) {
		if (rows->headerItem()->text(at) == title) {
			column = at;
		}
	}
	if (column < 0) {
		return QStringLiteral("<no column %1>").arg(title);
	}
	std::function<QString(QTreeWidgetItem *)> find = [&](QTreeWidgetItem *item) -> QString {
		if (item->data(0, Qt::UserRole + 1).toString() == peer) {
			return item->text(column);
		}
		for (int at = 0; at < item->childCount(); at++) {
			const QString found = find(item->child(at));

			if (!found.isNull()) {
				return found;
			}
		}
		return QString();
	};
	for (int at = 0; at < rows->topLevelItemCount(); at++) {
		const QString found = find(rows->topLevelItem(at));

		if (!found.isNull()) {
			return found;
		}
	}
	return QStringLiteral("<no row>");
}

/* What the list shows under TITLE in MACHINE's own row, in its machines view. */
static QString machine_cell(fzn_estate_tree *tree, const QString &machine, const QString &title)
{
	auto *rows = tree ? tree->findChild<QTreeWidget *>() : nullptr;
	int   column = -1;

	if (!rows) {
		return QStringLiteral("<no tree>");
	}
	for (int at = 0; at < rows->columnCount(); at++) {
		if (rows->headerItem()->text(at) == title) {
			column = at;
		}
	}
	for (int at = 0; column >= 0 && at < rows->topLevelItemCount(); at++) {
		QTreeWidgetItem *item = rows->topLevelItem(at);

		if (item->data(0, Qt::UserRole).toString().compare(machine, Qt::CaseInsensitive) == 0) {
			return item->text(column);
		}
	}
	return QStringLiteral("<no machine row>");
}

/* How many peers the list shows. */
static int peers_shown(fzn_estate_tree *tree)
{
	auto *rows = tree ? tree->findChild<QTreeWidget *>() : nullptr;

	return rows ? rows->topLevelItemCount() : -1;
}

/* A node that answers each line it is asked a while late, and wrongly: what is
 * measured against it is whether the window waits for it. */
struct slow_node {
	std::atomic<bool> stop{false};
	std::thread       serving;
	/* What the window's timer had counted (`progress`, which the test owns) as
	 * a question came in, and as its answer went out: the difference is how
	 * often the window ran while the answer was out. A window held up by the
	 * question counts nothing between the two, whatever the machine's load. */
	const std::atomic<int> *progress = nullptr;
	std::atomic<int>        asked{0};
	std::atomic<int>        answered{0};
	std::atomic<int>        ran_least{1 << 30};

	slow_node(const QByteArray &path, int answer_ms, const std::atomic<int> *window_ticks = nullptr)
	    : progress(window_ticks)
	{
		int                listener = socket(AF_UNIX, SOCK_STREAM, 0);
		struct sockaddr_un where;

		memset(&where, 0, sizeof(where));
		where.sun_family = AF_UNIX;
		strncpy(where.sun_path, path.constData(), sizeof(where.sun_path) - 1u);
		if (listener < 0 || bind(listener, (struct sockaddr *)&where, sizeof(where)) != 0 ||
		    listen(listener, 8) != 0) {
			fprintf(stderr, "fleet_tab: the slow node could not listen at %s\n", path.constData());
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
					const int before = progress ? progress->load() : 0;

					asked++;
					usleep((useconds_t)answer_ms * 1000u);
					ran_least = qMin<int>(ran_least, (progress ? progress->load() : 0) - before);
					(void)!write(client, "error nothing here\n", 19);
					answered++;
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

/* Until the list has nothing asked of a node, at most `ms`. */
static bool settled(fzn_estate_tree *tree, int ms = GUARD_MS)
{
	QElapsedTimer waited;

	waited.start();
	while (tree->busy() && waited.elapsed() < ms) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	}
	return !tree->busy();
}

/* The first peer the list shows, in its peers view. */
static QString first_peer(fzn_estate_tree *tree)
{
	auto *rows = tree ? tree->findChild<QTreeWidget *>() : nullptr;

	return rows && rows->topLevelItemCount() > 0
	    ? rows->topLevelItem(0)->data(0, Qt::UserRole + 1).toString() : QString();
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
	             "  case \"$2\" in cc*) sleep \"${FLEET_SLOW:-3}\";; esac\n"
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
	             "aa*) [ \"$FLEET_MODE\" = bare ] && { echo 'ncfg: no procedure status there' >&2; "
	             "echo - >> \"$FLEET_LOG\"; exit 1; }\n"
	             "  [ \"$FLEET_MODE\" = up ] || { echo 'cannot reach it' >&2; "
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

	ncfg_fleet_view  view([&members]() { return members; });
	fzn_estate_tree *tree = view.machine_tree();

	view.set_wait(1500);
	check(tree != nullptr, "the view is fuzznet's machine list");
	tree->show_peers(true);
	QElapsedTimer spent;
	spent.start();
	check(round_of(&view), "a round ends, one node never answering");
	/* The stand-in's third node sleeps 30 s: a round that waited for it is at
	 * least that long, whatever the load, and one that did not is the view's
	 * 1.5 s wait and the spawning of a few children. Half of 30 s separates them
	 * at any load a test can finish on. */
	check(spent.elapsed() < 25000, "  by the view's own wait, not the stand-in's 30 seconds",
	      QStringLiteral("%1 ms").arg(spent.elapsed()));
	check(cell_of(tree, up, QStringLiteral("Name")).startsWith(QStringLiteral("router-1")) &&
	          cell_of(tree, up, QStringLiteral("Answers")).endsWith(QStringLiteral("answering")) &&
	          cell_of(tree, up, QStringLiteral("Connectivity")).endsWith(QStringLiteral("online")) &&
	          cell_of(tree, up, QStringLiteral("Primary")).endsWith(QStringLiteral("wan0")) &&
	          cell_of(tree, up, QStringLiteral("Links up")).endsWith(QStringLiteral("1 of 2")),
	      "a node answering shows its name, rung, primary link and links up",
	      tree->lines().join(QLatin1Char('\n')));
	check(cell_of(tree, refuses, QStringLiteral("Answers")).contains(QStringLiteral("refused: denied")) &&
	          cell_of(tree, refuses, QStringLiteral("Answers")).contains(QStringLiteral("view")),
	      "a node refusing is refused, in its own words", cell_of(tree, refuses, QStringLiteral("Answers")));
	check(cell_of(tree, dead, QStringLiteral("Answers")).contains(QStringLiteral("no answer")) &&
	          cell_of(tree, dead, QStringLiteral("Answered")).endsWith(QStringLiteral("never")),
	      "a node off the air is no answer, and never answered", cell_of(tree, dead, QStringLiteral("Answers")));
	check(cell_of(tree, dead, QStringLiteral("Name")).contains(dead.left(8)),
	      "  and a node with no name yet shows its key", cell_of(tree, dead, QStringLiteral("Name")));
	/* netcfgd's state sorts with fuzznet's: refused, then off the air, then answering. */
	check(cell_of(tree, up, QStringLiteral("Answers")).startsWith(QStringLiteral("OK")) &&
	          !cell_of(tree, refuses, QStringLiteral("Answers")).startsWith(QStringLiteral("OK")),
	      "  each said in fuzznet's word for its state", cell_of(tree, refuses, QStringLiteral("Answers")));

	setenv("FLEET_MODE", "down", 1);
	tree->choose(up);
	check(round_of(&view), "a second round ends");
	check(cell_of(tree, up, QStringLiteral("Name")).startsWith(QStringLiteral("router-1")) &&
	          cell_of(tree, up, QStringLiteral("Answers")).contains(QStringLiteral("no answer")) &&
	          !cell_of(tree, up, QStringLiteral("Answered")).endsWith(QStringLiteral("never")),
	      "a node that stops answering keeps its name and when it last did",
	      cell_of(tree, up, QStringLiteral("Answers")));
	/* What it said is under the list, for the one chosen: the same long sentence
	 * on every row took half the width and put the columns after it off a phone. */
	QLabel *under = view.findChild<QLabel *>(QStringLiteral("fleet_note"));
	check(cell_of(tree, up, QStringLiteral("Answers")).endsWith(QStringLiteral("no answer")) && under &&
	          under->text().contains(QStringLiteral("cannot reach it")),
	      "  and says why under the list for the one chosen, the cell kept short",
	      under ? under->text() : QString());
	/* One whose node answers and has no netcfgd (10.1214), fuzznet's words as c/tests/node_fleet.sh
	 * has them from a fuzznetd. */
	setenv("FLEET_MODE", "bare", 1);
	check(round_of(&view), "a third round ends");
	check(cell_of(tree, up, QStringLiteral("Answers")).endsWith(QStringLiteral("no netcfgd there")) && under &&
	          under->text().contains(QStringLiteral("0 of 2 nodes answering, 1 without netcfgd")) &&
	          under->text().contains(QStringLiteral("carries messages for the estate")),
	      "a member with no netcfgd is said to have none, and not counted as one that is silent",
	      cell_of(tree, up, QStringLiteral("Answers")) + QLatin1Char('\n') + (under ? under->text() : QString()));
	setenv("FLEET_MODE", "down", 1);
	check(round_of(&view), "  and a fourth, it silent again");
	/* The holds (10.1022) and the alarms (10.1026), read once a round by `ncfg
	 * holds` and `ncfg alarms`: counted in fuzznet's own columns. */
	tree->show_peers(false);
	check(machine_cell(tree, up.left(16), QStringLiteral("State")).contains(QStringLiteral("kept on until")) &&
	          !machine_cell(tree, refuses.left(16), QStringLiteral("State")).contains(QStringLiteral("kept on")),
	      "the machine a hold stands on says so, and one whose hold ended does not",
	      machine_cell(tree, up.left(16), QStringLiteral("State")) + QStringLiteral(" / ") +
	          machine_cell(tree, refuses.left(16), QStringLiteral("State")));
	tree->show_peers(true);
	check(cell_of(tree, up, QStringLiteral("Alarms")).contains(QStringLiteral("2")) &&
	          !cell_of(tree, refuses, QStringLiteral("Alarms")).contains(QStringLiteral("2")),
	      "a machine's alarms say how many", cell_of(tree, up, QStringLiteral("Alarms")) + QStringLiteral(" / ") +
	          cell_of(tree, refuses, QStringLiteral("Alarms")));
	setenv("FLEET_MODE", "up", 1);

	QStringList seen;
	QObject::connect(&view, &ncfg_fleet_view::opened, &view,
	                 [&seen](const QString &key) { seen << key; });
	tree->choose(refuses);
	if (auto *open = view.findChild<QPushButton *>(QStringLiteral("fleet_open"))) {
		open->click();
	}
	check(seen == QStringList { refuses }, "Open asks for the chosen node, by its whole key",
	      seen.join(QLatin1Char(' ')));

	/* Whether the estate's settings are the same everywhere (10.1085): what `ncfg config
	 * compare` says, the differences as it writes them and its last word above them. */
	if (auto *compare = view.findChild<QPushButton *>(QStringLiteral("fleet_compare"))) {
		compare->click();
		QDialog       *shown = nullptr;
		QPlainTextEdit *text = nullptr;
		QElapsedTimer  waited;

		waited.start();
		while (!(text && text->isVisible()) && waited.elapsed() < GUARD_MS) {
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

	/* A phone's list is its own node's (10.1129): fuzznet's built-in hold, switch,
	 * settings and the rest, asked of the node off the window's thread (fuzznet sec
	 * 2030), netcfgd's own hold and switch not offered beside them. */
	{
		QTemporaryDir    own(QStringLiteral("/tmp/ncf.XXXXXX"));
		const QByteArray slow_path = QFile::encodeName(own.path() + QStringLiteral("/slow.sock"));
		{
			std::atomic<int> ticks{0};
			slow_node        slow(slow_path, 1500, &ticks);
			const QStringList one { up };
			ncfg_fleet_view  phone([&one]() { return one; }, nullptr, QString::fromUtf8(slow_path));
			fzn_estate_tree *list = phone.machine_tree();

			phone.set_wait(1500);
			list->show_peers(true);
			/* The window's own timer, running from before the first question: the
			 * node counts it, from its side, over every answer it keeps out. */
			QTimer ticking;

			ticking.setInterval(10);
			QObject::connect(&ticking, &QTimer::timeout, [&ticks]() { ticks++; });
			ticking.start();
			check(round_of(&phone), "a phone's round ends, its node slow");
			list->choose(up);
			const QStringList words = list->actions();
			check(words.count(QStringLiteral("Keep it up for an hour")) == 1 &&
			          words.count(QStringLiteral("Turn on")) == 1 && words.contains(QStringLiteral("Lost or stolen...")),
			      "  its list offers fuzznet's own actions, once each", words.join(QStringLiteral(", ")));
			const bool asked = phone.hold_selected(60);
			/* Back with the list still asking: the answer was not waited for
			 * here. And the window's own timer ran while the node held every
			 * answer, which the node counts from its side, between each question
			 * and its answer: order, not seconds, so a loaded machine slows the
			 * node's sleep and the window alike. */
			const bool busy_at_return = list->busy();

			check(asked && slow.asked >= 1 && busy_at_return,
			      "  a hold asked of a slow node is asked, and returns while it is out",
			      QStringLiteral("asked %1, node asked %2, busy at return %3")
			          .arg(asked).arg(slow.asked).arg(busy_at_return));
			const bool landed = settled(list);

			ticking.stop();
			check(landed && slow.answered == slow.asked && slow.ran_least >= 1,
			      "  and the window's own timer ran while each answer was out",
			      QStringLiteral("%1 asked, %2 answered, least %3 tick(s) between a question and its answer")
			          .arg(slow.asked).arg(slow.answered).arg(slow.ran_least));
			list->stop_asking();
		}

		/* A real node: what the list asks lands on it. */
		const QString ncfg_real = QDir(QCoreApplication::applicationDirPath() + QStringLiteral("/../../../../c"))
		                              .absoluteFilePath(QStringLiteral("ncfg"));
		const QString node_socket = own.path() + QStringLiteral("/node.sock");
		const int     port = 35000 + (int)(QCoreApplication::applicationPid() % 400);
		QProcess      node;

		QDir().mkpath(own.path() + QStringLiteral("/node"));
		(void)QFile::setPermissions(own.path() + QStringLiteral("/node"),
		                            QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
		node.setProgram(QStringLiteral("timeout"));
		node.setArguments({ QStringLiteral("-k"), QStringLiteral("5"), QStringLiteral("120"), ncfg_real,
		                    QStringLiteral("host"), QStringLiteral("--fuzznet-dir=%1/node").arg(own.path()),
		                    QStringLiteral("--socket=%1").arg(node_socket), QStringLiteral("--no-log-file"),
		                    QStringLiteral("--udp-port=%1").arg(port),
		                    QStringLiteral("--fuzznet-service=%1").arg(NCFG_FUZZNET_SERVICE),
		                    QStringLiteral("--fuzznet-product=%1").arg(NCFG_FUZZNET_PRODUCT) });
		node.setStandardOutputFile(QProcess::nullDevice());
		node.setStandardErrorFile(QProcess::nullDevice());
		node.start();
		for (int look = 0; look < 100 && !QFile::exists(node_socket); look++) {
			QThread::msleep(100);
		}
		check(QFile::exists(node_socket), "a node of the phone's own serves", ncfg_real);
		{
			const QStringList none;
			ncfg_fleet_view   phone([&none]() { return none; }, nullptr, node_socket);
			fzn_estate_tree  *list = phone.machine_tree();
			QElapsedTimer     waited;

			list->show_peers(true);
			check(round_of(&phone), "a round of the phone's list ends");
			waited.start();
			while (first_peer(list).isEmpty() && waited.elapsed() < GUARD_MS) {
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
			}
			const QString self = first_peer(list);
			check(self.size() == 64, "  its rows are the node's, read off the window's thread", list->lines().join('\n'));
			list->choose(self);
			QStringList told;
			bool        asking_when_told = true;
			auto        counted = QObject::connect(&phone, &ncfg_fleet_view::acted, &phone,
			                                       [&](bool worked, const QString &text) {
				told << QStringLiteral("%1 %2").arg(worked ? QStringLiteral("done") : QStringLiteral("not done"), text);
				asking_when_told = list->asking();
			});
			const bool held = phone.hold_selected(60);

			check(held && settled(list) &&
			          list->asked(self).startsWith(QStringLiteral("Keep it up for an hour: Held up")),
			      "  a hold is fuzznet's, and its answer lands on the row", list->asked(self));
			/* fuzznet's built-ins are told as they land (its sec 2057): before it, a
			 * phone's hold was never said to be over. */
			QElapsedTimer waited_told;

			waited_told.start();
			while (told.isEmpty() && waited_told.elapsed() < GUARD_MS) {
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
			}
			check(told.size() == 1 && told.first().startsWith(QStringLiteral("done Held up")) && !asking_when_told,
			      "  and is said over once, as it landed, the row no longer asked of", told.join(QStringLiteral(", ")));
			/* The node's rows are the tree's, as its built-in read them again: the
			 * chosen machine's netcfgd peer is found among them. A peer naming no
			 * machine is its own, by its key's first 16 digits. */
			QString machine;
			for (const fzn_estate_row &row : list->rows()) {
				if (row.peer == self) {
					machine = row.machine.isEmpty() ? row.peer.left(16) : row.machine;
				}
			}
			bool among = false;
			for (const fzn_estate_row &row : list->peers_of(machine)) {
				among = among || row.peer == self;
			}
			check(!machine.isEmpty() && among, "  and the tree holds the node's rows, its peer under its machine",
			      QStringLiteral("machine \"%1\", %2 row(s)").arg(machine).arg(list->rows().size()));
			char reply[4096] = "";
			char why[256] = "";
			int  silent = 0;

			check(ncfg_fuzznet_ask(node_socket.toUtf8().constData(), "list hostup 0", reply, sizeof(reply), 5000,
			                       &silent, why, sizeof(why)) && strstr(reply, "kept-up"),
			      "  and stands on the node, as fuzznet keeps it", QString::fromUtf8(reply[0] ? reply : why));
			check(phone.switch_selected(true) && settled(list) &&
			          list->asked(self).startsWith(QStringLiteral("Turn on: Turned on")),
			      "  the switch is fuzznet's", list->asked(self));
			check(phone.hold_selected(0) && settled(list) &&
			          list->asked(self).startsWith(QStringLiteral("Let it go: Let go")),
			      "  and so is letting go", list->asked(self));
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
			check(told.size() == 3, "  each said over once", told.join(QStringLiteral(", ")));
			QObject::disconnect(counted);
		}
		node.terminate();
		if (!node.waitForFinished(5000)) {
			node.kill();
			node.waitForFinished(2000);
		}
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
		while (!(said && said->text().startsWith(QStringLiteral("published"))) && waited.elapsed() < GUARD_MS) {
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
		auto *let = view.findChild<QPushButton *>(QStringLiteral("fleet_let"));

		check(let != nullptr, "the fleet tab has What it may do");
		if (let) {
			const QString key = QString(64, QLatin1Char('a'));

			tree->choose(key);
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
			while (!(said && said->text().contains(QStringLiteral("may look"))) && waited.elapsed() < GUARD_MS) {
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
			limit.start(GUARD_MS);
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
		/* The chosen machine held for an hour and let go (10.1022), asked off the
		 * window's thread as the list's own actions. */
		tree->choose(up);
		const QString held = up;
		QElapsedTimer one_action;

		one_action.start();
		check(view.hold_selected(60), "keep it up for an hour starts", held);
		wait();
		/* How long one quick action takes on this machine now, in this run: the
		 * slow stand-in below sleeps a good many times that, so that the quick
		 * one lands first at any load, which is what is judged. */
		const qint64 quick_baseline = one_action.elapsed();
		setenv("FLEET_SLOW", qPrintable(QString::number(qMax<qint64>(3, quick_baseline * 8 / 1000 + 1))), 1);
		check(view.hold_selected(0), "let it go starts");
		wait();
		check(view.switch_selected(true), "turn on starts");
		wait();
		check(view.switch_selected(false), "turn off starts");
		wait();
		/* Each action said to be over as its own answer lands (fuzznet sec 2057),
		 * whichever row is chosen meanwhile: a slow hold of one machine, a quick
		 * one of another, and the slow one chosen again while both wait. Said by
		 * polling the chosen row's asking(), the quick one waited out the slow. */
		{
			QStringList   told;
			QElapsedTimer took;
			auto          counted = QObject::connect(&view, &ncfg_fleet_view::acted, &view,
			                                         [&](bool, const QString &text) {
				told << QStringLiteral("%1 at %2 ms").arg(text).arg(took.elapsed());
			});

			tree->choose(dead);
			took.start();
			const bool slow_asked = view.hold_selected(60);
			tree->choose(up);
			const bool quick_asked = view.hold_selected(60);
			tree->choose(dead);
			wait();
			const qint64 quick_ms = took.elapsed();
			const bool   slow_waiting = tree->asking();

			check(slow_asked && quick_asked && told.size() == 1 && slow_waiting,
			      "a quick action is said over as it lands, a slow one still waiting",
			      told.join(QStringLiteral(", ")) + QStringLiteral("; the quick one took %1 ms, one quick action %2 ms")
			          .arg(quick_ms).arg(quick_baseline));
			wait();
			check(told.size() == 2 && !tree->asking(), "  and the slow one as it lands, each told once",
			      told.join(QStringLiteral(", ")));
			QObject::disconnect(counted);
		}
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

	/* A wide estate, one answer slow: never more than four asked at once, and
	 * more than one: how many were being asked at each moment is read from the
	 * stand-in's own start and end lines, in the order they came, so it is the
	 * same at any load. A serial round never has two out at once. */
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
	      "ten nodes are all asked, at most four at once, and more than one",
	      QStringLiteral("%1 asked, %2 deepest").arg(lines).arg(deepest));
	members.removeLast();
	check(round_of(&view) && peers_shown(tree) == 9, "a node gone from the estate leaves the list",
	      QString::number(peers_shown(tree)));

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
		limit.start(GUARD_MS);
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
	QString past_ascii;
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
				char    line[256];
				ssize_t got = 0;

				/* A line may arrive in pieces on a loaded machine: read to its end,
				 * or the end of what the peer sends, not one read's worth. */
				for (ssize_t more; got < (ssize_t)sizeof(line) && (got == 0 || !memchr(line, '\n', (size_t)got)) &&
				                   (more = ::read(fd, line + got, sizeof(line) - (size_t)got)) > 0;) {
					got += more;
				}
				const bool    asked = got > 21 && strncmp(line, "get setting host=bbbb", 21) == 0;
				const bool    past = got > 21 && strncmp(line, "get setting host=ffff", 21) == 0;
				const bool    hides = got > 21 && strncmp(line, "get setting host=eeee", 21) == 0;
				/* 10.1138: a name past ASCII, an emoji in it, as fuzznet's sec 2087
				 * carries it; and one with an override, which no name may hold. */
				const char   *says = asked ? "ok host nas-07\n"
				                   : past  ? "ok host \xc3\x85sas%20telefon%20\xf0\x9f\x93\xb1\n"
				                   : hides ? "ok host %e2%80%aemallory\n"
				                           : "ok absent\n";

				(void)!::write(fd, says, strlen(says));
			}
		});
		const QString   off(64, QLatin1Char('b'));
		ncfg_fleet_view dark([&off]() { return QStringList { off }; });
		QString         named;

		QObject::connect(&dark, &ncfg_fleet_view::named, &dark,
		                 [&named](const QString &, const QString &name) { named = name; });
		check(round_of(&dark), "a round of a node that tells nothing ends");
		fzn_estate_tree *shown = dark.machine_tree();
		shown->show_peers(true);
		dark.refresh();
		/* The name is asked off the window's thread and lands when it lands, and the
		 * round the refresh started says refused only when it ends: both waited for
		 * by what arrives, not by a time. */
		QElapsedTimer name_wait;

		name_wait.start();
		while ((named.isEmpty() || !cell_of(shown, off, QStringLiteral("Name")).startsWith(named) ||
		        !cell_of(shown, off, QStringLiteral("Answers")).contains(QStringLiteral("refused"))) &&
		       name_wait.elapsed() < GUARD_MS) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		}
		check(named == QStringLiteral("nas-07") && cell_of(shown, off, QStringLiteral("Name")).startsWith(named) &&
		          cell_of(shown, off, QStringLiteral("Answers")).contains(QStringLiteral("refused")),
		      "  and it is shown by the estate's name for it",
		      cell_of(shown, off, QStringLiteral("Name")) + QStringLiteral(" / ") +
		          cell_of(shown, off, QStringLiteral("Answers")) + QStringLiteral(" / named ") + named);

		const QString   phone(64, QLatin1Char('f'));
		const QString   hiding(64, QLatin1Char('e'));
		ncfg_fleet_view far([&phone, &hiding]() { return QStringList { phone, hiding }; });
		QHash<QString, QString> names;

		QObject::connect(&far, &ncfg_fleet_view::named, &far,
		                 [&names](const QString &key, const QString &name) { names.insert(key, name); });
		check(round_of(&far), "a round of two nodes that tell nothing ends");
		fzn_estate_tree *listed = far.machine_tree();
		listed->show_peers(true);
		far.refresh();
		QElapsedTimer waited;
		waited.start();
		while ((!names.contains(phone) || !cell_of(listed, phone, QStringLiteral("Name")).startsWith(names.value(phone))) &&
		       waited.elapsed() < GUARD_MS) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		}
		past_ascii = names.value(phone);
		check(past_ascii == QStringLiteral("\u00c5sas telefon \U0001f4f1") &&
		          cell_of(listed, phone, QStringLiteral("Name")).startsWith(past_ascii),
		      "a name past ASCII, an emoji in it, is shown as it is (10.1138)",
		      cell_of(listed, phone, QStringLiteral("Name")) + QStringLiteral(" / named ") + past_ascii);
		check(!names.contains(hiding) &&
		          !cell_of(listed, hiding, QStringLiteral("Name")).contains(QStringLiteral("mallory")),
		      "  and one that turns the writing's direction is not shown as a name",
		      cell_of(listed, hiding, QStringLiteral("Name")));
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
		while (!(go && go->isEnabled()) && waited.elapsed() < GUARD_MS) {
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
		while (!ended && waited.elapsed() < GUARD_MS) {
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
			/* The name the estate gave in UTF-8, as the tab read it above. */
			emit fleet->named(up, past_ascii);
			check(!past_ascii.isEmpty() && shown >= 0 &&
			          box->itemText(shown) == QStringLiteral("%1 (%2)").arg(past_ascii, up.left(16)),
			      "  and a name past ASCII is the box's as it is (10.1138)",
			      box ? box->itemText(shown) : QString());
		}
		if (fleet && tabs) {
			tabs->setCurrentWidget(fleet);
			emit fleet->opened(up);
			check(tabs->currentWidget() != fleet,
			      "and opening the node it is on goes to that node's tabs");
		}
	}

	/* A finger's tap on a machine shuts and opens its peers (10.1150), where
	 * the arrow is 20 pixels wide. Last, as it makes the program a phone's. */
	{
		qtkit_set_finger(1);
		qtkit_start(app);
		const QStringList one { up };
		ncfg_fleet_view   touched([&one]() { return one; });

		touched.machine_tree()->show_peers(false);
		touched.resize(700, 600);
		touched.show();
		check(round_of(&touched), "a round ends for a finger to tap on");
		auto            *rows = touched.machine_tree()->findChild<QTreeWidget *>();
		/* Asked for anew each time: the list is made again at every answer. */
		const auto machine = [rows]() { return rows->topLevelItem(0); };
		check(rows && machine() && machine()->childCount() > 0 && machine()->isExpanded(),
		      "a machine shows its peers");
		if (rows && machine()) {
			QWidget         *on = rows->viewport();
			QPointingDevice *finger = QTest::createTouchDevice();
			const auto       tap = [&]() {
				QTest::qWait(QApplication::doubleClickInterval() + 100);
				const QRect  row = rows->visualItemRect(machine());
				const QPoint at(row.left() + 60, row.center().y());
				/* No wait between, which a loaded machine makes a hold of. */
				QTest::touchEvent(on, finger).press(1, at, on);
				QTest::touchEvent(on, finger).release(1, at, on);
			};
			/* Waited for: the list may be being made anew as it is asked. */
			const auto comes_to = [&](bool open) {
				return QTest::qWaitFor([&]() { return machine()->isExpanded() == open; }, 10000);
			};

			tap();
			check(comes_to(false), "  a tap on it shuts them");
			check(machine()->isSelected(), "    and chooses it as before");
			check(round_of(&touched), "  another round ends");
			check(comes_to(false), "    and they are shut still");
			tap();
			check(comes_to(true), "  and another tap opens them");
			check(round_of(&touched), "  a third round ends");
			check(comes_to(true), "    and they are open still");
		}
	}

	if (failures == 0) {
		fprintf(stderr, "fleet_tab: all checks passed\n");
	} else {
		fprintf(stderr, "fleet_tab: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
