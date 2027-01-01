/*
 * live_wifi.cpp -- the wifi view against a real daemon, driven by its own
 * buttons.
 *
 * WHY THIS EXISTS
 *   The operator's report that started it was "the buttons don't work
 *   properly", and nothing in this repository could have answered it. The
 *   other probes under `gui/tests/` are widget logic with no daemon: they
 *   check that a state produces a rendering, given the state. What none of
 *   them checks is whether the state ever arrives -- whether pressing `scan`
 *   fills the table, whether `activate radio` leaves a supplicant running,
 *   whether a button that looks enabled does anything when pressed.
 *
 *   Every one of those is a join between the view, the C client, the socket
 *   and the daemon, and every fault this milestone was in a join.
 *
 * WHAT IT DRIVES
 *   The real `ncfg_wifi_view`, by clicking its real buttons, against a real
 *   netcfgd on a fake radio -- the same harness `tests/live/wifi_journey.sh`
 *   uses, for the same reason: a namespace has no wireless hardware, so the
 *   radio is a dummy link that `NCFG_SYS_CLASS_NET` calls wireless and the
 *   supplicant is one netcfgd starts through `NCFG_WPA_SUPPLICANT`.
 *
 *   Offscreen, so it needs a graphical session no more than it needs a person.
 *   `isVisible()` is deliberately never asserted: a widget in a window nobody
 *   showed is not visible, and a probe that checked it would be checking its
 *   own harness.
 */

#include "read_in.h"
#include "../../src/ncfg_connection.h"
#include "../../src/wifi_view.h"

#include <QApplication>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QMessageBox>
#include <QThread>
#include <QTimer>

#include <functional>

#include <cstdio>

static int failures;

static void check(const char *what, bool condition, const QString &detail = QString())
{
	if (condition) {
		printf("ok   %s\n", what);
	} else {
		printf("FAIL %s\n", what);
		if (!detail.isEmpty()) {
			printf("       %s\n", detail.toUtf8().constData());
		}
		failures++;
	}
	fflush(stdout);
}

/* A button by its label, which is what an operator presses. Found by text
 * rather than by object name on purpose: the label is the part a person acts
 * on, so a rename that changed it would be a change to the interface and
 * should be seen here. */
static QPushButton *button(QWidget *of, const char *label)
{
	for (QPushButton *candidate : of->findChildren<QPushButton *>()) {
		if (candidate->text() == QString::fromUtf8(label)) {
			return candidate;
		}
	}
	return nullptr;
}

/* The banner is hidden by `setVisible(false)` rather than removed, and a
 * widget in a window nobody showed reports `isVisible() == false` whatever it
 * was told -- so what is asked is whether the view *hid* it, which is
 * `isHidden()`. The distinction cost a confused half-hour in an earlier probe
 * and is the reason `isVisible()` is not used anywhere in this file. */
static bool contention_shown(QWidget *of)
{
	const QLabel *label = of->findChild<QLabel *>(QStringLiteral("contention"));
	return label && !label->isHidden();
}

static QString contention_text(QWidget *of)
{
	const QLabel *label = of->findChild<QLabel *>(QStringLiteral("contention"));
	return label ? label->text() : QString();
}

static QTableWidget *table_of(QWidget *of)
{
	const QList<QTableWidget *> tables = of->findChildren<QTableWidget *>();
	return tables.isEmpty() ? nullptr : tables.first();
}

/* Wait for something the daemon does asynchronously, pumping the event loop.
 *
 * Bounded and the timeout is the assertion, which is the shape this tree
 * settled on after a test that *hung* rather than failed: a hang stalls the
 * suite instead of reporting, and a GUI probe with a live daemon behind it is
 * exactly where one would happen. */
/* Answer a modal question the next time one is up.
 *
 * `QMessageBox::exec` runs its own event loop, so a probe that clicked the
 * button and then looked at the result would never reach the looking -- it
 * would sit in the dialog until the suite timed out. The click is queued
 * *before* the button that opens it, and it finds the dialog through
 * `activeModalWidget` rather than by keeping a pointer, because the dialog is
 * built inside the slot and does not exist yet when this is scheduled.
 *
 * Bounded by a retry count rather than by a single shot: on a loaded machine
 * the box may not be up on the first turn of the loop, and a probe that
 * silently did nothing would leave the test hanging in exactly the way this
 * exists to prevent.
 */
static void answer_modal(QMessageBox::StandardButton which, int tries = 100)
{
	QTimer::singleShot(0, [which, tries]() {
		QWidget *modal = QApplication::activeModalWidget();
		auto *box = qobject_cast<QMessageBox *>(modal);
		if (box) {
			QAbstractButton *press = box->button(which);
			if (press) {
				press->click();
				read_in();
			}
			return;
		}
		if (tries > 0) {
			answer_modal(which, tries - 1);
		}
	});
}

/* Press `Add` in the add-network dialog the next time one is up, the way
 * `answer_modal` answers a question box: the dialog is built and `exec`'d
 * inside the slot, so it is found rather than held. */
static void accept_add_dialog(int tries = 100)
{
	QTimer::singleShot(0, [tries]() {
		QWidget *modal = QApplication::activeModalWidget();
		if (modal && !qobject_cast<QMessageBox *>(modal)) {
			for (QPushButton *press : modal->findChildren<QPushButton *>()) {
				if (press->text().remove(QLatin1Char('&')) == QStringLiteral("Add") &&
				    press->isEnabled()) {
					press->click();
					read_in();
					return;
				}
			}
		}
		if (tries > 0) {
			accept_add_dialog(tries - 1);
		}
	});
}

/* How many joins the daemon has asked the supplicant for, read from the
 * daemon's log, where the fake supplicant prints each command it is sent.
 * -1 where the script running this named no log. */
static int selects_in_daemon_log()
{
	const QString path = QString::fromUtf8(qgetenv("NCFG_TEST_DAEMON_LOG"));
	if (path.isEmpty()) {
		return -1;
	}
	QFile file(path);
	if (!file.open(QIODevice::ReadOnly)) {
		return -1;
	}
	return QString::fromUtf8(file.readAll()).count(QStringLiteral("SELECT_NETWORK "));
}

static bool settles(const std::function<bool()> &done, int milliseconds = 8000)
{
	QElapsedTimer clock;
	clock.start();
	while (clock.elapsed() < milliseconds) {
		if (done()) {
			return true;
		}
		QCoreApplication::processEvents();
		QThread::msleep(50);
	}
	return done();
}

int main(int argc, char **argv)
{
	QApplication app(argc, argv);

	ncfg_connection connection;
	QString error;
	if (!connection.open(QString(), &error)) {
		printf("FAIL the view can reach netcfgd\n       %s\n",
		    error.toUtf8().constData());
		return 1;
	}
	check("the view can reach netcfgd", true);

	/* The status line is the button feedback the report was about, so every
	 * step records what it said. */
	QString reported;
	ncfg_wifi_view view(&connection);
	QObject::connect(&view, &ncfg_wifi_view::reported,
	    [&reported](const QString &line) { reported = line; });
	view.refresh();
	read_in();

	QPushButton *activate = button(&view, "activate radio");
	QPushButton *scan = button(&view, "scan");
	QPushButton *add = button(&view, "add");
	QPushButton *join = button(&view, "join");
	if (!activate || !scan || !add || !join) {
		printf("FAIL the view has its buttons\n");
		return 1;
	}
	check("the view has its buttons", true);

	/* 1. Nothing configured: the radio is offered and the rest is refused.
	 *
	 * The state a fresh install is in, and the one the operator was in. A view
	 * that enabled `scan` here would be offering an action that cannot work --
	 * netcfgd runs no supplicant on a radio nobody has activated. */
	check("with no radio activated, scanning is not offered", !scan->isEnabled());
	check("nor joining", !join->isEnabled());
	check("but activating is", activate->isEnabled());
	check("and the status line says which radio and why",
	    reported.contains(QStringLiteral("wlp")) || reported.contains(QStringLiteral("radio0")),
	    QStringLiteral("status was: %1").arg(reported));
	check("and says it is not activated",
	    reported.contains(QStringLiteral("not activated")),
	    QStringLiteral("status was: %1").arg(reported));

	/* 2. Pressing it does something.
	 *
	 * The whole of the report in one assertion: a button that looks live and
	 * changes nothing is worse than one that is greyed, because the operator
	 * has no way to tell it apart from a slow one. */
	activate->click();
	read_in();
	check("pressing activate leaves the radio netcfgd's",
	    settles([&] {
		    QList<ncfg_radio_row> radios;
		    QString ignored;
		    if (!connection.radios(&radios, &ignored)) {
			    return false;
		    }
		    for (const ncfg_radio_row &radio : radios) {
			    if (radio.activated && radio.supplicant) {
				    return true;
			    }
		    }
		    return false;
	    }),
	    QStringLiteral("status was: %1").arg(reported));

	view.refresh();
	read_in();
	check("and scanning is offered afterwards", scan->isEnabled());

	/* 3. Scanning fills the table, which is what makes `add` reachable. */
	QTableWidget *table = table_of(&view);
	check("the view has a table", table != nullptr);
	if (!table) {
		return 1;
	}
	/* Activating scans on its own, and that is deliberate: an operator who
	 * pressed it wants the list, not a second button. Asserted rather than
	 * assumed, because the first version of this expected an empty table
	 * here and was wrong about the design rather than about the code. */
	check("activating scans straight away, so the table is already filled",
	    table->rowCount() > 0, QStringLiteral("rows: %1").arg(table->rowCount()));

	const int found = table->rowCount();
	scan->click();
	read_in();
	check("and pressing scan again refills it", table->rowCount() == found,
	    QStringLiteral("rows: %1, status: %2").arg(table->rowCount()).arg(reported));
	check("and the status line says how many were found",
	    reported.contains(QStringLiteral("access point")),
	    QStringLiteral("status was: %1").arg(reported));

	/* 4. Selecting a row enables the thing to do with it.
	 *
	 * `add` is for a network with no `network` block and `join` is for one
	 * that has one -- the boundary 0013 draws, expressed as which button
	 * lights up rather than as a refusal after the press. */
	table->setCurrentCell(0, 0);
	QCoreApplication::processEvents();
	check("selecting an unconfigured network offers to add it", add->isEnabled());
	check("and does not offer to join what the config does not describe",
	    !join->isEnabled());

	/* 4b. Adding a network from the window joins it, as the tray's does
	 * (10.774). It wrote the block, re-scanned and stopped, so the operator
	 * who picked a network and pressed Add was left where they were with a
	 * `join` button still to find. The open network in range is the one
	 * with no passphrase to type; the join is read where it lands, as the
	 * `SELECT_NETWORK` the daemon sends the supplicant. */
	{
		int open_row = -1;
		for (int i = 0; i < table->rowCount(); i++) {
			const QTableWidgetItem *security = table->item(i, 2);
			const QTableWidgetItem *configured = table->item(i, 3);
			if (security && security->text() == QStringLiteral("open") &&
			    (!configured || configured->text().isEmpty())) {
				open_row = i;
				break;
			}
		}
		const int before = selects_in_daemon_log();
		check("the script names the daemon's log, so a join can be seen", before >= 0);
		check("an open network nothing names yet is in range", open_row >= 0);
		if (open_row >= 0 && before >= 0) {
			table->setCurrentCell(open_row, 0);
			QCoreApplication::processEvents();
			accept_add_dialog();
			add->click();
			read_in();
			check("adding it from the window asks the daemon to join it",
			    settles([&] { return selects_in_daemon_log() > before; }, 15000),
			    QStringLiteral("status was: %1").arg(reported));
		}
	}

	/* 5. Another manager on the radio, which is the condition that makes
	 * everything else on this tab behave oddly -- and which the view never
	 * surfaced. netcfgd works it out for every plan by reading the files other
	 * daemons leave in /run; the wifi tab simply never looked.
	 *
	 * Invented here rather than requiring a real NetworkManager: what
	 * `contention.rs` reads is a file, and writing one is the whole of what a
	 * running NM contributes to this question. */
	/* **The claim, not the banner.** The banner carries whatever the planner
	 * warns about this radio, and by this point in a full `gui_wifi.sh` run
	 * other probes have configured wifi networks -- which warns about a radio
	 * with no supplicant on it. Asserting the banner is hidden therefore
	 * depended on which probes had run first: it passed alone and failed in
	 * the suite, which is the wrong way round for a check about NetworkManager
	 * to behave. */
	check("with no other manager, nothing is claimed",
	    !contention_text(&view).contains(QStringLiteral("NetworkManager")),
	    contention_text(&view));

	const QByteArray index = qgetenv("NCFG_TEST_RADIO_INDEX");
	const QString run_root = QString::fromUtf8(qgetenv("NCFG_RUN_ROOT"));
	const QString devices = run_root + QStringLiteral("/NetworkManager/devices");
	QDir().mkpath(devices);
	{
		QFile claim(devices + "/" + QString::fromUtf8(index));
		if (claim.open(QIODevice::WriteOnly)) {
			claim.write("[device]\nmanaged=true\n");
			claim.close();
		}
	}
	/*
	 * **The file alone is no longer a claim, and the running daemon half is
	 * arranged by `gui_wifi.sh`.** Decision 0145: NetworkManager has no
	 * `RuntimeDirectory=` and no `ExecStop=`, so its device files outlive it
	 * with `managed=true` still in them -- and netcfgd declining a radio on
	 * behalf of a daemon systemd had already stopped left a machine with no
	 * network manager at all. A claim now needs the file *and* a live
	 * process.
	 *
	 * The process half cannot be faked from here: this banner comes from the
	 * daemon's plan, so it is the *daemon's* `NCFG_PROC` that decides, not
	 * this process'. The script exports one before starting it.
	 *
	 * This test wrote only the file, so it began asserting that a banner
	 * appears for a daemon that is not there. It did not fail when 0145
	 * landed, because `gui_wifi.sh` runs only when the GUI is built and it
	 * was not. A test that cannot run is a test that cannot disagree.
	 */
	view.refresh();
	read_in();
	check("a radio another daemon manages is called out", contention_shown(&view));
	check("by name", contention_text(&view).contains(QStringLiteral("NetworkManager")),
	    contention_text(&view));
	check("with the command that hands it over",
	    contention_text(&view).contains(QStringLiteral("managed no")),
	    contention_text(&view));

	QFile::remove(devices + "/" + QString::fromUtf8(index));
	view.refresh();
	read_in();
	check("and the banner goes when the other manager does",
	    !contention_text(&view).contains(QStringLiteral("NetworkManager")),
	    contention_text(&view));

	/* 6. A daemon that goes away leaves nothing enabled.
	 *
	 * `refresh` decides what the buttons offer from what netcfgd last said,
	 * and its `links` failure used to return before any of that -- so the
	 * buttons kept exactly what the previous refresh had given them, against
	 * a radio the view could no longer see. Three of the four ways out of
	 * that function updated the buttons and one did not.
	 *
	 * **The view has to be populated first for this to mean anything.** A
	 * freshly built one starts with everything disabled whatever `refresh`
	 * does, so a check against a new view passes with the fault in place --
	 * measured, before this was written this way. Re-pointing the live
	 * connection at a socket that is not there is what makes it a transition
	 * rather than an initial state, and it is last because it leaves the
	 * connection closed. */
	QPushButton *leave = button(&view, "disconnect");
	check("the radio is usable before the daemon goes",
	    scan->isEnabled() && leave && leave->isEnabled());

	QString gone_why;
	connection.open(QStringLiteral("/nonexistent/netcfgd.sock"), &gone_why);
	view.refresh();
	read_in();
	check("a daemon that goes away leaves scanning disabled", !scan->isEnabled());
	check("and joining", !join->isEnabled());
	check("and leaving", leave && !leave->isEnabled());

	/* 7. Forgetting a network, which the table could not do at all.
	 *
	 * The saved list had `view / change` and `add by hand` above it and no way
	 * to remove a row: the only removal was `ncfg config rm wifi-<id>`,
	 * netcfgd's own filing, which a client is not supposed to know (0127).
	 * `wifi_forget` is the verb and this drives the button (0172).
	 *
	 * The network is added through the connection rather than through the
	 * `add` button, deliberately: that button opens a dialog and asks for a
	 * passphrase, which is a different join and has its own probe. What is
	 * under test here is the row, the button and the daemon.
	 *
	 * Re-opened first, because section 6 above leaves the connection pointed
	 * at a socket that is not there -- a forget against a closed connection
	 * would fail for the wrong reason and pass this section by accident. */
	QString back;
	check("the connection can be re-opened for the last section",
	    connection.open(QString(), &back), back);

	QString add_why;
	check("a network can be added to forget",
	    connection.wifi_add(QStringLiteral("466f7267657454686973"),
	        QStringLiteral("ForgetThis"), QStringLiteral("hunter2hunter2"), QString(), false,
	        nullptr, &add_why),
	    add_why);
	/* **A second one of this probe's own, to be left alone.**
	 *
	 * The check below used to assert that the saved list was non-empty
	 * afterwards, on the strength of a network another probe leaves behind --
	 * the comment said "the sections above leave `HomeFiber` configured" and
	 * the sections above are in `live_add_dialog.cpp`, a different program
	 * against the same daemon. So the assertion held only in the order
	 * `gui_wifi.sh` happens to run them in, and failed the moment this probe
	 * ran on its own. Named and added here, which is what the comment three
	 * lines further down already asks for. */
	check("and a second one that forgetting must not touch",
	    connection.wifi_add(QStringLiteral("4b65657054686973"), QStringLiteral("KeepThis"),
	        QStringLiteral("hunter2hunter2"), QString(), false, nullptr, &add_why),
	    add_why);
	view.refresh();
	read_in();

	QTableWidget *saved = view.findChild<QTableWidget *>(QStringLiteral("saved_networks"));
	QPushButton *forget = button(&view, "forget");
	if (!saved || !forget) {
		printf("FAIL the saved list has a forget button\n");
		failures++;
	} else {
		check("the saved list has a forget button", true);
		check("the network is in the saved list",
		    settles([&] {
			    view.refresh();
			    read_in();
			    return saved->rowCount() > 0;
		    }));
		/* Nothing selected is nothing to forget, and the button says so by
		 * being off. A destructive control that is live with no row chosen is
		 * one press away from removing whatever happens to be first. */
		saved->clearSelection();
		saved->setCurrentCell(-1, -1);
		check("with no row chosen the button is off", !forget->isEnabled());

		saved->selectRow(0);
		check("choosing a row offers it", forget->isEnabled());

		/* Cancel first: the question has to be a question. A probe that only
		 * ever answered Yes would pass with the dialog removed entirely. */
		answer_modal(QMessageBox::Cancel);
		forget->click();
		read_in();
		QCoreApplication::processEvents();
		/* **Named, not counted.** This asked whether the saved list was
		 * non-empty, and `HomeFiber` is in it from the sections above -- so it
		 * was true however the click went and could not fail. Caught by
		 * sabotaging the confirmation into `if (false && box.exec() ...)`,
		 * which bypasses the dialog entirely and left this green. */
		check("answering no keeps the network", settles([&] {
			QList<ncfg_saved_network_row> rows;
			QString why;
			if (!connection.saved_networks(&rows, &why)) {
				return false;
			}
			for (const ncfg_saved_network_row &entry : rows) {
				if (entry.id == QStringLiteral("ForgetThis")) {
					return true;
				}
			}
			return false;
		}, 2000));

		/* **The one that was added, not "no networks".** The sections above
		 * leave `HomeFiber` configured, so an empty list would be the wrong
		 * assertion -- it passed nothing and failed for a reason that had
		 * nothing to do with forgetting. Name the id. */
		const int before = saved->rowCount();
		int row = 0;
		for (int i = 0; i < saved->rowCount(); i++) {
			if (saved->item(i, 0) && saved->item(i, 0)->text() == QStringLiteral("ForgetThis")) {
				row = i;
			}
		}
		saved->selectRow(row);
		answer_modal(QMessageBox::Yes);
		forget->click();
		read_in();
		check("answering yes forgets it",
		    settles([&] {
			    QList<ncfg_saved_network_row> rows;
			    QString why;
			    if (!connection.saved_networks(&rows, &why)) {
				    return false;
			    }
			    for (const ncfg_saved_network_row &entry : rows) {
				    if (entry.id == QStringLiteral("ForgetThis")) {
					    return false;
				    }
			    }
			    return true;
		    }));
		check("and leaves the other network alone",
		    settles([&] {
			    QList<ncfg_saved_network_row> rows;
			    QString why;
			    if (!connection.saved_networks(&rows, &why)) {
				    return false;
			    }
			    for (const ncfg_saved_network_row &entry : rows) {
				    if (entry.id == QStringLiteral("KeepThis")) {
					    return true;
				    }
			    }
			    return false;
		    }, 2000));
		check("and the status line says so",
		    reported.contains(QStringLiteral("forgot")),
		    QStringLiteral("status was: %1").arg(reported));
		check("and the row goes from the table",
		    settles([&] {
			    view.refresh();
			    read_in();
			    return saved->rowCount() == before - 1;
		    }));

		/* 10.786: a network the scan shows, forgotten, no longer reads as
		 * configured in the scan -- it did until the next scan, with `join`
		 * still offered. Cafe is the one 4b added. */
		int cafe = -1;
		for (int i = 0; i < saved->rowCount(); i++) {
			if (saved->item(i, 0) && saved->item(i, 0)->text() == QStringLiteral("Cafe")) {
				cafe = i;
			}
		}
		check("the network added from the scan is saved", cafe >= 0);
		if (cafe >= 0) {
			/* A fresh scan first: section 6 took the daemon away, and the
			 * table is whatever the last scan before it left. */
			view.refresh();
			read_in();
			scan->click();
			read_in();
			QCoreApplication::processEvents();
			bool named_before = false;
			for (int i = 0; i < table->rowCount(); i++) {
				named_before = named_before ||
				    (table->item(i, 3) && table->item(i, 3)->text() == QStringLiteral("Cafe"));
			}
			check("  which the scan shows as configured, so the next check means something",
			    named_before);
			saved->selectRow(cafe);
			answer_modal(QMessageBox::Yes);
			forget->click();
			read_in();
			bool named = false;
			for (int i = 0; i < table->rowCount(); i++) {
				named = named ||
				    (table->item(i, 3) && table->item(i, 3)->text() == QStringLiteral("Cafe"));
			}
			check("and once forgotten the scan no longer names it", !named);
		}
	}

	printf("\n");
	if (failures) {
		printf("live_wifi: %d failed\n", failures);
		return 1;
	}
	printf("live_wifi: all checks passed\n");
	return 0;
}
