/*
 * live_visit.cpp -- the window logging in to a netcfgd that is none of this
 * person's (project.md 10.1049), run by `tests/live/gui_visit.sh`, which has let
 * `al` in there and gives the code and the password in the environment.
 *
 * WHY THIS EXISTS
 *   `join_host` puts a script in `ncfg`'s place, so nothing it sees is answered by
 *   another machine. What is at stake here is the routing: the window is told that
 *   this machine's root node is the way to the estate, and a visit goes by the
 *   person's own host.
 *
 * HOW IT STOPS: every wait is a deadline of 20 s at most.
 */
#include "../../src/another_host_dialog.h"
#include "../../src/main_window.h"
#include "../../src/ncfg_connection.h"

#include <QApplication>
#include <QComboBox>
#include <QDeadlineTimer>
#include <QLabel>
#include <QLineEdit>
#include <QProcess>
#include <QPushButton>
#include <QSysInfo>
#include <QTimer>

#include <cstdio>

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

template <typename done_t> static bool wait_for(done_t done)
{
	QDeadlineTimer deadline(20000);

	while (!done() && !deadline.hasExpired()) {
		QApplication::processEvents(QEventLoop::AllEvents, 20);
	}
	return done();
}

int main(int argc, char **argv)
{
	QApplication    app(argc, argv);
	ncfg_connection connection;
	const QString   code = qEnvironmentVariable("NCFG_VISIT_CODE");
	const QString   password = qEnvironmentVariable("NCFG_VISIT_PASSWORD");
	QString         said;

	if (code.isEmpty() || password.isEmpty()) {
		fprintf(stderr, "live_visit: run by tests/live/gui_visit.sh\n");
		return 1;
	}
	ncfg_main_window window(&connection);
	auto *nodes = window.findChild<QComboBox *>(QStringLiteral("hosts"));
	auto *button = window.findChild<QPushButton *>(QStringLiteral("join_host"));

	window.show();
	check(nodes && button && nodes->count() == 1, "the window knows this machine alone");
	if (!nodes || !button) {
		return 1;
	}
	const bool again = qEnvironmentVariableIsSet("NCFG_VISIT_AGAIN");
	/* By the code and the name, or as a machine from before by the password. */
	auto answer = [&](const QString &word) {
		QTimer::singleShot(500, &app, [&, word]() {
			for (QWidget *widget : QApplication::topLevelWidgets()) {
				if (auto *dialog = qobject_cast<ncfg_another_host_dialog *>(widget)) {
					if (again) {
						auto *known = dialog->findChild<QComboBox *>(QStringLiteral("visited"));

						check(wait_for([&]() { return known->count() == 2; }),
						      "the machine from before is offered");
						known->setCurrentIndex(1);
					} else {
						dialog->findChild<QLineEdit *>(QStringLiteral("code"))->setText(code);
						dialog->findChild<QLineEdit *>(QStringLiteral("login_name"))
						    ->setText(QStringLiteral("al"));
					}
					dialog->findChild<QLineEdit *>(QStringLiteral("password"))->setText(word);
					dialog->accept();
				}
			}
		});
		button->click();
	};
	auto says = [&](const QString &words) {
		for (QLabel *label : window.findChildren<QLabel *>()) {
			if (label->text().contains(words)) {
				return true;
			}
		}
		return false;
	};

	if (!again) {
		answer(QStringLiteral("no-such-password-here"));
		check(wait_for([&]() { return says(QStringLiteral("not let in")); }) && nodes->count() == 1 &&
		          button->isEnabled(),
		      "another password is refused in words, and the box is as it was");
	}
	answer(password);
	check(wait_for([&]() { return nodes->currentData().toString().size() == 64; }),
	      again ? "  and its password alone goes there again"
	            : "a code, a name and a password put that machine in the box, chosen");
	for (QLabel *label : window.findChildren<QLabel *>()) {
		said += label->text() + QLatin1Char('\n');
	}
	check(connection.node() == nodes->currentData().toString() && !connection.node().isEmpty(),
	      "and the window is on it", said);

	QList<ncfg_link_row> links;
	QString              error;
	check(wait_for([&]() { return connection.links(&links, &error) && !links.isEmpty(); }),
	      "and its links are read", error);
	check(wait_for([&]() { return nodes->currentText().startsWith(QSysInfo::machineHostName()); }),
	      "and it is called what it calls itself", nodes->currentText());
	if (qEnvironmentVariableIsSet("NCFG_VISIT_SHOT")) {
		window.resize(1100, 700);
		QApplication::processEvents();
		window.grab().save(qEnvironmentVariable("NCFG_VISIT_SHOT"));
	}
	if (again) {
		const QString run = qEnvironmentVariable("NCFG_VISIT_RUN");

		check(QProcess::execute(QStringLiteral("ncfg"), {QStringLiteral("visitor"),
		          QStringLiteral("forbid"), QStringLiteral("al"), QStringLiteral("--run-dir"), run}) == 0,
		      "the owner puts them out");
		check(wait_for([&]() { return nodes->count() == 1; }) && connection.node().isEmpty() &&
		          says(QStringLiteral("no longer logged in")),
		      "  and the window is back on this machine, and says so");
		/* The panes read this machine now, and say their counts on the same line. */
		const QDeadlineTimer since(1500);
		while (!since.hasExpired()) {
			QApplication::processEvents(QEventLoop::AllEvents, 20);
		}
		check(says(QStringLiteral("no longer logged in")), "  for long enough to be read");
	}
	fprintf(stderr, failures ? "live_visit: %d check(s) failed\n" : "live_visit: all checks passed\n",
	        failures);
	return failures ? 1 : 0;
}
