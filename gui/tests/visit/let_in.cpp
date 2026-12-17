/*
 * let_in.cpp -- an admin letting somebody in from the window (project.md 10.1077),
 * against a netcfgd `tests/live/gui_visit.sh` runs, which starts over on the way to
 * serve its port. Prints what is to be given, for the script to go there with.
 *
 *     let_in NAME            let in, and say what to give
 *     let_in NAME refused    and it has to be refused, with the reason printed
 *
 * HOW IT STOPS: one wait, of 60 s at most.
 */
#include "../../src/let_in_dialog.h"
#include "../../src/ncfg_connection.h"

#include <QApplication>
#include <QDeadlineTimer>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>

#include <cstdio>

int main(int argc, char **argv)
{
	QApplication    app(argc, argv);
	ncfg_connection connection;
	QString         error;
	const bool      refused = argc > 2;

	if (argc < 2 || !connection.open(QString(), &error)) {
		fprintf(stderr, "let_in: no netcfgd: %s\n", qPrintable(error));
		return 1;
	}
	ncfg_let_in_dialog dialog(&connection);
	auto              *given = dialog.findChild<QLabel *>(QStringLiteral("let_in_given"));
	auto              *note = dialog.findChild<QLabel *>(QStringLiteral("let_in_note"));
	auto              *go = dialog.findChild<QPushButton *>(QStringLiteral("let_in_go"));
	auto              *name = dialog.findChild<QLineEdit *>(QStringLiteral("let_in_name"));

	dialog.show();
	name->setText(QString::fromLocal8Bit(argv[1]));
	go->click();
	QDeadlineTimer deadline(60000);
	while (!given->isVisible() && !go->isEnabled() && !deadline.hasExpired()) {
		QApplication::processEvents(QEventLoop::AllEvents, 20);
	}
	printf("%s\nnote: %s\n", qPrintable(given->text()), qPrintable(note->text()));
	return given->isVisible() == refused;
}
