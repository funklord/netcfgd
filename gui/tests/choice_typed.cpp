/*
 * choice_typed.cpp -- a name typed in a qtkit_choice_edit is the name it has,
 * also where one it offers begins so. Typed key by key, since setText() never
 * went wrong.
 *
 * HOW IT STOPS: a fixed list of keys, and its events are taken once.
 */
#include <QApplication>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMainWindow>
#include <QVBoxLayout>

#include <cstdio>

#include "choice_edit.h"
#include "qtkit/qtkit_sheet.h"

static int failures;

static void check(const QString &got, const char *want, const char *what)
{
	const bool good = got == QString::fromLatin1(want);

	printf("choice_typed: %-58s %s\n", what, good ? "ok" : "FAILED");
	if (!good) {
		printf("          got \"%s\", not \"%s\"\n", qPrintable(got), want);
		failures++;
	}
}

/* The windows up, the program's main one among them. */
static int windows()
{
	int up = 0;

	for (const QWidget *top : QApplication::topLevelWidgets()) {
		up += top->isVisible() ? 1 : 0;
	}
	return up;
}

static void type(qtkit_choice_edit *box, const char *keys)
{
	box->lineEdit()->clear();
	for (const char *at = keys; *at; at++) {
		const int key = QChar::toUpper(static_cast<unsigned>(*at));

		for (const QEvent::Type way : {QEvent::KeyPress, QEvent::KeyRelease}) {
			QKeyEvent event(way, key, Qt::NoModifier, QString(QLatin1Char(*at)));
			QApplication::sendEvent(box->lineEdit(), &event);
		}
	}
}

int main(int argc, char **argv)
{
	QApplication     application(argc, argv);
	qtkit_choice_edit box({QStringLiteral("eth0"), QStringLiteral("eth1"), QStringLiteral("Wlan0")});

	box.show();
	box.activateWindow();
	QApplication::processEvents();
	box.lineEdit()->setFocus();
	type(&box, "eth");
	check(box.text(), "eth", "the start of a name offered stays what was typed");
	type(&box, "wlan0");
	box.lineEdit()->clearFocus();
	check(box.text(), "wlan0", "and so does one that differs by its capitals");
	type(&box, "eth1");
	check(box.text(), "eth1", "a whole name is that name");
	box.setCurrentIndex(box.findText(QStringLiteral("eth0")));
	check(box.text(), "eth0", "one chosen from the list is it");

	/* **On a phone its names are a sheet in the window**, as they were while
	 * it was netcfgd's ncfg_choice_edit: a second window ends the program
	 * there while a screen reader runs (in_window.h). */
	box.hide();
	qtkit_set_in_window(true);
	QMainWindow window;
	auto       *inside = new QWidget(&window);
	auto       *column = new QVBoxLayout(inside);
	auto       *phone = new qtkit_choice_edit({QStringLiteral("eth0"), QStringLiteral("eth1")}, inside);

	column->addWidget(phone);
	window.setCentralWidget(inside);
	window.resize(400, 700);
	window.show();
	QApplication::processEvents();
	const int before = windows();
	phone->showPopup();
	QApplication::processEvents();
	check(QStringLiteral("%1 sheet, %2 more windows")
	          .arg(qtkit_open_sheet() ? 1 : 0)
	          .arg(windows() - before),
	      "1 sheet, 0 more windows", "on a phone its names open as a sheet in the window");
	if (QWidget *sheet = qtkit_open_sheet()) {
		sheet->close();
	}
	phone->lineEdit()->setFocus();
	type(phone, "eth");
	QApplication::processEvents();
	check(phone->text(), "eth", "and what is typed there stays what was typed");
	/* **Typing opens no window either** (10.1125): qtkit's completed in a
	 * list under the field as one typed, and that list was a window of its
	 * own in in-window mode, until qtkit 8d2bed8. */
	check(QStringLiteral("%1 more windows").arg(windows() - before), "0 more windows",
	      "and typing there opens no window of its own");
	qtkit_set_in_window(false);

	printf("choice_typed: %s\n", failures ? "some checks FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
