/*
 * choice_typed.cpp -- a name typed in a ncfg_choice_edit is the name it has,
 * also where one it offers begins so. Typed key by key, since setText() never
 * went wrong.
 *
 * HOW IT STOPS: a fixed list of keys, and its events are taken once.
 */
#include <QApplication>
#include <QKeyEvent>
#include <QLineEdit>

#include <cstdio>

#include "choice_edit.h"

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

static void type(ncfg_choice_edit *box, const char *keys)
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
	ncfg_choice_edit box({QStringLiteral("eth0"), QStringLiteral("eth1"), QStringLiteral("Wlan0")});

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

	printf("choice_typed: %s\n", failures ? "some checks FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
