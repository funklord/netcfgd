/*
 * button_dialog.cpp -- the dialog described in button_dialog.h.
 */
#include "button_dialog.h"

#include "ncfg_connection.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QLoggingCategory>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

namespace {

Q_LOGGING_CATEGORY(button_log, "netcfgd.gui.button", QtInfoMsg)

/* What the standard gives the two buttons to find each other. */
constexpr int button_seconds = 120;

} /* namespace */

ncfg_button_dialog::ncfg_button_dialog(ncfg_connection *connection, const QString &interface,
    const QString &name, QWidget *parent)
    : QDialog(parent), connection(connection), interface(interface), name(name)
{
	setObjectName(QStringLiteral("button_dialog"));
	setWindowTitle(tr("Join by the button"));
	auto *layout = new QVBoxLayout(this);
	said = new QLabel(this);
	said->setObjectName(QStringLiteral("button_said"));
	said->setWordWrap(true);
	said->setMinimumWidth(fontMetrics().averageCharWidth() * 40);
	layout->addWidget(said, 1);

	auto *row = new QHBoxLayout();
	again_button = new QPushButton(tr("Try again"), this);
	again_button->setObjectName(QStringLiteral("button_again"));
	auto *close_button = new QPushButton(tr("Close"), this);
	/* On a phone the page's heading has the way out (in_window.cpp). */
	close_button->setProperty("ncfg_closes", true);
	row->addStretch(1);
	for (QPushButton *one : { again_button, close_button }) {
		one->setAutoDefault(false);
		row->addWidget(one);
	}
	layout->addLayout(row);

	clock = new QTimer(this);
	clock->setInterval(1000);
	connect(clock, &QTimer::timeout, this, &ncfg_button_dialog::look);
	connect(again_button, &QPushButton::clicked, this, &ncfg_button_dialog::press);
	connect(close_button, &QPushButton::clicked, this, &QDialog::accept);
	press();
	resize(sizeHint());
}

void ncfg_button_dialog::press()
{
	seconds_left = button_seconds;
	ask(true);
}

void ncfg_button_dialog::look()
{
	seconds_left--;
	ask(false);
}

void ncfg_button_dialog::ask(bool pressed)
{
	QString state;
	QString station;
	QString error;

	if (!connection->wifi_button(interface, pressed, &state, &station, &error)) {
		qCInfo(button_log, "the button of %s is not pressed: %s", qPrintable(interface),
		    qPrintable(error));
		said->setText(error);
	} else if (state == QLatin1String("waiting")) {
		said->setText(tr("Press the button on the printer, plug or other device now: often marked "
		    "WPS, or with two curved arrows. It joins \"%1\". %n second(s) left.", nullptr,
		    qMax(seconds_left, 0)).arg(name));
		again_button->setVisible(false);
		clock->start();
		return;
	} else if (state == QLatin1String("joined")) {
		said->setText(station.isEmpty() ? tr("It has joined \"%1\".").arg(name)
		                                : tr("The device %2 has joined \"%1\".").arg(name, station));
	} else if (state == QLatin1String("overlap")) {
		said->setText(tr("Two devices had their button pressed at once, so neither was let in. "
		    "Wait two minutes and press only one."));
	} else if (state == QLatin1String("failed")) {
		said->setText(tr("A device tried and did not get through. Try it again."));
	} else {
		said->setText(tr("No device came in time."));
	}
	if (!pressed) {
		qCInfo(button_log, "the button of %s: %s %s", qPrintable(interface), qPrintable(state),
		    qPrintable(station));
	}
	clock->stop();
	again_button->setVisible(true);
}
