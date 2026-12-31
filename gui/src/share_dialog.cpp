/*
 * share_dialog.cpp -- the dialog described in share_dialog.h.
 */
#include "share_dialog.h"

#include "ncfg_connection.h"

#include <qtkit/qtkit_fit.h>
#include <qtkit/qtkit_wrapping_check.h>

#include <QCheckBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

namespace {

Q_LOGGING_CATEGORY(share_log, "netcfgd.gui.share", QtInfoMsg)

/* Long enough to find a phone, join and open a page on it. */
constexpr unsigned window_seconds = 180;

} /* namespace */

ncfg_share_dialog::ncfg_share_dialog(ncfg_connection *connection, QWidget *parent)
    : QDialog(parent), connection(connection)
{
	setObjectName(QStringLiteral("share_dialog"));
	setWindowTitle(tr("Share the internet over wifi"));
	auto *layout = new QVBoxLayout(this);
	auto *form = new QFormLayout();
	auto *what = new QLabel(tr("Runs a wifi network on this machine's radio, and lets those who join "
	    "it use the internet through this machine."), this);
	what->setWordWrap(true);
	form->addRow(what);

	name = new QLineEdit(this);
	name->setObjectName(QStringLiteral("share_name"));
	name->setPlaceholderText(tr("what others see"));
	form->addRow(tr("name"), name);
	/* Shown as it is typed: it is there to be read out to somebody. */
	password = new QLineEdit(this);
	password->setObjectName(QStringLiteral("share_password"));
	password->setPlaceholderText(tr("8 to 63 characters"));
	password->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText |
	    Qt::ImhNoAutoUppercase);
	form->addRow(tr("password"), password);
	guests = new qtkit_wrapping_check(tr("Guests: internet only"), this);
	guests->setObjectName(QStringLiteral("share_guests"));
	guests->setToolTip(tr("They reach neither this machine, nor anything on your network, nor one "
	                      "another."));
	form->addRow(guests);
	auto *holder = new QWidget(this);
	holder->setLayout(form);
	layout->addWidget(new qtkit_form_area(holder, this), 1);

	said = new QLabel(this);
	said->setObjectName(QStringLiteral("share_said"));
	said->setWordWrap(true);
	said->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(said);

	auto *row = new QHBoxLayout();
	share_button = new QPushButton(tr("Share"), this);
	share_button->setObjectName(QStringLiteral("share_start"));
	keep_button = new QPushButton(tr("Keep it"), this);
	keep_button->setObjectName(QStringLiteral("share_keep"));
	back_button = new QPushButton(tr("Take it back"), this);
	back_button->setObjectName(QStringLiteral("share_back"));
	close_button = new QPushButton(tr("Close"), this);
	/* On a phone the page's heading has the way out (in_window.cpp). */
	close_button->setProperty("ncfg_closes", true);
	row->addStretch(1);
	for (QPushButton *one : { share_button, keep_button, back_button, close_button }) {
		one->setAutoDefault(false);
		row->addWidget(one);
	}
	layout->addLayout(row);
	show_step(false);

	clock = new QTimer(this);
	clock->setInterval(1000);
	connect(clock, &QTimer::timeout, this, &ncfg_share_dialog::tick);
	connect(share_button, &QPushButton::clicked, this, &ncfg_share_dialog::share);
	connect(keep_button, &QPushButton::clicked, this, &ncfg_share_dialog::keep);
	connect(back_button, &QPushButton::clicked, this, &ncfg_share_dialog::put_back);
	connect(close_button, &QPushButton::clicked, this, &QDialog::accept);
	resize(sizeHint());
}

void ncfg_share_dialog::show_step(bool waiting)
{
	share_button->setVisible(!waiting);
	keep_button->setVisible(waiting);
	back_button->setVisible(waiting);
	for (QWidget *one : { static_cast<QWidget *>(name), static_cast<QWidget *>(password),
	         static_cast<QWidget *>(guests) }) {
		one->setEnabled(!waiting);
	}
}

void ncfg_share_dialog::share()
{
	QString error;

	if (!connection->wifi_share(name->text().trimmed(), password->text(), guests->isChecked(),
	        window_seconds, &error)) {
		qCInfo(share_log, "the internet is not shared over wifi: %s", qPrintable(error));
		said->setText(error);
		return;
	}
	qCInfo(share_log, "the internet is shared over wifi%s, to be kept within %u s",
	    guests->isChecked() ? " with guests" : "", window_seconds);
	seconds_left = static_cast<int>(window_seconds);
	show_step(true);
	tick();
	clock->start();
	emit changed();
}

void ncfg_share_dialog::tick()
{
	if (seconds_left <= 0) {
		settled(tr("Nobody kept it in time, so everything is as it was."));
		return;
	}
	said->setText(tr("The wifi is starting. Join it with a phone and see that it reaches the "
	    "internet, then press \"Keep it\". Otherwise it is taken back in %n second(s).", nullptr,
	    seconds_left));
	seconds_left--;
}

void ncfg_share_dialog::keep()
{
	QString error;

	if (!connection->confirm(&error)) {
		said->setText(error);
		return;
	}
	settled(tr("Kept. The wifi is among the access points here, its addresses are its "
	    "interface's, and what guests may reach is in the firewall: each is changed there. To "
	    "end the sharing, delete the access point."));
}

void ncfg_share_dialog::put_back()
{
	QString error;

	if (!connection->revert(&error)) {
		said->setText(error);
		return;
	}
	settled(tr("Taken back. Everything is as it was."));
}

void ncfg_share_dialog::settled(const QString &text)
{
	clock->stop();
	show_step(false);
	said->setText(text);
	emit changed();
}
