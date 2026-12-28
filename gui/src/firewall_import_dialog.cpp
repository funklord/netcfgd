/*
 * firewall_import_dialog.cpp -- the dialog described in
 * firewall_import_dialog.h.
 */
#include "firewall_import_dialog.h"

#include "firewall_dialog.h"
#include "ncfg_connection.h"

#include <qtkit/qtkit_wrapping_check.h>

#include <QCheckBox>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

namespace {
/* Long enough to try the things the machine serves, short enough to wait out. */
constexpr unsigned window_seconds = 120;

QPlainTextEdit *listing(const char *name, QWidget *parent)
{
	auto *one = new QPlainTextEdit(parent);

	one->setObjectName(QString::fromLatin1(name));
	one->setReadOnly(true);
	one->setLineWrapMode(QPlainTextEdit::NoWrap);
	one->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
	one->setTabStopDistance(4 * one->fontMetrics().horizontalAdvance(QLatin1Char(' ')));
	return one;
}
} /* namespace */

ncfg_firewall_import_dialog::ncfg_firewall_import_dialog(ncfg_connection *connection,
    QWidget *parent)
    : QDialog(parent), connection(connection)
{
	setWindowTitle(tr("Take over this machine's firewall"));
	resize(640, 620);
	auto *layout = new QVBoxLayout(this);
	auto *what = new QLabel(tr("This machine's firewall rules as they would be in netcfgd. Once "
	    "switched, they are changed in this window, and the old ones no longer apply."), this);
	what->setWordWrap(true);
	layout->addWidget(what);
	shown = listing("import_text", this);
	layout->addWidget(shown, 4);

	left_title = new QLabel(this);
	left_title->setWordWrap(true);
	layout->addWidget(left_title);
	left = listing("import_left", this);
	layout->addWidget(left, 1);
	anyway = new qtkit_wrapping_check(tr("Switch without them"), this);
	anyway->setObjectName(QStringLiteral("import_anyway"));
	layout->addWidget(anyway);

	notes = new QLabel(this);
	notes->setObjectName(QStringLiteral("import_notes"));
	notes->setWordWrap(true);
	notes->setTextFormat(Qt::PlainText);
	layout->addWidget(notes);
	said = new QLabel(this);
	said->setObjectName(QStringLiteral("import_said"));
	said->setWordWrap(true);
	layout->addWidget(said);

	auto *row = new QHBoxLayout();
	switch_button = new QPushButton(tr("Switch to netcfgd"), this);
	switch_button->setObjectName(QStringLiteral("import_switch"));
	keep_button = new QPushButton(tr("Keep it"), this);
	keep_button->setObjectName(QStringLiteral("import_keep"));
	back_button = new QPushButton(tr("Put the old one back"), this);
	back_button->setObjectName(QStringLiteral("import_back"));
	close_button = new QPushButton(tr("Close"), this);
	/* On a phone the page's heading has the way out (in_window.cpp). */
	close_button->setProperty("ncfg_closes", true);
	row->addStretch(1);
	for (QPushButton *one : { switch_button, keep_button, back_button, close_button }) {
		one->setAutoDefault(false);
		row->addWidget(one);
	}
	layout->addLayout(row);
	keep_button->hide();
	back_button->hide();

	clock = new QTimer(this);
	clock->setInterval(1000);
	connect(clock, &QTimer::timeout, this, &ncfg_firewall_import_dialog::tick);
	connect(anyway, &QCheckBox::toggled, switch_button, &QPushButton::setEnabled);
	connect(switch_button, &QPushButton::clicked, this, &ncfg_firewall_import_dialog::switch_over);
	connect(keep_button, &QPushButton::clicked, this, &ncfg_firewall_import_dialog::keep);
	connect(back_button, &QPushButton::clicked, this, &ncfg_firewall_import_dialog::put_back);
	connect(close_button, &QPushButton::clicked, this, &QDialog::accept);
}

bool ncfg_firewall_import_dialog::load()
{
	ncfg_firewall_import_rows found;
	QString                   error;
	const bool                read = connection->firewall_import(&found, &error);

	text = found.text;
	name = found.name;
	shown->setPlainText(text);
	left->setPlainText(found.left.join(QLatin1Char('\n')));
	const bool some = !found.left.isEmpty();
	left_title->setText(tr("%n rule(s) netcfgd has no equal for, which a switch would lose:", nullptr,
	    static_cast<int>(found.left.size())));
	left_title->setVisible(some);
	left->setVisible(some);
	anyway->setVisible(some);
	notes->setText(found.notes.join(QStringLiteral("\n\n")));
	notes->setVisible(!found.notes.isEmpty());
	switch_button->setEnabled(!text.isEmpty() && !some);
	if (!read) {
		said->setText(error);
	} else if (text.isEmpty()) {
		said->setText(tr("Nothing is left on this machine that could be taken over."));
	}
	return !text.isEmpty();
}

void ncfg_firewall_import_dialog::switch_over()
{
	QString error;

	if (!connection->config_put_confirmed(name, text, false,
	        window_seconds, &error)) {
		said->setText(error);
		return;
	}
	seconds_left = static_cast<int>(window_seconds);
	switch_button->hide();
	anyway->setEnabled(false);
	keep_button->show();
	back_button->show();
	tick();
	clock->start();
	emit changed();
}

void ncfg_firewall_import_dialog::tick()
{
	if (seconds_left <= 0) {
		settled(tr("Nobody kept it in time, so the old firewall is back."));
		return;
	}
	said->setText(tr("netcfgd's firewall is in force. See that everything you use on this machine "
	    "still works, then press \"Keep it\". Otherwise the old one is back in %n second(s).", nullptr,
	    seconds_left));
	seconds_left--;
}

void ncfg_firewall_import_dialog::keep()
{
	QString error;

	if (!connection->confirm(&error)) {
		said->setText(error);
		return;
	}
	const bool first = name == QLatin1String(ncfg_firewall_drop_in);
	settled(first
	    ? tr("Kept. The rules are changed in the firewall tab from here.")
	    : tr("Kept. netcfgd translates addresses and forwards ports here from now on."));
	const QString done = said->text();
	/* A firewall and what it translates are two steps, the translation the second
	 * (10.1066), or the first where one table does both (10.1070). Whichever is
	 * left is offered here rather than behind a button to be found again. */
	if (load()) {
		switch_button->show();
		anyway->setEnabled(true);
		said->setText(name == QLatin1String(ncfg_firewall_drop_in)
		    ? tr("Kept. The firewall these came with is shown above as it would be in netcfgd. "
		         "Switch that as well, or close this and it goes on as it is.")
		    : tr("Kept. This machine also translates addresses or forwards ports, which is shown "
		         "above as it would be in netcfgd. Switch that as well, or close this and it goes "
		         "on as it is."));
	} else {
		said->setText(done);
	}
}

void ncfg_firewall_import_dialog::put_back()
{
	QString error;

	if (!connection->revert(&error)) {
		said->setText(error);
		return;
	}
	settled(tr("The old firewall is back."));
}

void ncfg_firewall_import_dialog::settled(const QString &text_said)
{
	clock->stop();
	keep_button->hide();
	back_button->hide();
	said->setText(text_said);
	emit changed();
}
