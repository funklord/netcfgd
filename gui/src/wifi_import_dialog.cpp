/*
 * wifi_import_dialog.cpp -- the dialog described in wifi_import_dialog.h.
 */
#include "wifi_import_dialog.h"

#include "ncfg_connection.h"
#include "word_checks.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QLoggingCategory>
#include <QPushButton>
#include <QVBoxLayout>

namespace {

Q_LOGGING_CATEGORY(import_log, "netcfgd.gui.wifi_import", QtInfoMsg)

} /* namespace */

ncfg_wifi_import_dialog::ncfg_wifi_import_dialog(ncfg_connection *connection, QWidget *parent)
    : QDialog(parent), connection(connection)
{
	setObjectName(QStringLiteral("wifi_import_dialog"));
	setWindowTitle(tr("Networks from other programs"));
	auto *layout = new QVBoxLayout(this);
	heading = new QLabel(this);
	heading->setObjectName(QStringLiteral("import_heading"));
	heading->setWordWrap(true);
	heading->setMinimumWidth(fontMetrics().averageCharWidth() * 44);
	layout->addWidget(heading);
	place = new QVBoxLayout();
	layout->addLayout(place);
	rest = new QLabel(this);
	rest->setObjectName(QStringLiteral("import_rest"));
	rest->setTextFormat(Qt::PlainText);
	rest->setWordWrap(true);
	layout->addWidget(rest);
	layout->addStretch(1);

	auto *row = new QHBoxLayout();
	take_button = new QPushButton(tr("Take these"), this);
	take_button->setObjectName(QStringLiteral("import_take"));
	auto *close_button = new QPushButton(tr("Close"), this);
	/* On a phone the page's heading has the way out (in_window.cpp). */
	close_button->setProperty("ncfg_closes", true);
	row->addStretch(1);
	for (QPushButton *one : { take_button, close_button }) {
		one->setAutoDefault(false);
		row->addWidget(one);
	}
	layout->addLayout(row);
	connect(take_button, &QPushButton::clicked, this, &ncfg_wifi_import_dialog::take);
	connect(close_button, &QPushButton::clicked, this, &QDialog::accept);
	ask(false, {});
	resize(sizeHint());
}

void ncfg_wifi_import_dialog::take()
{
	const QStringList names = offered ? offered->chosen() : QStringList();

	if (!names.isEmpty()) {
		ask(true, names);
	}
}

void ncfg_wifi_import_dialog::ask(bool taking, const QStringList &names)
{
	QList<ncfg_saved_elsewhere_row> found;
	QString                         error;

	if (!connection->wifi_import(taking, names, &found, &error)) {
		qCWarning(import_log).noquote() << "the networks other programs saved were not"
		                                << (taking ? "taken:" : "listed:") << error;
		heading->setText(error);
		take_button->setVisible(false);
		return;
	}
	QStringList fresh;
	QStringList taken;
	QStringList here;
	QStringList lines;
	for (const ncfg_saved_elsewhere_row &one : found) {
		if (one.state == QLatin1String("new")) {
			fresh << one.name;
		} else if (one.state == QLatin1String("taken")) {
			taken << one.name;
		} else if (one.state == QLatin1String("here")) {
			here << one.name;
		} else {
			lines << tr("%1, from %2: %3").arg(one.name, one.from, one.why);
		}
	}
	delete offered;
	offered = nullptr;
	if (!fresh.isEmpty()) {
		offered = new ncfg_word_checks(fresh, QStringLiteral("import"), this);
		offered->set_chosen(taking ? QStringList() : fresh);
		place->addWidget(offered);
	}
	take_button->setVisible(!fresh.isEmpty());
	if (!taken.isEmpty()) {
		summary = tr("taken over: %1").arg(taken.join(QStringLiteral(", ")));
		heading->setText(tr("Taken over with their passphrases: %1. The program that had them still "
		    "has them.").arg(taken.join(QStringLiteral(", "))));
	} else if (!fresh.isEmpty()) {
		heading->setText(tr("Another program on this machine has these saved. netcfgd can take them "
		    "over, their passphrases with them."));
	} else if (found.isEmpty()) {
		heading->setText(tr("No other program has wireless networks saved on this machine."));
	} else {
		heading->setText(tr("There is none to take over that netcfgd does not have."));
	}
	if (!here.isEmpty()) {
		lines.prepend(tr("Here already: %1").arg(here.join(QStringLiteral(", "))));
	}
	rest->setText(lines.join(QStringLiteral("\n\n")));
	rest->setVisible(!lines.isEmpty());
}
