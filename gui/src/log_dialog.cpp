/*
 * log_dialog.cpp -- the dialog described in log_dialog.h.
 */
#include "log_dialog.h"

#include "ncfg_connection.h"
#include "table_view.h"

#include <QDateTime>
#include <QDialogButtonBox>
#include <QLocale>
#include <QPushButton>
#include <QVBoxLayout>

ncfg_log_dialog::ncfg_log_dialog(ncfg_connection *connection, QWidget *parent)
    : QDialog(parent), connection(connection)
{
	setWindowTitle(connection->node().isEmpty()
	        ? tr("What netcfgd has been doing")
	        : tr("What netcfgd has been doing on the machine shown"));
	setObjectName(QStringLiteral("log_dialog"));
	resize(820, 480);

	trouble = new qtkit_wrapping_check(tr("Only warnings and errors"), this);
	trouble->setObjectName(QStringLiteral("log_trouble"));
	/* The newest first: it is what somebody who opens this came for, and a
	 * phone's screen holds ten. */
	table = new ncfg_table_view({ tr("When"), tr("Kind"), tr("Part"), tr("What") },
	    QStringLiteral("log_note"), this);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
	auto *again = buttons->addButton(tr("Look again"), QDialogButtonBox::ActionRole);

	again->setObjectName(QStringLiteral("log_again"));
	connect(again, &QPushButton::clicked, this, &ncfg_log_dialog::load);
	connect(trouble, &QCheckBox::toggled, this, &ncfg_log_dialog::load);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

	auto *layout = new QVBoxLayout(this);
	layout->addWidget(trouble);
	layout->addWidget(table);
	layout->addWidget(buttons);
	load();
}

void ncfg_log_dialog::load()
{
	QList<ncfg_log_row> found;
	QString             error;

	if (!connection->log(&found, &error)) {
		table->show_error(error);
		return;
	}

	const QDate        today = QDate::currentDate();
	QList<QStringList> rows;

	for (auto one = found.crbegin(); one != found.crend(); ++one) {
		const bool bad = one->level == QLatin1String("critical") ||
		    one->level == QLatin1String("error") || one->level == QLatin1String("warning");

		if (trouble->isChecked() && !bad) {
			continue;
		}
		const QDateTime when = QDateTime::fromMSecsSinceEpoch(one->at_ms);

		/* The day only where it is another: a phone's column is narrow. */
		rows << QStringList({ when.date() == today
		            ? when.time().toString(QStringLiteral("HH:mm:ss"))
		            : when.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")),
		    one->level, one->subsystem, one->text });
	}
	table->show_rows(rows);
	if (rows.isEmpty()) {
		table->set_note(trouble->isChecked() && !found.isEmpty()
		        ? tr("No warnings and no errors among the latest %n line(s).", nullptr,
		              static_cast<int>(found.size()))
		        : tr("netcfgd has written nothing since it was started."));
	} else {
		table->set_note(tr("The newest first, and only the latest lines. The system's own log "
		    "on that machine has the rest."));
	}
}
