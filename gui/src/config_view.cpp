/*
 * config_view.cpp -- the configuration table described in config_view.h.
 */
#include "config_view.h"

#include "draft_dialog.h"
#include "history_dialog.h"
#include "in_window.h"
#include "ncfg_connection.h"
#include "table_view.h"

#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

ncfg_config_view::ncfg_config_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "config", [this](const QString &said) { emit reported(said); })
{
	QStringList columns;
	/* `order` first, because it is the column that answers the question this
	 * tab exists for. A reader scanning for "why did my setting not take"
	 * wants to see which file comes after which. */
	columns << QStringLiteral("order") << QStringLiteral("file")
	        << QStringLiteral("name") << QStringLiteral("removable");
	table = new ncfg_table_view(columns, QStringLiteral("config_note"), this);

	/* **`root`, so the button is off without it** rather than offering an
	 * action the daemon will refuse. The tooltip names the tier, because a
	 * greyed control with no reason is indistinguishable from a broken one
	 * (0092). */
	remove_button = new QPushButton(QStringLiteral("remove"), this);
	remove_button->setObjectName(QStringLiteral("remove_drop_in"));
	remove_button->setEnabled(false);
	root_held = connection->tiers().root != 0;
	if (!root_held) {
		remove_button->setToolTip(
		    QStringLiteral("removing a drop-in needs the `admin` tier, which this "
		               "connection does not have"));
	}
	table->add_control(remove_button);
	/* **A first configuration, where there is none** (10.1087): shown on a fresh
	 * install of this machine's own, which is where `ncfg draft` reads from. */
	draft_button = new QPushButton(tr("First configuration..."), this);
	draft_button->setObjectName(QStringLiteral("config_draft"));
	draft_button->setToolTip(tr("Write down how this machine is connected now, as its first "
	                            "configuration. Nothing on the machine changes."));
	draft_button->hide();
	table->add_control(draft_button);
	connect(draft_button, &QPushButton::clicked, this, &ncfg_config_view::ask_draft);

	/* **There with no configuration too**: that is a machine with a new disk,
	 * which is who a backup is for. */
	history_button = new QPushButton(tr("Past configurations and backup..."), this);
	history_button->setObjectName(QStringLiteral("config_history"));
	history_button->setToolTip(tr("Go back to a configuration this machine had, save this one to a "
	                              "file, or restore one from a file."));
	table->add_control(history_button);
	connect(history_button, &QPushButton::clicked, this, &ncfg_config_view::show_history);

	contents = new QPlainTextEdit(this);
	contents->setObjectName(QStringLiteral("config_contents"));
	/* Read-only, and that is this tab's whole boundary: the dialogs write
	 * configuration in the vocabulary of what is being configured, and an
	 * editable box here would be a second way in whose only advantage is that
	 * it can express anything. */
	contents->setReadOnly(true);
	contents->setPlaceholderText(QStringLiteral("choose a file to see what it says"));

	connect(remove_button, &QPushButton::clicked, this, &ncfg_config_view::remove_selected);
	connect(table, &ncfg_table_view::selection_changed, this, &ncfg_config_view::show_selected);

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table, 2);
	layout->addWidget(contents, 3);
}

namespace {

/* What the config view read, off the window's thread (10.1110). */
struct config_read {
	bool ok = false;
	QList<ncfg_config_row> found;
	/* Whether the connection holds `root`, asked with the list: a `hello`
	 * of its own, which the buttons used to ask on every click. */
	bool root = false;
	QString error;
};

} /* namespace */

void ncfg_config_view::refresh()
{
	read.start<config_read>(QString(), [](ncfg_connection &reader) {
		config_read got;

		got.ok = reader.configs(&got.found, &got.error);
		got.root = reader.tiers().root != 0;
		return got;
	}, [this](const config_read &got) {
		root_held = got.root;
		show_read(got.ok, got.found, got.error);
		/* The person's act is said after the count the read draws, as when
		 * this read was made before the sentence (10.1110). */
		if (!said_after_read.isEmpty()) {
			emit reported(said_after_read);
			said_after_read.clear();
		}
	});
}

void ncfg_config_view::show_read(bool ok, const QList<ncfg_config_row> &found, const QString &error)
{
	if (!ok) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	shown = found;

	QList<QStringList> rows;
	int at = 0;
	int removable = 0;
	for (const ncfg_config_row &file : found) {
		at++;
		if (file.removable) {
			removable++;
		}
		QStringList cells;
		cells << QString::number(at);
		cells << file.file;
		/* A dash rather than a blank for the file that has no name: blank
		 * reads as a value the program failed to fetch, and this one has no
		 * name by design. */
		cells << (file.name.isEmpty() ? QStringLiteral("--") : file.name);
		cells << (file.removable ? QStringLiteral("yes") : QStringLiteral("no"));
		rows << cells;
	}
	table->show_rows(rows);
	show_selected();

#ifndef Q_OS_ANDROID
	draft_button->setVisible(rows.isEmpty() && connection->node().isEmpty());
#endif
	if (rows.isEmpty()) {
		table->set_note(QStringLiteral(
		    "netcfgd is reading no configuration at all: no netcfgd.conf and nothing in "
		    "conf.d. That is what a fresh install looks like, and it compiles to a "
		    "document that manages nothing."));
		emit reported(QStringLiteral("no configuration"));
		return;
	}
	table->set_note(
	    QStringLiteral("In the order netcfgd reads them: a later file overrides an earlier "
	               "one. %1 of %2 were filed by a client and can be removed; "
	               "netcfgd.conf is the machine's own and is not one of them.")
	        .arg(removable)
	        .arg(rows.size()));
	emit reported(QStringLiteral("%1 config file(s)").arg(rows.size()));
}

void ncfg_config_view::ask_draft()
{
	auto *dialog = new ncfg_draft_dialog(this);

	dialog->setAttribute(Qt::WA_DeleteOnClose);
	connect(dialog, &ncfg_draft_dialog::kept, this, [this](bool written) {
		if (written) {
			emit changed();
			refresh();
		}
	});
	ncfg_open(dialog);
}

void ncfg_config_view::show_history()
{
	auto *dialog = new ncfg_history_dialog(connection, this);

	dialog->setAttribute(Qt::WA_DeleteOnClose);
	connect(dialog, &ncfg_history_dialog::changed, this, [this]() {
		refresh();
		emit changed();
	});
	ncfg_open(dialog);
}

void ncfg_config_view::show_selected()
{
	const int row = table->selected_row();
	const bool chosen = row >= 0 && row < shown.size();
	contents->setPlainText(chosen ? shown.at(row).text : QString());
	remove_button->setEnabled(chosen && shown.at(row).removable
	    && root_held);
}

void ncfg_config_view::remove_selected()
{
	const int row = table->selected_row();
	if (row < 0 || row >= shown.size()) {
		return;
	}
	const ncfg_config_row file = shown.at(row);
	if (!file.removable) {
		return;
	}

	/* **Asked, and the question shows what is being removed.** A drop-in is
	 * somebody's configuration and the file name alone is a poor description
	 * of it -- `90-profile` says nothing about what it does. The first line
	 * that is not a comment is usually the block it opens, which is the
	 * shortest true summary available here. */
	QString first;
	for (const QString &line : file.text.split(QLatin1Char('\n'))) {
		const QString trimmed = line.trimmed();
		if (!trimmed.isEmpty() && !trimmed.startsWith(QLatin1Char('#'))) {
			first = trimmed;
			break;
		}
	}
	QString question = QStringLiteral("Remove the drop-in \"%1\"?").arg(file.name);
	if (!first.isEmpty()) {
		question += QStringLiteral("\n\nIt begins \"%1\".").arg(first);
	}
	question += QStringLiteral(
	    "\n\nnetcfgd re-reads its configuration afterwards, so whatever this file "
	    "asked for stops being asked for.");

	QMessageBox box(QMessageBox::Warning, QStringLiteral("netcfgd"), question,
	            QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}

	QString error;
	if (!connection->config_delete(file.name, &error)) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	/* The refresh first and the sentence after it, for the reason the wifi
	 * view's forget learned: refresh writes its own summary. */
	refresh();
	said_after_read = QStringLiteral("removed \"%1\"").arg(file.name);
	emit reported(said_after_read);
	emit changed();
}
