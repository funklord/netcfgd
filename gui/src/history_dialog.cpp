/*
 * history_dialog.cpp -- the dialog described in history_dialog.h.
 */
#include "history_dialog.h"

#include "in_window.h"
#include "table_view.h"

#include <ncfg_snapshot.h>

#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QLabel>
#include <QLocale>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

namespace {
/* As `ncfg config restore`'s, and a little more: here somebody has to find the
 * button as well as try the network. */
constexpr unsigned window_seconds = 120;

/* What the list read off the window's thread (10.1110). */
struct history_read {
	bool                        ok = false;
	QList<ncfg_past_config_row> past;
	bool                        undo = false;
	bool                        root = false;
	QString                     error;
};

struct difference_read {
	bool    ok = false;
	QString text;
	QString error;
};
} /* namespace */

ncfg_history_dialog::ncfg_history_dialog(ncfg_connection *connection, QWidget *parent)
    : QDialog(parent), connection(connection),
      list_read(connection, this, "config history", [this](const QString &text) { said->setText(text); }),
      text_read(connection, this, "config difference", [this](const QString &text) { said->setText(text); })
{
	setWindowTitle(tr("Past configurations"));
	setObjectName(QStringLiteral("history_dialog"));
	resize(680, 620);
	auto *layout = new QVBoxLayout(this);

	table = new ncfg_table_view({ tr("number"), tr("when"), tr("by"), tr("what changed") },
	                            QStringLiteral("history_note"), this);
	layout->addWidget(table, 2);
	save_button = new QPushButton(tr("Save a backup..."), this);
	save_button->setObjectName(QStringLiteral("history_save"));
	save_button->setToolTip(tr("Every file of this machine's configuration in one, to keep "
	                           "somewhere else. Passphrases and keys are not in it."));
	open_button = new QPushButton(tr("Restore from a backup..."), this);
	open_button->setObjectName(QStringLiteral("history_open"));
	open_button->setToolTip(tr("Shows what the backup would change before anything is changed."));
	table->add_control(save_button);
	table->add_control(open_button);

	title = new QLabel(this);
	title->setObjectName(QStringLiteral("history_title"));
	title->setWordWrap(true);
	title->setTextFormat(Qt::PlainText);
	layout->addWidget(title);
	difference = new QPlainTextEdit(this);
	difference->setObjectName(QStringLiteral("history_difference"));
	difference->setReadOnly(true);
	difference->setLineWrapMode(QPlainTextEdit::NoWrap);
	difference->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
	difference->setTabStopDistance(4 * difference->fontMetrics().horizontalAdvance(QLatin1Char(' ')));
	difference->setPlaceholderText(tr("Choose one to see what going back to it would change."));
	layout->addWidget(difference, 3);
	said = new QLabel(this);
	said->setObjectName(QStringLiteral("history_said"));
	said->setWordWrap(true);
	said->setTextFormat(Qt::PlainText);
	layout->addWidget(said);

	auto *row = new QHBoxLayout();
	restore_button = new QPushButton(tr("Restore"), this);
	restore_button->setObjectName(QStringLiteral("history_restore"));
	restore_button->setEnabled(false);
	keep_button = new QPushButton(tr("Keep it"), this);
	keep_button->setObjectName(QStringLiteral("history_keep"));
	back_button = new QPushButton(tr("Undo the restore"), this);
	back_button->setObjectName(QStringLiteral("history_back"));
	auto *close_button = new QPushButton(tr("Close"), this);
	/* On a phone the page's heading has the way out (in_window.cpp). */
	close_button->setProperty("ncfg_closes", true);
	row->addStretch(1);
	for (QPushButton *one : { restore_button, keep_button, back_button, close_button }) {
		one->setAutoDefault(false);
		row->addWidget(one);
	}
	layout->addLayout(row);
	keep_button->hide();
	back_button->hide();

	clock = new QTimer(this);
	clock->setInterval(1000);
	connect(clock, &QTimer::timeout, this, &ncfg_history_dialog::tick);
	connect(table, &ncfg_table_view::selection_changed, this, &ncfg_history_dialog::show_selected);
	connect(save_button, &QPushButton::clicked, this, &ncfg_history_dialog::ask_save);
	connect(open_button, &QPushButton::clicked, this, &ncfg_history_dialog::ask_open);
	connect(restore_button, &QPushButton::clicked, this, &ncfg_history_dialog::restore);
	connect(keep_button, &QPushButton::clicked, this, &ncfg_history_dialog::keep);
	connect(back_button, &QPushButton::clicked, this, &ncfg_history_dialog::put_back);
	connect(close_button, &QPushButton::clicked, this, &QDialog::accept);
	refresh();
}

void ncfg_history_dialog::refresh()
{
	list_read.start<history_read>(QString(), [](ncfg_connection &reader) {
		history_read got;

		got.ok = reader.config_history(&got.past, &got.undo, &got.error);
		got.root = reader.tiers().root != 0;
		return got;
	}, [this](const history_read &got) {
		if (!got.ok) {
			table->show_error(got.error);
			return;
		}
		past = got.past;
		undo = got.undo;
		may_restore = got.root;
		restore_button->setToolTip(may_restore ? QString()
		    : tr("Restoring a configuration needs the `admin` tier, which this connection does not "
		         "have."));

		QList<QStringList> rows;
		for (const ncfg_past_config_row &one : past) {
			rows << QStringList{ QString::number(one.number),
			                     QLocale().toString(QDateTime::fromSecsSinceEpoch(one.time),
			                                        QLocale::ShortFormat),
			                     one.who.isEmpty() ? tr("edited by hand") : one.who,
			                     one.files.join(QStringLiteral(", ")) };
		}
		table->show_rows(rows);
		table->set_note(rows.isEmpty()
		    ? tr("None has been kept yet. netcfgd keeps the configuration each time a change to it "
		         "comes to stand.")
		    : tr("The newest first. netcfgd keeps the configuration each time a change to it comes to "
		         "stand."));
		show_selected();
	});
}

void ncfg_history_dialog::show_selected()
{
	const int row = table->selected_row();

	/* A list drawn again takes nothing away from a backup being looked at. */
	if (row < 0 || row >= past.size() || seconds_left > 0) {
		if (backup.isEmpty() && seconds_left <= 0) {
			number = 0;
			title->clear();
			difference->clear();
			restore_button->setEnabled(false);
		}
		return;
	}
	number = past.at(row).number;
	backup.clear();
	show_difference();
}

void ncfg_history_dialog::show_difference()
{
	const qint64     wanted = number;
	const QByteArray bytes = backup;
	const QString    asked = number > 0 ? QString::number(number) : backup_name;

	restore_button->setEnabled(false);
	difference->clear();
	if (said_why_not) {
		said_why_not = false;
		said->clear();
	}
	text_read.start<difference_read>(asked, [wanted, bytes](ncfg_connection &reader) {
		difference_read got;

		got.ok = reader.config_difference(wanted, bytes, &got.text, &got.error);
		return got;
	}, [this, wanted, asked](const difference_read &got) {
		if (wanted != number || seconds_left > 0) {
			return;
		}
		if (!got.ok) {
			title->clear();
			said_why_not = true;
			said->setText(got.error);
			return;
		}
		if (got.text.isEmpty()) {
			title->setText(tr("That is the configuration there is now."));
			return;
		}
		title->setText(wanted > 0 ? tr("Restoring it would change:")
		                          : tr("Restoring %1 would change:").arg(asked));
		difference->setPlainText(got.text);
		restore_button->setEnabled(may_restore);
	});
}

void ncfg_history_dialog::ask_save()
{
	/* On Android this is the system's own document picker, and the path a
	 * `content:` one, which QFile writes as any other. */
	const QString path = QFileDialog::getSaveFileName(this, tr("Save a backup of the configuration"),
	    QStringLiteral("netcfgd-%1.tar").arg(QDate::currentDate().toString(Qt::ISODate)),
	    tr("Backups (*.tar);;Every file (*)"));

	if (!path.isEmpty()) {
		save_backup(path);
	}
}

void ncfg_history_dialog::save_backup(const QString &path)
{
	QByteArray  bytes;
	QStringList left_out;
	QString     error;

	if (!connection->config_backup(&bytes, &left_out, &error)) {
		said->setText(error);
		return;
	}
	QFile file(path);
	/* What a configuration says of a network is its owner's to show. A picked
	 * document has its provider's permissions, and refuses these. */
	const bool opened = file.open(QIODevice::WriteOnly | QIODevice::Truncate);
	if (opened) {
		(void)file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
	}
	const bool whole = opened && file.write(bytes) == bytes.size() && file.flush();
	file.close();
	if (!whole || file.error() != QFileDevice::NoError) {
		said->setText(tr("The backup could not be written: %1").arg(file.errorString()));
		return;
	}
	QString done = tr("The backup is saved. No passphrase or key is in it: keep those another way, or "
	                  "type them again after a restore.");
	if (!left_out.isEmpty()) {
		done += QStringLiteral("\n") + tr("Not in it either:") + QStringLiteral("\n")
		    + left_out.join(QLatin1Char('\n'));
	}
	said->setText(done);
}

void ncfg_history_dialog::ask_open()
{
	const QString path = QFileDialog::getOpenFileName(this, tr("Restore from a backup"), QString(),
	    tr("Backups (*.tar);;Every file (*)"));

	if (!path.isEmpty()) {
		open_backup(path);
	}
}

void ncfg_history_dialog::open_backup(const QString &path)
{
	QFile file(path);

	if (!file.open(QIODevice::ReadOnly)) {
		said->setText(tr("%1 could not be read: %2").arg(path, file.errorString()));
		return;
	}
	/* One more than is taken, so that a longer one is refused and not cut. */
	const QByteArray bytes = file.read(static_cast<qint64>(NCFG_SNAPSHOT_TAR_MAX) + 1);
	if (bytes.isEmpty()) {
		said->setText(tr("There is nothing in %1.").arg(path));
		return;
	}
	backup = bytes;
	backup_name = QFileInfo(path).fileName();
	number = 0;
	said->clear();
	show_difference();
}

QString ncfg_history_dialog::missing_secrets()
{
	QList<ncfg_secret_row> rows;
	QStringList            names;
	QString                error;

	if (!connection->secrets(&rows, &error)) {
		return QStringLiteral("\n") + tr("Whether a passphrase is missing could not be found out: %1").arg(error);
	}
	for (const ncfg_secret_row &one : rows) {
		if (!one.stored && !one.used_by.isEmpty()) {
			names << one.name;
		}
	}
	return names.isEmpty() ? QString()
	    : QStringLiteral("\n") + tr("It asks for secrets this machine does not have: %1. Set them again for "
	                                "what uses them to work.").arg(names.join(QStringLiteral(", ")));
}

void ncfg_history_dialog::restore()
{
	const unsigned seconds = undo ? window_seconds : 0;
	QString        error;

	if (!undo && ncfg_box(QMessageBox::Warning, this, tr("Restore"),
	        tr("netcfgd has applied no configuration on this machine yet, so there is nothing it "
	           "could go back to by itself. Restore this one all the same?"),
	        QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) {
		return;
	}
	if (!connection->config_restore(number, backup, seconds, &error)) {
		said->setText(error);
		return;
	}
	missing = missing_secrets();
	restore_button->setEnabled(false);
	if (seconds == 0) {
		settled(tr("Restored.") + missing);
		return;
	}
	seconds_left = static_cast<int>(seconds);
	restore_button->hide();
	open_button->setEnabled(false);
	keep_button->show();
	back_button->show();
	tick();
	clock->start();
	emit changed();
}

void ncfg_history_dialog::tick()
{
	if (seconds_left <= 0) {
		settled(tr("Nobody kept it in time, so the configuration from before the restore is back."));
		return;
	}
	said->setText(tr("Restored. See that everything you use still works, then press \"Keep it\". "
	    "Otherwise the configuration from before is back in %n second(s).", nullptr, seconds_left) + missing);
	seconds_left--;
}

void ncfg_history_dialog::keep()
{
	QString error;

	if (!connection->confirm(&error)) {
		said->setText(error);
		return;
	}
	settled(tr("Kept.") + missing);
}

void ncfg_history_dialog::put_back()
{
	QString error;

	if (!connection->revert(&error)) {
		said->setText(error);
		return;
	}
	settled(tr("The configuration from before the restore is back."));
}

void ncfg_history_dialog::settled(const QString &text)
{
	clock->stop();
	seconds_left = 0;
	backup.clear();
	number = 0;
	title->clear();
	difference->clear();
	keep_button->hide();
	back_button->hide();
	restore_button->show();
	restore_button->setEnabled(false);
	open_button->setEnabled(true);
	said->setText(text);
	emit changed();
	refresh();
}
