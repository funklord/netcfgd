/*
 * together_dialog.cpp -- see together_dialog.h.
 */
#include "together_dialog.h"

#include "layout.h"

#include <qtkit/qtkit_fit.h>
#include <qtkit/qtkit_wrapping_check.h>
#include <qtkit/qtkit_wrapping_label.h>

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>

/* What a machine is waited for when its file is read, and the whole of a change: three
 * minutes to be undone in, and a minute more to be found where it is. */
static const int READ_WAIT = 40000;
static const int CHANGE_WAIT = 420000;

ncfg_together_dialog::ncfg_together_dialog(const QList<QPair<QString, QString>> &given, QWidget *parent)
    : QDialog(parent)
{
	auto *column = new QVBoxLayout(this);
	/* What is read and written, in an area that scrolls where a phone's
	 * keyboard leaves too little room for it (10.1144); the note and the
	 * buttons under it. */
	auto *holder = new QWidget(this);
	auto *inner = new QVBoxLayout(holder);
	auto *form = new QFormLayout;
	auto *chosen = new QWidget(this);
	auto *chosen_column = new QVBoxLayout(chosen);

	setWindowTitle(tr("Change together"));
	setObjectName(QStringLiteral("together"));
	inner->setContentsMargins(0, 0, 0, 0);
	inner->addWidget(new qtkit_wrapping_label(tr("One change on several machines at the same moment: each is "
	                                             "asked first whether it could, and it is kept only where "
	                                             "every one of them has it. Otherwise each puts back what it "
	                                             "had."),
	                                          this));
	drop_in = new QLineEdit(this);
	drop_in->setObjectName(QStringLiteral("together_name"));
	drop_in->setPlaceholderText(QStringLiteral("interface-eth0"));
	form->addRow(tr("The file:"), drop_in);
	chosen_column->setContentsMargins(0, 0, 0, 0);
	for (const QPair<QString, QString> &one : given) {
		machine made;

		made.at = one.first;
		made.name = one.second.isEmpty() ? one.first.left(16) : one.second;
		made.chosen = new qtkit_wrapping_check(one.first.isEmpty() ? tr("%1 (this machine)").arg(made.name) : made.name,
		                                       chosen);
		made.chosen->setObjectName(QStringLiteral("together_%1").arg(one.first.isEmpty() ? QStringLiteral("here")
		                                                                                 : one.first));
		chosen_column->addWidget(made.chosen);
		connect(made.chosen, &QCheckBox::toggled, this, &ncfg_together_dialog::enable);
		machines << made;
	}
	form->addRow(tr("On:"), chosen);
	in = new QSpinBox(this);
	in->setRange(5, 600);
	in->setValue(10);
	in->setSuffix(tr(" s"));
	in->setToolTip(tr("How long from now they make it, which each is first asked in"));
	form->addRow(tr("In:"), in);
	inner->addLayout(form);
	load_button = new QPushButton(tr("Read Each"), this);
	load_button->setObjectName(QStringLiteral("together_read"));
	load_button->setToolTip(tr("What each machine has under that name now, to change on its page"));
	inner->addWidget(load_button);
	pages = new QTabWidget(this);
	inner->addWidget(pages, 1);
	column->addWidget(new qtkit_form_area(holder, this), 1);
	note = new qtkit_wrapping_label(this);
	note->setObjectName(QStringLiteral("together_note"));
	column->addWidget(note);
	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
	go_button = buttons->addButton(tr("Change Them Together"), QDialogButtonBox::ActionRole);
	go_button->setObjectName(QStringLiteral("together_go"));
	column->addWidget(buttons);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(load_button, &QPushButton::clicked, this, &ncfg_together_dialog::load);
	connect(go_button, &QPushButton::clicked, this, &ncfg_together_dialog::go);
	connect(drop_in, &QLineEdit::textChanged, this, &ncfg_together_dialog::enable);
	enable();
}

QString ncfg_together_dialog::said() const
{
	return last;
}

void ncfg_together_dialog::enable()
{
	bool any = false;
	bool read = true;

	for (const machine &one : machines) {
		any = any || one.chosen->isChecked();
		read = read && (!one.chosen->isChecked() || one.text);
	}
	const bool named = QRegularExpression(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9._-]*$"))
	                       .match(drop_in->text()).hasMatch();
	load_button->setEnabled(!running && loading < 0 && any && named);
	go_button->setEnabled(!running && loading < 0 && any && read && named);
}

/* Each machine's page, filled one after the other. */
void ncfg_together_dialog::load()
{
	pages->clear();
	for (machine &one : machines) {
		delete one.text;
		one.text = nullptr;
		one.absent = false;
	}
	loading = 0;
	note->setText(tr("Reading..."));
	enable();
	load_next();
}

void ncfg_together_dialog::load_next()
{
	while (loading >= 0 && loading < machines.size() && !machines[loading].chosen->isChecked()) {
		loading++;
	}
	if (loading < 0 || loading >= machines.size()) {
		loading = -1;
		note->setText(tr("Change each page as that machine is to have it. One left empty is taken away there."));
		enable();
		return;
	}
	machine     &one = machines[loading];
	auto        *process = new QProcess(this);
	auto        *limit = new QTimer(process);
	QStringList  arguments { QStringLiteral("config"), QStringLiteral("get"), drop_in->text() };

	if (!one.at.isEmpty()) {
		arguments << QStringLiteral("--at") << one.at;
	}
	limit->setSingleShot(true);
	connect(limit, &QTimer::timeout, process, &QProcess::kill);
	connect(process, &QProcess::finished, this, [this, process](int code, QProcess::ExitStatus how) {
		machine &now = machines[loading];

		now.text = new QPlainTextEdit(pages);
		now.text->setObjectName(QStringLiteral("together_text_%1").arg(now.at.isEmpty() ? QStringLiteral("here")
		                                                                                 : now.at));
		now.text->setLineWrapMode(QPlainTextEdit::NoWrap);
		if (how == QProcess::NormalExit && code == 0) {
			now.text->setPlainText(QString::fromUtf8(process->readAllStandardOutput()));
		} else {
			/* Nothing of that name there yet, which is a page to fill. */
			now.text->setPlaceholderText(QString::fromUtf8(process->readAllStandardError()).trimmed());
		}
		pages->addTab(now.text, now.name);
		process->deleteLater();
		loading++;
		load_next();
	});
	connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart) {
			process->deleteLater();
			loading = -1;
			note->setText(tr("`ncfg` could not be run."));
			enable();
		}
	});
	process->start(QStringLiteral("ncfg"), arguments);
	limit->start(READ_WAIT);
}

void ncfg_together_dialog::go()
{
	QDir root(folder.path());

	if (!folder.isValid()) {
		note->setText(tr("There is nowhere to put the pages: %1").arg(folder.errorString()));
		return;
	}
	/* Afresh each time: a machine unticked since has no directory left. */
	for (const QString &old : root.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
		QDir(root.filePath(old)).removeRecursively();
	}
	for (machine &one : machines) {
		if (!one.chosen->isChecked() || !one.text) {
			continue;
		}
		const QString host = one.at.isEmpty() ? QStringLiteral("here") : one.at;
		const QString text = one.text->toPlainText();
		const bool    absent = text.trimmed().isEmpty();
		QFile         file(root.filePath(host + QLatin1Char('/') + drop_in->text() +
		                                 (absent ? QStringLiteral(".absent") : QStringLiteral(".conf"))));

		if (!root.mkpath(host) || !file.open(QIODevice::WriteOnly) ||
		    file.write(absent ? QByteArray() : text.toUtf8()) < 0) {
			note->setText(tr("The page for %1 could not be written: %2").arg(one.name, file.errorString()));
			return;
		}
	}
	auto *process = new QProcess(this);
	auto *limit = new QTimer(process);

	running = true;
	enable();
	note->setText(tr("Asking each..."));
	limit->setSingleShot(true);
	connect(limit, &QTimer::timeout, process, &QProcess::kill);
	/* As it is said, a line for a machine: this takes a minute or three. */
	connect(process, &QProcess::readyReadStandardOutput, this, [this, process]() {
		const QString more = QString::fromUtf8(process->readAllStandardOutput()).trimmed();

		if (!more.isEmpty()) {
			last = more.section(QLatin1Char('\n'), -1).trimmed();
			note->setText(note->text() == tr("Asking each...") ? more : note->text() + QLatin1Char('\n') + more);
		}
	});
	connect(process, &QProcess::finished, this, [this, process](int code, QProcess::ExitStatus how) {
		const QString err = QString::fromUtf8(process->readAllStandardError()).trimmed();
		const bool    stands = how == QProcess::NormalExit && code == 0;

		if (!err.isEmpty()) {
			note->setText(note->text() + QLatin1Char('\n') + err);
		}
		process->deleteLater();
		running = false;
		enable();
		emit ended(stands);
	});
	connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart) {
			process->deleteLater();
			running = false;
			note->setText(tr("`ncfg` could not be run."));
			enable();
			emit ended(false);
		}
	});
	process->start(QStringLiteral("ncfg"), { QStringLiteral("together"), folder.path(), QStringLiteral("--in"),
	                                         QString::number(in->value()) });
	limit->start(CHANGE_WAIT);
}
