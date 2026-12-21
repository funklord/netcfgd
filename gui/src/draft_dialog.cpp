/*
 * draft_dialog.cpp -- `ncfg draft`, shown, then kept on the person's word.
 */
#include "draft_dialog.h"

#include "access_view.h"

#include <QDialogButtonBox>
#include <QFontDatabase>
#include <QLabel>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QTimer>
#include <QVBoxLayout>

/* Long enough for a machine that answers slowly, and no more: neither step asks
 * anybody but this machine and the one who types the root password. */
static const int READ_WAIT = 30000;
static const int KEEP_WAIT = 180000;

ncfg_draft_dialog::ncfg_draft_dialog(QWidget *parent) : QDialog(parent)
{
	auto *layout = new QVBoxLayout(this);
	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);

	setWindowTitle(tr("A first configuration"));
	saying = new QLabel(tr("Reading how this machine is connected now..."), this);
	saying->setObjectName(QStringLiteral("draft_said"));
	saying->setWordWrap(true);
	saying->setTextFormat(Qt::PlainText);
	text = new QPlainTextEdit(this);
	text->setObjectName(QStringLiteral("draft_text"));
	text->setReadOnly(true);
	text->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
	keep_button = buttons->addButton(tr("Keep it"), QDialogButtonBox::AcceptRole);
	keep_button->setObjectName(QStringLiteral("draft_keep"));
	keep_button->setEnabled(false);
	keep_button->setToolTip(tr("Write it as this machine's configuration. Nothing on the machine "
	                           "changes: it says what is there now. Asks for root."));
	layout->addWidget(saying);
	layout->addWidget(text, 1);
	layout->addWidget(buttons);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(keep_button, &QPushButton::clicked, this, &ncfg_draft_dialog::keep);
	read_draft();
}

QString ncfg_draft_dialog::said() const
{
	return saying->text();
}

/* `ncfg` writes its own name before a refusal; the person reads the sentence. */
static QString sentence_of(const QByteArray &err)
{
	QString why = QString::fromUtf8(err).trimmed();

	why.remove(QRegularExpression(QStringLiteral("^ncfg: ")));
	return why;
}

void ncfg_draft_dialog::read_draft()
{
	auto *process = new QProcess(this);
	auto *limit = new QTimer(process);

	limit->setSingleShot(true);
	connect(limit, &QTimer::timeout, process, &QProcess::kill);
	connect(process, &QProcess::finished, this, [this, process](int code, QProcess::ExitStatus how) {
		const QByteArray out = process->readAllStandardOutput();

		text->setPlainText(QString::fromUtf8(out));
		if (how == QProcess::NormalExit && code == 0 && !out.trimmed().isEmpty()) {
			saying->setText(tr("This is how the machine is connected now, written down. Keeping it "
			                   "changes nothing on the machine; from then on it is what netcfgd "
			                   "holds the machine to, and what the other tabs edit."));
			keep_button->setEnabled(true);
		} else {
			const QString why = sentence_of(process->readAllStandardError());

			saying->setText(why.isEmpty() ? tr("No first configuration could be read off this machine.")
			                              : why);
		}
		process->deleteLater();
	});
	connect(process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart) {
			saying->setText(tr("The ncfg program could not be run, so nothing was read."));
		}
	});
	process->start(QStringLiteral("ncfg"), { QStringLiteral("draft") });
	limit->start(READ_WAIT);
}

void ncfg_draft_dialog::keep()
{
	const QString elevate = ncfg_access_view::elevator();
	QStringList   arguments;

	if (running) {
		return;
	}
	if (elevate.isEmpty()) {
		saying->setText(tr("Nothing here can ask for root (no pkexec, no kdesu, no SUDO_ASKPASS). "
		                   "Run this in a terminal instead: sudo ncfg draft write"));
		return;
	}
	if (elevate == QStringLiteral("sudo")) {
		arguments << QStringLiteral("-A");
	}
	arguments << QStringLiteral("ncfg") << QStringLiteral("draft") << QStringLiteral("write");
	keep_button->setEnabled(false);
	saying->setText(tr("Asking %1 for root, then writing it...").arg(elevate));
	running = new QProcess(this);
	auto *limit = new QTimer(running);

	limit->setSingleShot(true);
	connect(limit, &QTimer::timeout, running, &QProcess::kill);
	connect(running, &QProcess::finished, this, [this](int code, QProcess::ExitStatus how) {
		const QString out = QString::fromUtf8(running->readAllStandardOutput()).trimmed();
		const QString why = sentence_of(running->readAllStandardError());
		const bool    written = how == QProcess::NormalExit && code == 0;

		saying->setText(written ? (out.isEmpty() ? tr("Kept.") : out)
		                        : (why.isEmpty() ? tr("It was not kept.") : why));
		keep_button->setEnabled(!written);
		running->deleteLater();
		running = nullptr;
		emit kept(written);
	});
	connect(running, &QProcess::errorOccurred, this, [this, elevate](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart && running) {
			saying->setText(tr("%1 could not be run, so nothing was kept.").arg(elevate));
			keep_button->setEnabled(true);
			running->deleteLater();
			running = nullptr;
			emit kept(false);
		}
	});
	running->start(elevate, arguments);
	limit->start(KEEP_WAIT);
}
