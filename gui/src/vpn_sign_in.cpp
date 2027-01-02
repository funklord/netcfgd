/* vpn_sign_in.cpp -- see vpn_sign_in.h. */
#include "vpn_sign_in.h"

#include "in_window.h"
#include "ncfg_connection.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QProcess>
#include <QPushButton>
#include <QStringList>
#include <QVBoxLayout>

Q_LOGGING_CATEGORY(sign_in_log, "netcfgd.gui.vpn", QtWarningMsg)

namespace {

/* What openconnect says of its own doings, which is no answer to anybody's question. */
bool is_chatter(const QString &line)
{
	static const char *const starts[] = { "POST ", "GET ", "Connected to ", "SSL negotiation ",
		"XML POST", "Got HTTP response", "Attempting to connect", "Server certificate verify failed",
		"Failed to complete authentication" };

	for (const char *start : starts) {
		if (line.startsWith(QLatin1String(start))) {
			return true;
		}
	}
	/* The command's own last word points at what the dialog shows already. */
	return line.trimmed().isEmpty() || line.endsWith(QLatin1String("openconnect says why above"));
}

/* The last few lines of TEXT worth reading, its unfinished one left out. */
QString last_said(const QString &text)
{
	QStringList lines = text.split(QLatin1Char('\n'));
	QStringList kept;

	lines.removeLast();
	for (const QString &line : lines) {
		if (!is_chatter(line)) {
			kept << line.trimmed();
		}
	}
	return kept.mid(qMax(0, kept.size() - 3)).join(QLatin1Char('\n'));
}

} /* namespace */

QString ncfg_vpn_sign_in::asked_at_end(const QString &text, bool *secret)
{
	const QString line = text.mid(text.lastIndexOf(QLatin1Char('\n')) + 1).trimmed();

	if (!line.endsWith(QLatin1Char(':')) && !line.endsWith(QLatin1Char('?'))) {
		return QString();
	}
	/* Hidden unless it is plainly a name: a code is as good as a password while it lasts. */
	*secret = !line.contains(QLatin1String("name"), Qt::CaseInsensitive) &&
	          !line.startsWith(QLatin1String("GROUP"));
	return line;
}

ncfg_vpn_sign_in::ncfg_vpn_sign_in(const QString &interface, QWidget *parent)
    : QDialog(parent)
{
	setObjectName(QStringLiteral("vpn_sign_in"));
	setWindowTitle(tr("Sign in to %1").arg(interface));
	auto *layout = new QVBoxLayout(this);
	said = new QLabel(tr("Asking the server. Where the workplace has a web page for this, it opens in "
	                     "your browser."), this);
	said->setObjectName(QStringLiteral("vpn_sign_in_said"));
	said->setTextFormat(Qt::PlainText);
	said->setWordWrap(true);
	said->setMinimumWidth(fontMetrics().averageCharWidth() * 48);
	layout->addWidget(said, 1);
	typed = new QLineEdit(this);
	typed->setObjectName(QStringLiteral("vpn_sign_in_answer"));
	typed->setEnabled(false);
	layout->addWidget(typed);

	auto *row = new QHBoxLayout();
	auto *close_button = new QPushButton(tr("Cancel"), this);
	close_button->setProperty("ncfg_closes", true);
	close_button->setAutoDefault(false);
	go_button = new QPushButton(tr("Continue"), this);
	go_button->setObjectName(QStringLiteral("vpn_sign_in_go"));
	go_button->setDefault(true);
	go_button->setEnabled(false);
	row->addStretch(1);
	row->addWidget(close_button);
	row->addWidget(go_button);
	layout->addLayout(row);
	connect(close_button, &QPushButton::clicked, this, &QDialog::reject);
	connect(go_button, &QPushButton::clicked, this, &ncfg_vpn_sign_in::answer);

	command = new QProcess(this);
	command->setProcessChannelMode(QProcess::MergedChannels);
	connect(command, &QProcess::readyReadStandardOutput, this, &ncfg_vpn_sign_in::spoke);
	connect(command, &QProcess::finished, this, &ncfg_vpn_sign_in::finished);
	connect(command, &QProcess::errorOccurred, this, [this](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart) {
			qCWarning(sign_in_log, "`ncfg` could not be run: %s", qPrintable(command->errorString()));
			said->setText(tr("`ncfg` could not be run here, and it is what signs in."));
		}
	});
	qCInfo(sign_in_log, "signing in to the VPN on %s by `ncfg tunnel login`", qPrintable(interface));
	command->start(QStringLiteral("ncfg"),
	    { QStringLiteral("tunnel"), QStringLiteral("login"), interface });
	resize(sizeHint());
}

ncfg_vpn_sign_in::~ncfg_vpn_sign_in()
{
	/* openconnect goes too: with what it reads from closed, it has nobody left to ask. */
	disconnect(command, nullptr, this, nullptr);
	command->closeWriteChannel();
	command->terminate();
	if (!command->waitForFinished(1000)) {
		command->kill();
		command->waitForFinished(1000);
	}
}

void ncfg_vpn_sign_in::spoke()
{
	bool secret = false;

	text += QString::fromUtf8(command->readAllStandardOutput());
	const QString question = asked_at_end(text, &secret);
	const QString before = last_said(text);
	if (question.isEmpty()) {
		return;
	}
	said->setText(before.isEmpty() ? question : before + QLatin1Char('\n') + question);
	typed->setEchoMode(secret ? QLineEdit::Password : QLineEdit::Normal);
	typed->clear();
	typed->setEnabled(true);
	go_button->setEnabled(true);
	typed->setFocus();
}

void ncfg_vpn_sign_in::answer()
{
	command->write(typed->text().toUtf8() + '\n');
	/* What was asked is answered: what is said from here on is about that. */
	text.clear();
	typed->clear();
	typed->setEnabled(false);
	go_button->setEnabled(false);
	said->setText(tr("Asking the server..."));
}

void ncfg_vpn_sign_in::finished(int code)
{
	text += QString::fromUtf8(command->readAllStandardOutput());
	qCInfo(sign_in_log, "the sign-in ended with %d", code);
	if (code == 0) {
		accept();
		return;
	}
	typed->setEnabled(false);
	go_button->setEnabled(false);
	said->setText(tr("Not signed in.\n%1").arg(last_said(text + QLatin1Char('\n'))));
}

bool ncfg_vpn_sign_in::run(const ncfg_connection *connection, const QString &interface, QWidget *parent,
    QString *error)
{
	if (!connection->node().isEmpty()) {
		*error = tr("somebody has to sign in to %1, and that is done on the machine it is on").arg(interface);
		return false;
	}
	ncfg_vpn_sign_in dialog(interface, parent);
	error->clear();
	return ncfg_exec(&dialog) == QDialog::Accepted;
}
