/*
 * slow_dialog.cpp -- the dialog described in slow_dialog.h.
 */
#include "slow_dialog.h"

#include <QDialogButtonBox>
#include <QLabel>
#include <QPushButton>
#include <QScrollArea>
#include <QTimer>
#include <QVBoxLayout>

/* How long the daemon looks, and how often it is asked before giving up: another
 * client's question may have taken the first answer. */
static constexpr int LOOK_MS = 2000;
static constexpr int TRIES = 5;

namespace {

struct slow_read {
	QList<ncfg_explain_row> facts;
	QString                 error;
	bool                    ok = false;
	bool                    looking = false;
};

} /* namespace */

QString ncfg_slow_dialog::words(const QList<ncfg_explain_row> &facts)
{
	QStringList causes;
	QStringList numbers;

	for (const ncfg_explain_row &fact : facts) {
		(fact.topic == QLatin1String("measured") ? numbers : causes) << fact.detail;
	}
	if (!numbers.isEmpty()) {
		causes << tr("Measured:") + QLatin1Char('\n') + numbers.join(QLatin1Char('\n'));
	}
	return causes.join(QStringLiteral("\n\n"));
}

ncfg_slow_dialog::ncfg_slow_dialog(ncfg_connection *connection, QWidget *parent)
    : QDialog(parent), read(connection, this, "slow", [this](const QString &said) { text->setText(said); })
{
	setWindowTitle(tr("Why is the internet slow?"));
	setObjectName(QStringLiteral("slow_dialog"));
	resize(560, 420);

	text = new QLabel;
	text->setObjectName(QStringLiteral("slow_text"));
	text->setTextFormat(Qt::PlainText);
	text->setWordWrap(true);
	text->setAlignment(Qt::AlignTop | Qt::AlignLeft);
	text->setTextInteractionFlags(Qt::TextSelectableByMouse);
	auto *scroll = new QScrollArea(this);
	scroll->setWidgetResizable(true);
	scroll->setFrameShape(QFrame::NoFrame);
	scroll->setWidget(text);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
	again = buttons->addButton(tr("Look again"), QDialogButtonBox::ActionRole);
	again->setObjectName(QStringLiteral("slow_again"));
	connect(again, &QPushButton::clicked, this, &ncfg_slow_dialog::begin);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

	auto *layout = new QVBoxLayout(this);
	layout->addWidget(scroll);
	layout->addWidget(buttons);

	later = new QTimer(this);
	later->setSingleShot(true);
	later->setInterval(LOOK_MS);
	connect(later, &QTimer::timeout, this, &ncfg_slow_dialog::ask);
	begin();
}

void ncfg_slow_dialog::begin()
{
	tries = 0;
	again->setEnabled(false);
	text->setText(tr("Looking for two seconds at the cable or the Wi-Fi, the router and the name server..."));
	ask();
}

void ncfg_slow_dialog::ask()
{
	read.start<slow_read>(QString(), [](ncfg_connection &reader) {
		slow_read got;

		got.ok = reader.explain_slow(&got.facts, &got.looking, &got.error);
		return got;
	}, [this](const slow_read &got) {
		if (got.ok && got.looking && ++tries < TRIES) {
			later->start();
			return;
		}
		again->setEnabled(true);
		if (!got.ok) {
			text->setText(got.error);
		} else if (got.looking) {
			text->setText(tr("Somebody else is asking the same, and the look was not finished. Try again."));
		} else {
			text->setText(words(got.facts));
		}
	});
}
