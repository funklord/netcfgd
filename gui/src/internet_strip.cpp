/*
 * internet_strip.cpp -- see the header.
 */
#include "internet_strip.h"

#include "in_window.h"
#include "portal_words.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QLoggingCategory>
#include <QPushButton>
#include <QTimer>

Q_LOGGING_CATEGORY(internet_log, "netcfgd.gui.internet")

/* How often it asks while it is shown. What mends most of what it says -- a
 * sign-in in the browser, a router coming back -- is no event of the daemon's,
 * and a strip still telling somebody to sign in who has just done so is wrong
 * where they look. Not asked while there is nothing to say. */
static constexpr int AGAIN_MS = 10000;

/* What a read brings back: whether the daemon answered, and with what. */
struct internet_answer {
	bool                  answered = false;
	QString               error;
	ncfg_connectivity_row state;
};

static internet_answer ask(ncfg_connection &from)
{
	internet_answer out;

	out.answered = from.connectivity(&out.state, &out.error);
	return out;
}

ncfg_internet_strip::ncfg_internet_strip(ncfg_connection *connection, QWidget *parent)
    : QFrame(parent), connection(connection), read(connection, this, "internet"),
      asked(connection, this, "internet question")
{
	auto *row = new QHBoxLayout(this);

	setObjectName(QStringLiteral("internet_strip"));
	setFrameShape(QFrame::StyledPanel);
	text = new QLabel(this);
	text->setObjectName(QStringLiteral("internet_text"));
	/* Plain: a network's name is in it, and a name is whatever somebody
	 * called their access point. */
	text->setTextFormat(Qt::PlainText);
	text->setWordWrap(true);
	row->addWidget(text, 1);
	sign_in = new QPushButton(tr("Sign in..."), this);
	sign_in->setObjectName(QStringLiteral("internet_sign_in"));
	sign_in->setToolTip(tr("Opens the network's sign-in page in the browser."));
	row->addWidget(sign_in, 0, Qt::AlignVCenter);
	connect(sign_in, &QPushButton::clicked, this, [this]() {
		const bool opened = ncfg_portal_words::open(page);

		qCInfo(internet_log) << "the sign-in page" << page << (opened ? "opened" : "did not open");
		if (!opened) {
			ncfg_box(QMessageBox::Warning, this, tr("Sign in to this network"),
			         tr("The sign-in page did not open here. Open %1 in a browser.").arg(page));
		}
	});
	again = new QTimer(this);
	again->setInterval(AGAIN_MS);
	connect(again, &QTimer::timeout, this, &ncfg_internet_strip::refresh);
	hide();
}

QString ncfg_internet_strip::words(const ncfg_connectivity_row &state, const QString &elsewhere)
{
	const bool portal = !state.portal_url.isEmpty() &&
	    (state.step.isEmpty() || state.step == QLatin1String("portal"));

	if (portal) {
		/* On another machine, a page opened here signs this one in and not
		 * that one. */
		return ncfg_portal_words::wanted(state) + QLatin1Char('\n') +
		    (elsewhere.isEmpty()
		         ? tr("Sign in on its page, %1, and it lets this machine through.")
		               .arg(state.portal_url)
		         : tr("Open %1 on %2 itself, or on a device that gets its internet through it.")
		               .arg(state.portal_url, elsewhere));
	}
	if (state.what.isEmpty()) {
		return QString();
	}
	return state.what + QLatin1Char('\n') + state.advice;
}

void ncfg_internet_strip::show_state(const ncfg_connectivity_row &state)
{
	const QString said = state.step == QLatin1String("none")
	    ? QString()
	    : words(state, connection ? connection->node() : QString());
	const bool portal = !state.portal_url.isEmpty() &&
	    (state.step.isEmpty() || state.step == QLatin1String("portal"));

	if (said != text->text()) {
		qCInfo(internet_log) << "the window says of the way to the internet:"
		                     << (said.isEmpty() ? QStringLiteral("nothing") : said);
	}
	text->setText(said);
	page = portal ? state.portal_url : QString();
	sign_in->setVisible(ncfg_portal_words::is_page(page));
	setVisible(!said.isEmpty());
	if (said.isEmpty()) {
		again->stop();
	} else if (!again->isActive()) {
		again->start();
	}
}

void ncfg_internet_strip::refresh()
{
	read.start<internet_answer>(QString(), ask, [this](const internet_answer &found) {
		/* A daemon that does not answer is said by the pane in front; what
		 * was true of it before may not be any more. */
		show_state(found.answered ? found.state : ncfg_connectivity_row());
	});
}

void ncfg_internet_strip::explain()
{
	asked.start<internet_answer>(QString(), ask, [this](const internet_answer &found) {
		if (found.answered) {
			show_state(found.state);
			show_answer(found.state);
			return;
		}
		ncfg_box(QMessageBox::Warning, window(), tr("Why is there no internet?"),
		         tr("netcfgd does not answer, so there is nothing to say: %1").arg(found.error));
	});
}

void ncfg_internet_strip::show_answer(const ncfg_connectivity_row &state)
{
	QString said = words(state, connection ? connection->node() : QString());

	if (said.isEmpty()) {
		said = tr("This netcfgd is older than this window and does not say what keeps the "
		          "machine from the internet.");
	}
	/* As in the label: the names in it are not markup. */
	ncfg_box(QMessageBox::Information, window(), tr("Why is there no internet?"),
	         QStringLiteral("<p>%1</p>").arg(said.toHtmlEscaped().replace(
	             QLatin1Char('\n'), QStringLiteral("</p><p>"))));
}
