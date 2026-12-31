/*
 * events_view.cpp -- the pane described in events_view.h.
 */
#include "events_view.h"

#include "counted.h"
#include "in_window.h"
#include "log_dialog.h"
#include "ncfg_connection.h"

#include <QFontDatabase>
#include <QListWidget>
#include <QPushButton>
#include <QScrollBar>
#include <QTime>
#include <QTimer>
#include <QVBoxLayout>

namespace {

/*
 * How many lines the pane keeps.
 *
 * A stream is unbounded and a flapping carrier can produce events for as long
 * as the machine is up, so a pane that kept everything would be a slow memory
 * leak with a scrollbar. Old lines fall off the top; what a person is watching
 * for is nearly always the last screen of them, and the daemon's own log is
 * where history lives.
 */
constexpr int line_limit = 2000;

/* Wide enough for the longest kind the daemon emits (`confirm_resolved`), so
 * the interface and the summary line up in a fixed-pitch font instead of
 * sawing left and right as kinds change. */
constexpr int kind_width = 17;
/* Between looks for a netcfgd that went away: soon at first, as it is most often an
 * upgrade, and then seldom. */
constexpr int resume_first_ms = 1000;
constexpr int resume_most_ms = 30000;

} /* namespace */

ncfg_events_view::ncfg_events_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection)
{
	auto *layout = new QVBoxLayout(this);

	lines = new QListWidget(this);
	/* Fixed pitch because the lines are columns of text and a proportional
	 * font would make them ragged -- the same reason the TUI pads its
	 * fields to a width. */
	lines->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
	lines->setSelectionMode(QAbstractItemView::ExtendedSelection);
	lines->setTextElideMode(Qt::ElideNone);
	lines->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
	layout->addWidget(lines);

	auto *log = new QPushButton(tr("What netcfgd has been doing..."), this);

	log->setObjectName(QStringLiteral("events_log"));
	layout->addWidget(log, 0, Qt::AlignLeft);
	connect(log, &QPushButton::clicked, this, [this]() {
		ncfg_log_dialog dialog(this->connection, this);

		ncfg_exec(&dialog);
	});

	stream = new ncfg_monitor_stream(this);
	connect(stream, &ncfg_monitor_stream::arrived, this, &ncfg_events_view::arrived);
	connect(stream, &ncfg_monitor_stream::ended, this, &ncfg_events_view::ended);
	again = new QTimer(this);
	again->setSingleShot(true);
	connect(again, &QTimer::timeout, this, &ncfg_events_view::resume);
}

void ncfg_events_view::refresh()
{
	/* **Another node is checked before a running stream**, which would
	 * otherwise return early and keep showing this machine's events under the
	 * other node's name once the window moved to it (10.698). */
	if (!connection->node().isEmpty()) {
		if (stream->is_running()) {
			stream->stop();
		}
		if (told_node != connection->node()) {
			told_node = connection->node();
			append(QStringLiteral("no stream comes from another node: its events are read "
			                      "from its cursor every 5 seconds, and the views follow"),
			       QString());
			emit reported(QStringLiteral("no event stream from node %1").arg(told_node));
		}
		return;
	}
	told_node.clear();
	if (stream->is_running()) {
		return;
	}

	QString error;
	/* The same socket the request connection resolved, and not the default
	 * resolved a second time: a window pointed at one daemon by --socket
	 * must not quietly subscribe to another. */
	if (!stream->start(connection->where(), &error)) {
		append(QStringLiteral("monitor unavailable -- %1").arg(error), QString());
		emit reported(error);
		return;
	}
	append(QStringLiteral("subscribed to %1").arg(connection->where()), QString());
	emit reported(QStringLiteral("monitoring %1").arg(connection->where()));
}

void ncfg_events_view::from_node(const QString &word)
{
	/* The whole key, as `where()` gives it: an abbreviation another node
	 * could share is the one thing this line must not be. */
	append(QStringLiteral("%1 (on node %2)").arg(word, connection->node()), QString());
}

void ncfg_events_view::arrived(const ncfg_event_row &event)
{
	/*
	 * Which events mean something else on screen is now wrong.
	 *
	 * `observed` is the kernel reporting a change, `drift` is the machine
	 * having stopped matching the document, `reloaded` is the document itself
	 * moving, and `confirm_resolved` is a window closing -- which either kept
	 * a change or reverted one, and both change what a table should say.
	 *
	 * `confirm_armed` is the one that does not: it says a window opened, and
	 * nothing about the machine has happened yet. Refreshing on it would be
	 * harmless and it is left out anyway, because a list of "things that
	 * changed the machine" containing something that did not is a list the
	 * next reader has to re-derive.
	 */
	if (event.kind != QLatin1String("confirm_armed")) {
		emit moved();
	}

	QString line = event.kind.leftJustified(kind_width, QLatin1Char(' '));

	if (!event.interface.isEmpty()) {
		line += event.interface + QStringLiteral(": ");
	}
	line += event.summary;

	append(line, event.raw);
	counted++;
	emit reported(ncfg_counted(counted, "event", "events"));
}

void ncfg_events_view::ended(const QString &reason)
{
	/* Said on the pane, not swallowed. A monitor that stopped silently
	 * leaves a window that looks merely quiet, which is the one state an
	 * operator must never mistake for a calm network. */
	append(QStringLiteral("monitor stopped -- %1").arg(reason), QString());
	emit reported(QStringLiteral("monitor stopped -- %1").arg(reason));
	/* **And taken up again by itself** (10.1076): netcfgd starts over at every
	 * upgrade, and a window in the tray is there for days with nobody to press
	 * Refresh. Until then what it showed was the machine as of the last event. */
	emit moved();
	again->start(resume_first_ms);
}

void ncfg_events_view::resume()
{
	if (!connection->node().isEmpty() || stream->is_running()) {
		return;
	}
	if (!stream->start(connection->where(), nullptr)) {
		again->start(qMin(again->interval() * 2, resume_most_ms));
		return;
	}
	append(QStringLiteral("subscribed to %1 again").arg(connection->where()), QString());
	emit reported(QStringLiteral("monitoring %1").arg(connection->where()));
	emit moved();
}

void ncfg_events_view::append(const QString &line, const QString &raw)
{
	/* Only follow the tail if the reader is already at it. Yanking the view
	 * back down while somebody is reading an event from a minute ago is how
	 * a live pane becomes one people close. */
	QScrollBar *bar = lines->verticalScrollBar();
	const bool following = bar->value() >= bar->maximum() - 2;

	/* **When it was heard** (10.789): a pane of what happened since you looked
	 * that never said when was a list nobody could set against anything else
	 * -- the journal, a cable pulled, a lid opened. This client's clock at
	 * arrival, which is what it can vouch for; the event itself carries
	 * none. */
	auto *item = new QListWidgetItem(
	    QStringLiteral("%1  %2").arg(QTime::currentTime().toString(QStringLiteral("HH:mm:ss")),
	                                 line),
	    lines);
	if (!raw.isEmpty()) {
		/* The whole event, on hover. netcfgd may grow a field on an
		 * event kind after this client was built, and a pane that only
		 * showed the fields it knew would make that field invisible
		 * rather than merely unformatted. */
		item->setToolTip(raw);
	}

	while (lines->count() > line_limit) {
		delete lines->takeItem(0);
	}
	if (following) {
		lines->scrollToBottom();
	}
}
