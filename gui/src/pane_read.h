/*
 * pane_read.h -- a pane's read of the daemon, made off the window's thread.
 *
 * WHY (10.1110)
 *   Every pane read the daemon on the window's thread: 1 to 15 ms on this
 *   machine, a fuzznet round trip that can wait seconds on another, and once
 *   5.9 s for the stations view while the daemon answered slowly -- the whole
 *   window stood still for it. The estate's look and the node's cursor went
 *   off the thread first (10.1104, 10.1109); this is the same for the panes,
 *   written once.
 *
 * HOW A VIEW USES IT
 *   A view's `refresh()` becomes two halves: what is read, a function of a
 *   connection and of values copied into it -- run in the pool on a client of
 *   its own (`ncfg_connection::read_with`) -- and what it is shown as, run on
 *   the window's thread with what the read returned. **The read half touches
 *   nothing of the view**: it gets a connection and returns a value.
 *
 *     read.start(QString(), [](ncfg_connection &c) { ...; return found; },
 *                [this](const found_t &found) { ...draw it... });
 *
 * WHAT IT DECIDES
 *   - **One read out at a time per pane.** Asked again meanwhile, the newest
 *     ask is kept and run when this one is answered; a pane refreshed every
 *     second on a daemon that answers in five does not pile up five reads.
 *   - **An answer is shown unless something newer makes it wrong**: the
 *     connection opened again since it was asked (another node, a reopen), or
 *     the pane asked meanwhile for something else -- `asked` names what, the
 *     radio a wifi pane reads, say. An answer to the same ask is shown even
 *     with a newer one waiting: dropping it would show nothing at all where
 *     the daemon is always slower than the asking.
 *   - **The view keeps what it last showed while it waits**, and past
 *     PANE_READ_SLOW_MS hears `waiting` with a sentence, once a second, which
 *     the views pass on as their `reported` line. Short, under the status
 *     line's 60, so the count that follows replaces it at once.
 *   - Header-only, for `hand_written.h`'s reason: every test lists its sources
 *     by hand. Not a QObject, so it needs no moc.
 *
 * Writes stay on the window's thread: Apply, Save and every dialog's are the
 * person's own act, and they wait on it with `settle_wait`'s window where the
 * host is another.
 */
#ifndef NCFG_PANE_READ_H
#define NCFG_PANE_READ_H

#include "ncfg_connection.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QLoggingCategory>
#include <QPointer>
#include <QThreadPool>
#include <QTimer>

#include <functional>
#include <memory>
#include <utility>

/* When a read still out is said: past what any read here takes, short of what a
 * person takes for a window that hung. */
constexpr int PANE_READ_SLOW_MS = 1000;

inline const QLoggingCategory &pane_read_log()
{
	static const QLoggingCategory category("netcfgd.gui.read", QtInfoMsg);

	return category;
}

class ncfg_pane_read {
public:
	/* `view` is what the answer is drawn into, a pane or the tray, and an
	 * answer is dropped once it is gone; `what` names it in the log; `waiting` hears the sentence while a
	 * read is out past PANE_READ_SLOW_MS, and an empty one where an answer was
	 * dropped and none is to follow. */
	ncfg_pane_read(ncfg_connection *connection, QObject *view, const char *what,
	               std::function<void(const QString &)> waiting = nullptr)
	    : state(std::make_shared<pane_state>())
	{
		state->connection = connection;
		state->view = view;
		state->what = what;
		state->waiting = std::move(waiting);
		state->slow = new QTimer(view);
		state->slow->setInterval(PANE_READ_SLOW_MS);
		std::weak_ptr<pane_state> weak = state;
		QObject::connect(state->slow, &QTimer::timeout, view, [weak]() {
			const std::shared_ptr<pane_state> st = weak.lock();

			if (!st || !st->out) {
				return;
			}
			/* Rounded, and never 0: a timer may fire a little early. */
			const qint64 seconds = qMax<qint64>(1, (st->clock.elapsed() + 500) / 1000);
			if (st->said == 0) {
				qCInfo(pane_read_log(), "the %s pane's read is still out after %lld ms",
				       st->what, (long long)st->clock.elapsed());
			}
			st->said = seconds;
			if (st->waiting) {
				st->waiting(QStringLiteral("waiting for netcfgd's answer, %1 s").arg(seconds));
			}
		});
	}

	template <typename T>
	void start(const QString &asked, std::function<T(ncfg_connection &)> read,
	           std::function<void(const T &)> show)
	{
		const std::shared_ptr<pane_state> st = state;

		st->latest = asked;
		if (!st->connection) {
			return;
		}
		if (st->out) {
			qCDebug(pane_read_log(), "the %s pane is asked again while a read is out; asked after it",
			        st->what);
			st->next = [st, asked, read, show]() { launch<T>(st, asked, read, show); };
			return;
		}
		launch<T>(st, asked, std::move(read), std::move(show));
	}

	/* Whether a read is out. */
	bool reading() const { return state->out || state->next; }

	/* Turns the event loop until no read is out or `ms` passed; whether none is.
	 * For a test, and a caller that needs the answer before it goes on. */
	bool wait(int ms = 10000) const
	{
		QElapsedTimer waited;

		waited.start();
		while (reading() && waited.elapsed() < ms) {
			QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		}
		return !reading();
	}

private:
	struct pane_state {
		QPointer<ncfg_connection> connection;
		QPointer<QObject>         view;
		const char               *what = "";
		std::function<void(const QString &)> waiting;
		QPointer<QTimer>          slow;
		QElapsedTimer             clock;
		QString                   latest;
		std::function<void()>     next;
		qint64                    said = 0;
		bool                      out = false;
		bool                      drawn = false;
	};

	template <typename T>
	static void launch(std::shared_ptr<pane_state> st, const QString &asked,
	                   std::function<T(ncfg_connection &)> read,
	                   std::function<void(const T &)> show)
	{
		if (!st->connection || !st->view) {
			return;
		}
		st->out = true;
		st->said = 0;
		st->clock.start();
		if (st->slow) {
			st->slow->start();
		}
		/* On the window's thread: the spec reads the client's shared record. */
		const ncfg_connection::reader_spec spec = st->connection->reader();
		const quint64                      opened = spec.opened;

		QThreadPool::globalInstance()->start(
		    [st, spec, opened, asked, read = std::move(read), show = std::move(show)]() mutable {
			    T result {};

			    ncfg_connection::read_with(spec, [&result, &read](ncfg_connection &reader) {
				    result = read(reader);
			    });
			    /* Everything goes back with the answer, so that what holds the
			     * view is let go of on the window's thread. */
			    QMetaObject::invokeMethod(
			        qApp,
			        [st = std::move(st), opened, asked, result = std::move(result),
			         show = std::move(show)]() { answered<T>(st, opened, asked, result, show); },
			        Qt::QueuedConnection);
		    });
	}

	template <typename T>
	static void answered(const std::shared_ptr<pane_state> &st, quint64 opened, const QString &asked,
	                     const T &result, const std::function<void(const T &)> &show)
	{
		const qint64 took = st->clock.elapsed();
		const bool   was_said = st->said > 0;

		st->out = false;
		if (st->slow) {
			st->slow->stop();
		}
		if (!st->view || !st->connection) {
			return;
		}
		bool shown = false;

		if (opened != st->connection->opened_count()) {
			qCInfo(pane_read_log(),
			       "the %s pane's answer was read on a connection opened again since; dropped",
			       st->what);
		} else if (asked != st->latest) {
			qCInfo(pane_read_log(),
			       "the %s pane's answer for \"%s\" came after it asked for \"%s\"; dropped",
			       st->what, qUtf8Printable(asked), qUtf8Printable(st->latest));
		} else {
			if (was_said) {
				qCInfo(pane_read_log(), "the %s pane's read was answered after %lld ms", st->what,
				       (long long)took);
			}
			show(result);
			shown = true;
			/* Once a pane: the moment a window's first read is drawn, which a
			 * phone's cold start is timed by (10.1122, 10.1137). */
			if (!st->drawn) {
				st->drawn = true;
				qCInfo(pane_read_log(), "the %s pane's first answer is drawn, %lld ms after it was asked",
				       st->what, (long long)took);
			}
		}
		if (st->next) {
			std::function<void()> next = std::move(st->next);

			st->next = nullptr;
			next();
		} else if (!shown && was_said && st->waiting) {
			st->waiting(QString());
		}
	}

	std::shared_ptr<pane_state> state;
};

#endif /* NCFG_PANE_READ_H */
