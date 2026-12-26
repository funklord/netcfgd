/*
 * node_menu.cpp -- the window's node box (doc/journal.md 10.699).
 *
 * WHY THIS EXISTS
 *   The box moves the whole window between this machine and another node,
 *   and the line above the tabs says which. What must hold: opened on a
 *   node, the box shows that node and the window refreshes on its timer; and
 *   a choice that cannot be reached puts the window back where it was rather
 *   than leaving it unconnected while it looks as if it moved.
 *
 *   No daemon and no fuzznetd: `XDG_RUNTIME_DIR` and `NCFG_RUN_DIR` name an
 *   empty directory, so "this machine" cannot be reached, which is the
 *   failure wanted.
 */

#include "../src/main_window.h"
#include "../src/ncfg_connection.h"

#include <QApplication>
#include <QComboBox>
#include <QElapsedTimer>
#include <QLabel>
#include <QListWidget>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QTimer>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(bool condition, const char *what, const QString &detail = QString())
{
	fprintf(stderr, "%-68s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		if (!detail.isEmpty()) {
			fprintf(stderr, "    %s\n", qPrintable(detail));
		}
		failures++;
	}
}

int main(int argc, char **argv)
{
	QTemporaryDir empty;
	setenv("XDG_RUNTIME_DIR", qPrintable(empty.path()), 1);
	setenv("NCFG_RUN_DIR", qPrintable(empty.path()), 1);
	/* And no store, so the person running this is no host whatever their own
	 * account holds: the window goes through root's node (10.1023). */
	setenv("XDG_DATA_HOME", qPrintable(empty.path()), 1);
	QApplication app(argc, argv);
	const QString key = QStringLiteral(
	    "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef");
	ncfg_connection connection;
	QString error;

	check(connection.open_at(key, &error), "a connection opens on another node", error);
	ncfg_main_window window(&connection);
	QComboBox *nodes = window.findChild<QComboBox *>(QStringLiteral("hosts"));
	bool polling = false;
	for (QTimer *timer : window.findChildren<QTimer *>()) {
		polling = polling || (timer->interval() == 5000 && timer->isActive());
	}
	check(nodes && nodes->itemData(0).toString().isEmpty() &&
	          nodes->currentData().toString() == key,
	      "the node box shows this machine first, and the node it was opened on");
	check(polling, "  and the window reads the node's events cursor every 5 seconds");

	{
		/* The node's events cursor (10.704): a fake fuzznetd on root's node
		 * socket, where a user who is no host reaches another node (10.1023),
		 * answers `rrpc events` twice -- where the node is, then one event
		 * past it -- and the second read lists it in the events tab. */
		static const char *const answers[] = { "ok 5%205\n", "ok 6%205%20net-drift%20-\n" };
		const QByteArray dir = empty.path().toUtf8();
		const QByteArray sock = dir + "/fuzznet.sock";
		struct sockaddr_un address;
		int listener = socket(AF_UNIX, SOCK_STREAM, 0);

		(void)mkdir(dir.constData(), 0700);
		memset(&address, 0, sizeof(address));
		address.sun_family = AF_UNIX;
		memcpy(address.sun_path, sock.constData(), (size_t)sock.size() + 1u);
		if (listener >= 0 && bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0 &&
		    listen(listener, 2) == 0) {
			pid_t child = fork();

			if (child == 0) {
				alarm(10);
				/* A probe that connects and lets go is answered too, into a
				 * closed socket: not the end of this fake. */
				signal(SIGPIPE, SIG_IGN);
				for (size_t given = 0; given < sizeof(answers) / sizeof(answers[0]);) {
					char line[256];
					int fd = accept(listener, nullptr, nullptr);

					if (fd < 0) {
						_exit(1);
					}
					/* To its newline: the client sends that apart, and a fake
					 * that answers and closes first breaks its send, which
					 * failed this check about one run in four. */
					size_t got = 0;
					/* A pane's read of the node comes in binary first (10.1137),
					 * two bytes of length leading, with no newline to wait for:
					 * it is turned away at its first byte, or this fake would sit
					 * on it while the cursor's reads queued behind. */
					while (got < sizeof(line) && read(fd, line + got, 1) == 1 &&
					       line[got++] != '\n' && (unsigned char)line[0] >= 0x20) {
					}
					/* The estate's own looks come here too, off the window's
					 * thread and at any moment (10.1104): only the cursor's
					 * reads are given the answers. */
					if (got >= 12 && memcmp(line, "rrpc events ", 12) == 0) {
						(void)!write(fd, answers[given], strlen(answers[given]));
						given++;
					} else {
						(void)!write(fd, "error not this fake's\n", 22);
					}
					close(fd);
				}
				_exit(0);
			}
			close(listener);
			/* Read off the window's thread (10.1109): each read is waited for, the
			 * event loop running meanwhile, as the window's does. */
			const auto read_cursor = [&window]() {
				QElapsedTimer waited;

				window.poll_node();
				waited.start();
				while (window.node_cursor_reading() && waited.elapsed() < 10000) {
					QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
				}
			};
			read_cursor();
			read_cursor();
			waitpid(child, nullptr, 0);
			QListWidget *lines = nullptr;
			for (QListWidget *list : window.findChildren<QListWidget *>()) {
				for (int row = 0; row < list->count(); row++) {
					if (list->item(row)->text().contains(QStringLiteral("drift (on node"))) {
						lines = list;
					}
				}
			}
			/* After the time it was heard, which every line leads with
			 * (10.789): `HH:mm:ss` and two spaces. */
			const QString last = lines ? lines->item(lines->count() - 1)->text() : QString();
			check(lines != nullptr &&
			          QRegularExpression(QStringLiteral("^\\d\\d:\\d\\d:\\d\\d  "))
			              .match(last)
			              .hasMatch() &&
			          last.mid(10) == QStringLiteral("drift (on node %1)").arg(key),
			      "the node's events cursor lists its event, by the node's whole key, with "
			      "the time it was heard",
			      lines ? QStringLiteral("the last line: %1").arg(last)
			            : QStringLiteral("no list holds the event"));
		} else {
			check(false, "a fake fuzznetd for the cursor listens");
		}
		(void)unlink(sock.constData());

		/* **A node slow to answer does not stop the window** (10.1109): the
		 * fake takes two seconds over the cursor, as a node in a round that
		 * waits on a machine that is off does, and the window's own loop goes
		 * on meanwhile. Read on its thread, the ask returned only with the
		 * answer and no timer fired until then. */
		int slow = socket(AF_UNIX, SOCK_STREAM, 0);

		if (slow >= 0 && bind(slow, (struct sockaddr *)&address, sizeof(address)) == 0 &&
		    listen(slow, 2) == 0) {
			pid_t child = fork();

			if (child == 0) {
				alarm(10);
				signal(SIGPIPE, SIG_IGN);
				for (;;) {
					char   line[256];
					size_t got = 0;
					int    fd = accept(slow, nullptr, nullptr);

					if (fd < 0) {
						_exit(1);
					}
					while (got < sizeof(line) && read(fd, line + got, 1) == 1 &&
					       line[got++] != '\n' && (unsigned char)line[0] >= 0x20) {
					}
					if (got >= 12 && memcmp(line, "rrpc events ", 12) == 0) {
						sleep(2);
						(void)!write(fd, "ok 6%205\n", 9);
						close(fd);
						_exit(0);
					}
					(void)!write(fd, "error not this fake's\n", 22);
					close(fd);
				}
			}
			close(slow);

			QElapsedTimer asked;
			QElapsedTimer since_tick;
			qint64        longest = 0;
			int           ticks = 0;
			QTimer        tick;

			tick.setInterval(20);
			QObject::connect(&tick, &QTimer::timeout, [&]() {
				longest = qMax(longest, since_tick.restart());
				ticks++;
			});
			asked.start();
			window.poll_node();
			const qint64 returned = asked.elapsed();
			since_tick.start();
			tick.start();
			while (window.node_cursor_reading() && asked.elapsed() < 10000) {
				QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
			}
			tick.stop();
			const qint64 answered = asked.elapsed();
			waitpid(child, nullptr, 0);
			check(returned < 1000 && answered >= 1500,
			      "a slow node's cursor is asked without waiting for its answer",
			      QStringLiteral("returned after %1 ms, answered after %2 ms")
			          .arg(returned)
			          .arg(answered));
			check(ticks >= 10 && longest < 1000,
			      "  and the window's own timers go on firing while it is out",
			      QStringLiteral("%1 ticks, the longest gap %2 ms").arg(ticks).arg(longest));
		} else {
			check(false, "a slow fake fuzznetd for the cursor listens");
		}
		(void)unlink(sock.constData());
		(void)rmdir(dir.constData());
	}

	if (nodes) {
		nodes->setCurrentIndex(0); /* this machine, which cannot be reached */
	}
	check(connection.node() == key && nodes && nodes->currentData().toString() == key,
	      "a choice that cannot be reached puts the window back on the node",
	      QStringLiteral("node \"%1\", box \"%2\"")
	          .arg(connection.node(), nodes ? nodes->currentData().toString() : QString()));

	bool said = false;
	for (QLabel *label : window.findChildren<QLabel *>()) {
		said = said || label->text().startsWith(QStringLiteral("could not reach"));
	}
	check(said, "  and says it could not reach it");

	if (failures == 0) {
		fprintf(stderr, "node_menu: all checks passed\n");
	} else {
		fprintf(stderr, "node_menu: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
