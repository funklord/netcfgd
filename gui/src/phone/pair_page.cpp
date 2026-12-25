#include "pair_page.h"

#include "../another_host_dialog.h"
#include "../in_window.h"
#include "../visit_login.h"
#include <gui/pair_view.h>
extern "C" {
#include "ncfg_fuzznet.h"
}

#include <QApplication>
#include <QCloseEvent>
#include <QEventLoop>
#include <QFile>
#include <QLabel>
#include <QLoggingCategory>
#include <QPointer>
#include <QPushButton>
#include <QThread>
#include <QVBoxLayout>

#include <cstring>

Q_LOGGING_CATEGORY(ncfg_pair_log, "netcfgd.gui.pair", QtInfoMsg)

/* A line's wait while the node says it is busy: `add join` answers at once, `ok
 * asking`, and a node starting again in place after it has joined answers
 * nothing for a moment, which fuzznet's view reads as still asking. */
static const int ask_wait_ms = 5000;

/* Looks for the joined host after fuzznet's view has seen the join, 500 ms
 * apart: the members are written as the node starts again under its new user. */
static const int named_looks = 20;

/* What a code that logs in at somebody else's machine starts with (fuzznet's
 * sec 1835). */
static const char visit_prefix[] = "FZL1:";

QString ncfg_pair_page::joined_host(const QString &socket)
{
	char             keys[16][NCFG_FUZZNET_KEY_TEXT];
	char             err[256];
	size_t           count = 0;
	const QByteArray path = QFile::encodeName(socket);

	if (!ncfg_fuzznet_members(path.constData(), keys, 16u, &count, err, sizeof(err)) ||
	    count == 0u) {
		return QString();
	}
	return QString::fromUtf8(keys[0]);
}

/* Called on fuzznet's view's threads, more than one at once: the client's ask
 * keeps nothing between calls. */
size_t ncfg_pair_page::ask(void *context, const char *line, char *reply, size_t reply_cap)
{
	const auto *socket = static_cast<const QByteArray *>(context);
	char        why[256];
	int         silent = 0;

	if (!socket || !line || !reply || reply_cap < 2u) {
		return 0;
	}
	if (!ncfg_fuzznet_ask(socket->constData(), line, reply, reply_cap, ask_wait_ms, &silent, why,
	                      sizeof(why))) {
		const QByteArray asked(line);

		qCInfo(ncfg_pair_log, "the node did not answer a %s: %s",
		       asked.left(asked.indexOf(' ')).constData(), why);
		return 0;
	}
	return strnlen(reply, reply_cap - 1u);
}

ncfg_pair_page::ncfg_pair_page(const QString &socket, QWidget *parent)
    : QWidget(parent), socket_path(socket)
{
	/* The view's threads are detached and may outlive it, still asking: the
	 * socket they ask by is never freed, a few bytes once a page. */
	auto *node = new QByteArray(QFile::encodeName(socket));

	QVBoxLayout *layout = new QVBoxLayout(this);
	QLabel      *title = new QLabel(tr("Pair with your netcfgd"), this);
	QFont        big = title->font();

	big.setPointSizeF(big.pointSizeF() * 1.5);
	big.setBold(true);
	title->setFont(big);
	title->setWordWrap(true);
	pair = new fzn_pair_view(&ncfg_pair_page::ask, node, this);
	pair->setObjectName(QStringLiteral("pair"));
	pair->ask_from_threads(true);
	pair->set_intro(tr("On the machine netcfgd runs on, type ncfg pair. It draws a code. "
	                   "Point this phone's camera at it, or type the code."));
	pair->set_where(tr("the code ncfg pair draws on the machine netcfgd runs on"));
	/* A visit code, typed or read, is netcfgd's own (10.1049). */
	pair->on_code([this](const QByteArray &code) {
		if (!code.trimmed().startsWith(visit_prefix)) {
			return false;
		}
		qCInfo(ncfg_pair_log, "a code for somebody else's machine: asked for the login");
		QMetaObject::invokeMethod(this, [this, code]() { log_in(QString::fromUtf8(code.trimmed())); },
		                          Qt::QueuedConnection);
		return true;
	});
	pair->on_joined([this](const QString &user, const QString &host) {
		qCInfo(ncfg_pair_log, "this phone joined the estate of %s as host %s",
		       qPrintable(user), qPrintable(host));
		joined();
	});
	visit_line = new QLabel(this);
	visit_line->setObjectName(QStringLiteral("visit_status"));
	visit_line->setWordWrap(true);
	/* Somebody let this phone in at a machine that is not theirs: the code they
	 * were given, or a machine from before, chosen in the window's own dialog. */
	visit = new QPushButton(tr("Log in to somebody else's machine"), this);
	visit->setObjectName(QStringLiteral("visit"));
	connect(visit, &QPushButton::clicked, this, [this]() { log_in(QString()); });
	layout->addWidget(title);
	layout->addWidget(pair);
	layout->addWidget(visit);
	layout->addWidget(visit_line);
	layout->addStretch(1);
}

void ncfg_pair_page::closeEvent(QCloseEvent *event)
{
	QWidget::closeEvent(event);
	pair->stop_camera();
	emit left();
}

void ncfg_pair_page::busy(bool on)
{
	pair->setEnabled(!on);
	visit->setEnabled(!on);
}

/* fuzznet's view has seen the join; what the window opens on is the host this
 * node has joined, asked off the window's thread. */
void ncfg_pair_page::joined()
{
	QPointer<ncfg_pair_page> self(this);
	const QString            socket = socket_path;

	busy(true);
	QThread *worker = QThread::create([self, socket]() {
		QString host;

		for (int look = 0; look < named_looks && host.isEmpty(); look++) {
			if (look) {
				QThread::msleep(500);
			}
			host = joined_host(socket);
		}
		QMetaObject::invokeMethod(qApp, [self, host]() {
			if (!self) {
				return;
			}
			if (host.isEmpty()) {
				qCWarning(ncfg_pair_log, "joined, and the node named no host in %d looks",
				          named_looks);
				self->busy(false);
				self->visit_line->setText(tr("This phone joined, but its node names no host "
				                             "yet. Close the app and open it again."));
				return;
			}
			qCInfo(ncfg_pair_log, "paired with host %s", qPrintable(host));
			emit self->paired(host);
		});
	});

	connect(worker, &QThread::finished, worker, &QObject::deleteLater);
	worker->start();
}

/* Somebody else's machine, by `code` or one from before: asked for in the
 * window's own dialog, and `paired` once in, the window opening on it the same. */
void ncfg_pair_page::log_in(const QString &code)
{
	ncfg_another_host_dialog dialog(this);

	if (!code.isEmpty()) {
		dialog.set_code(code);
	}
	ncfg_visit_login::known(&dialog, [&dialog, code](const QList<ncfg_visited_t> &machines) {
		dialog.set_known(machines);
		if (code.isEmpty()) {
			dialog.choose_known();
		}
	});
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		qCInfo(ncfg_pair_log, "the login at somebody else's machine was not asked for");
		return;
	}
	/* The dialog takes a join code as well, which fuzznet's view joins with as
	 * if it had been typed there. */
	if (!dialog.visits()) {
		qCInfo(ncfg_pair_log, "a join code given in the login's dialog: joined with");
		(void)pair->join(dialog.where());
		return;
	}
	auto *login = new ncfg_visit_login(this);

	busy(true);
	visit_line->setText(tr("Logging in to that machine."));
	connect(login, &ncfg_visit_login::in, this, [this, login](const QString &key) {
		qCInfo(ncfg_pair_log, "logged in at machine %s", qPrintable(key));
		/* The window's from here, as this page goes with the first screen. */
		login->release();
		login->deleteLater();
		emit paired(key);
	});
	connect(login, &ncfg_visit_login::failed, this, [this, login](const QString &why) {
		qCInfo(ncfg_pair_log, "not logged in at that machine: %s", qPrintable(why));
		login->deleteLater();
		busy(false);
		visit_line->setText(tr("Not logged in: %1.").arg(why));
	});
	login->begin(dialog.where(), dialog.login_name(), dialog.password());
}

void ncfg_pair_page::take_code(const QByteArray &code)
{
	(void)pair->join(QString::fromUtf8(code.trimmed()));
}

QString ncfg_phone_host(const QString &socket)
{
	QString host = ncfg_pair_page::joined_host(socket);

	if (!host.isEmpty()) {
		return host;
	}
	qCInfo(ncfg_pair_log, "this phone has joined no estate: the pairing page is shown");
	ncfg_pair_page page(socket);
	QEventLoop     wait;

	QObject::connect(&page, &ncfg_pair_page::paired, &wait, [&](const QString &key) {
		host = key;
		wait.quit();
	});
	/* Back leaves the app. Without this the wait outlived the window: no
	 * screen, and a process Android kept with nothing to bring back. */
	QObject::connect(&page, &ncfg_pair_page::left, &wait, &QEventLoop::quit);
	page.show();
	wait.exec();
	return host;
}
