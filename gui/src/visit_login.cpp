/*
 * visit_login.cpp -- the visit described in visit_login.h.
 */
#include "visit_login.h"

#include <QCoreApplication>
#include <QPointer>
#include <QThread>
#include <QTimer>

#include <vector>

namespace {

/* How often a visit is asked after, and how long one may be in coming: fuzznet's
 * node gives each step up within seconds, and this waits past all of them. */
constexpr int look_ms = 3000;
constexpr int begin_looks = 100;
constexpr int begin_look_ms = 150;

/* This person's own host, its socket in `socket`; started on a desktop where
 * `start` says it may be, held for as long as the window runs. */
bool own_host(int start, char *socket, size_t socket_size, char *why, size_t why_size)
{
#ifdef Q_OS_ANDROID
	start = NCFG_FUZZNET_HOST_LOOK;
#endif
	if (!ncfg_fuzznet_user_host(start, why, why_size)) {
		return false;
	}
	if (!ncfg_fuzznet_user_socket(socket, socket_size)) {
		(void)snprintf(why, why_size, "this user's host socket path does not fit");
		return false;
	}
	return true;
}

/* Logged in, or why not: on a thread of its own. */
QString log_in(const QByteArray &where, const QByteArray &name, QByteArray password, QString *key)
{
	char               socket[1100];
	char               host[NCFG_FUZZNET_KEY_TEXT];
	char               principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char               why[256] = "";
	ncfg_visit_state_t state = NCFG_VISIT_ASKING;
	bool               begun;

	if (!name.isEmpty() && !ncfg_login_principal(name.constData(), principal, sizeof(principal))) {
		return QCoreApplication::translate("ncfg_visit_login", "that name is too long to be one");
	}
	begun = own_host(NCFG_FUZZNET_HOST_MAKE, socket, sizeof(socket), why, sizeof(why)) &&
	        ncfg_visit_begin(socket, where.constData(), name.isEmpty() ? nullptr : principal,
	                         name.isEmpty() ? nullptr : password.constData(), host, why, sizeof(why));
	password.fill('\0');
	if (!begun) {
		return QString::fromUtf8(why);
	}
	for (int looks = 0; looks < begin_looks && state == NCFG_VISIT_ASKING; looks++) {
		QThread::msleep(begin_look_ms);
		if (!ncfg_visit_state(socket, host, &state, why, sizeof(why))) {
			return QString::fromUtf8(why);
		}
	}
	if (state != NCFG_VISIT_IN) {
		return QString::fromUtf8(ncfg_visit_why(state == NCFG_VISIT_ASKING ? NCFG_VISIT_SILENT
		                                                                   : state));
	}
	*key = QString::fromLatin1(host);
	return QString();
}

} /* namespace */

ncfg_visit_login::ncfg_visit_login(QObject *parent) : QObject(parent), looking(new QTimer(this))
{
	looking->setInterval(look_ms);
	connect(looking, &QTimer::timeout, this, &ncfg_visit_login::look);
}

ncfg_visit_login::~ncfg_visit_login()
{
	char socket[1100];
	char ignored[256];

	if (!key.isEmpty() && ncfg_fuzznet_user_socket(socket, sizeof(socket))) {
		(void)ncfg_visit_leave(socket, key.toLatin1().constData(), ignored, sizeof(ignored));
	}
}

void ncfg_visit_login::begin(const QString &where, const QString &name, const QString &password)
{
	const QByteArray           there = where.toUtf8();
	const QByteArray           who = name.toUtf8();
	const QByteArray           word = password.toUtf8();
	QPointer<ncfg_visit_login> self(this);
	QThread *worker = QThread::create([self, there, who, word]() {
		QString       host;
		const QString why = log_in(there, who, word, &host);

		QMetaObject::invokeMethod(qApp, [self, why, host]() {
			if (!self) {
				return;
			}
			if (host.isEmpty()) {
				emit self->failed(why);
				return;
			}
			self->watch(host);
			emit self->in(host);
		});
	});

	connect(worker, &QThread::finished, worker, &QObject::deleteLater);
	worker->start();
}

void ncfg_visit_login::watch(const QString &host)
{
	key = host;
	looking->start();
}

void ncfg_visit_login::release()
{
	looking->stop();
	key.clear();
}

void ncfg_visit_login::look()
{
	char               socket[1100];
	char               why[256];
	ncfg_visit_state_t state = NCFG_VISIT_OVER;

	/* A host that is starting again in place answers nothing for a moment, and
	 * is asked again; what it then lists is the answer. */
	if (!ncfg_fuzznet_user_socket(socket, sizeof(socket)) ||
	    !ncfg_visit_state(socket, key.toLatin1().constData(), &state, why, sizeof(why)) ||
	    state == NCFG_VISIT_IN || state == NCFG_VISIT_ASKING) {
		return;
	}
	const QString ended = key;

	looking->stop();
	key.clear();
	emit over(ended, QString::fromUtf8(ncfg_visit_why(state)));
}

void ncfg_visit_login::known(QObject *context, std::function<void(QList<ncfg_visited_t>)> found)
{
	QPointer<QObject> there(context);
	QThread *worker = QThread::create([there, found]() {
		char                        socket[1100];
		char                        why[256];
		size_t                      count = 0;
		std::vector<ncfg_visited_t> rows(NCFG_VISIT_MAX);
		QList<ncfg_visited_t>       list;

		if (own_host(NCFG_FUZZNET_HOST_USE, socket, sizeof(socket), why, sizeof(why)) &&
		    ncfg_visited_list(socket, rows.data(), rows.size(), &count, why, sizeof(why))) {
			for (size_t at = 0; at < count; at++) {
				list << rows[at];
			}
		}
		QMetaObject::invokeMethod(qApp, [there, found, list]() {
			if (there) {
				found(list);
			}
		});
	});

	QObject::connect(worker, &QThread::finished, worker, &QObject::deleteLater);
	worker->start();
}
