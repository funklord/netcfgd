#include "phone_host.h"

extern "C" {
#include "ncfg_fuzznet.h"
}

#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QProcess>
#include <QThread>
#include <QTimer>

#include <sys/stat.h>

/* Two hundred looks, 50 ms apart: ten seconds. A first start makes keys. */
static const int start_looks = 200;

static bool private_directory(const QString &path)
{
	return QDir().mkpath(path) && chmod(QFile::encodeName(path).constData(), 0700) == 0;
}

static bool node_answers(const char *socket)
{
	char reply[256];
	char why[256];
	int  silent = 0;

	return ncfg_fuzznet_ask(socket, "status", reply, sizeof(reply), 1000, &silent, why,
	                        sizeof(why)) != 0;
}

/*
 * Started again whenever it has gone and the app is in front. Android kills a child
 * of a backgrounded app and leaves the app, so the window would come back to a host
 * that is not there. In front only: behind, a restart would be killed again, for
 * ever, and what it holds is on disk.
 */
static void keep_up(QProcess *node, const QByteArray &socket, bool behind)
{
	const auto start_in_front = [node, socket, behind]() {
		if (node->state() == QProcess::NotRunning &&
		    (behind || QGuiApplication::applicationState() == Qt::ApplicationActive) &&
		    !node_answers(socket.constData())) {
			node->start();
		}
	};
	/* One this process did not start goes with no word of it: the alarm job's, as
	 * the app opens, or the app's, which answers the job for some seconds more
	 * after the app was shut and then is ended with it. */
	auto *looks = new QTimer(node);

	QObject::connect(looks, &QTimer::timeout, node, start_in_front);
	looks->start(5000);

	QObject::connect(node, &QProcess::finished, node, [node, start_in_front]() {
		if (!QCoreApplication::closingDown()) {
			QTimer::singleShot(1000, node, start_in_front);
		}
	});
	QObject::connect(qApp, &QGuiApplication::applicationStateChanged, node,
	                 [start_in_front](Qt::ApplicationState) { start_in_front(); });
}

bool ncfg_phone_host_start(const QString &program, const QString &base, QObject *owner,
                           QString *why, bool behind)
{
	const QString store = base + QStringLiteral("/node");
	const QString run = base + QStringLiteral("/run");
	char          socket[1100];

	if (!private_directory(store) || !private_directory(run)) {
		if (why) {
			*why = QStringLiteral("could not make the node's directories under %1").arg(base);
		}
		return false;
	}
	qputenv("XDG_RUNTIME_DIR", QFile::encodeName(run));
	if (!ncfg_fuzznet_user_socket(socket, sizeof(socket))) {
		if (why) {
			*why = QStringLiteral("the node's socket path is too long");
		}
		return false;
	}
	const bool there = node_answers(socket);

	/* A child of `owner`, so it goes with the app. Its output is dropped, not
	 * kept: a log nobody rotates in a phone's storage has no bound, and what
	 * the client needs of the node it asks on the socket. */
	QProcess *node = new QProcess(owner);

	node->setProgram(program);
	node->setArguments({QStringLiteral("--fuzznet-dir=%1").arg(store),
	                    QStringLiteral("--no-log-file"),
	                    /* Any free one: the phone starts every conversation, and
	                     * a host answers where it heard from. A fixed port was
	                     * one a second node beside it could already hold. */
	                    QStringLiteral("--udp-port=0")});
	node->setStandardOutputFile(QProcess::nullDevice());
	node->setStandardErrorFile(QProcess::nullDevice());
	keep_up(node, socket, behind);
	if (there) {
		return true;
	}
	node->start();
	if (!node->waitForStarted(5000)) {
		if (why) {
			*why = QStringLiteral("the node would not start: %1").arg(node->errorString());
		}
		return false;
	}
	for (int look = 0; look < start_looks; look++) {
		if (node_answers(socket)) {
			return true;
		}
		if (node->state() == QProcess::NotRunning) {
			break;
		}
		QThread::msleep(50);
	}
	if (why) {
		*why = QStringLiteral("the node started and never answered");
	}
	return false;
}

bool ncfg_phone_host_forget(const QString &base, QObject *owner, QString *why)
{
	for (QProcess *node : owner->findChildren<QProcess *>(Qt::FindDirectChildrenOnly)) {
		QObject::disconnect(node, nullptr, nullptr, nullptr); /* not to start again */
		node->kill();
		node->waitForFinished(3000);
		delete node;
	}
	/* A node kept from before this process, which it holds no handle on, is
	 * stopped by the app's own process going; the store is what matters here. */
	QDir store(base + QStringLiteral("/node"));

	if (store.exists() && !store.removeRecursively()) {
		if (why) {
			*why = QStringLiteral("the node's store would not go: %1").arg(store.path());
		}
		return false;
	}
	/* What it told of was the old estate's (alarm_watch.cpp). */
	QFile::remove(base + QStringLiteral("/alarms-told"));
	return true;
}
