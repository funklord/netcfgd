#include "alarm_watch.h"
#include "alarm_book.h"

extern "C" {
#include "ncfg_fuzznet.h"
}

#include <qtkit/qtkit_notifier.h>

#include <QLoggingCategory>
#include <QPointer>
#include <QThreadPool>

#include <cstring>

Q_LOGGING_CATEGORY(watch_log, "netcfgd.phone.alarms.watch")

/* The most members named, and pages of alarms asked for, as the tray's. */
static const size_t members_most = 256;
static const int    pages_most = 64;

ncfg_alarm_watch::ncfg_alarm_watch(const QString &socket, const QString &base,
                                   qtkit_notifier *notifier, QObject *parent)
    : QObject(parent), socket(socket.toLocal8Bit()), book(base + QStringLiteral("/alarms-told")),
      notifier(notifier)
{
	notifier->name_kind(1, tr("Something wrong"),
	                    tr("A machine of yours reports an error."));
	notifier->name_kind(2, tr("Something critical"),
	                    tr("A machine of yours reports something critical."));
}

void ncfg_alarm_watch::look()
{
	if (asking) {
		return;
	}
	asking = true;

	const QByteArray           at = socket;
	QPointer<ncfg_alarm_watch> watch(this);

	QThreadPool::globalInstance()->start([watch, at]() {
		QList<QByteArray> pages;
		QList<named>      names;
		bool              whole = false;
		char              reply[4096];
		char              why[256];
		int               silent = 0;

		for (int from = 0, page = 0; page < pages_most; page++) {
			const QByteArray line = "list alarm " + QByteArray::number(from);

			if (!ncfg_fuzznet_ask(at.constData(), line.constData(), reply, sizeof(reply), 5000, &silent,
			                      why, sizeof(why))) {
				qCWarning(watch_log, "asking the phone's node for the alarms from %d failed: %s", from,
				          why);
				break;
			}
			const QList<QByteArray> head = QByteArray(reply).simplified().split(' ');

			if (head.size() < 4 || head[0] != "ok") {
				qCInfo(watch_log, "the phone's node gave no alarms from %d: %s", from, reply);
				break;
			}
			pages << QByteArray(reply);
			from += head[2].toInt();
			if (head[3] != "1" || head[2].toInt() <= 0) {
				whole = true;
				break;
			}
		}
		/* The names, only where there is one to say. */
		if (whole && pages.join().contains(',')) {
			static thread_local char keys[members_most][NCFG_FUZZNET_KEY_TEXT];
			size_t                   count = 0;

			if (!ncfg_fuzznet_members(at.constData(), keys, members_most, &count, why, sizeof(why))) {
				qCInfo(watch_log, "the machines are called by their keys: %s", why);
			}
			for (size_t one = 0; one < count; one++) {
				char name[256];

				if (ncfg_fuzznet_host_name(at.constData(), keys[one], name, sizeof(name))) {
					names << named { QString::fromLatin1(keys[one]).left(16), QString::fromUtf8(name) };
				}
			}
		}
		if (watch) {
			QMetaObject::invokeMethod(watch, [watch, pages, names, whole]() {
				if (watch) {
					watch->answered(pages, names, whole);
				}
			}, Qt::QueuedConnection);
		}
	});
}

void ncfg_alarm_watch::answered(const QList<QByteArray> &pages, const QList<named> &names, bool whole)
{
	asking = false;
	for (const ncfg_alarm_news &one : ncfg_alarm_book(book, pages, whole)) {
		if (one.over) {
			notifier->withdraw(one.key);
			continue;
		}

		QString called = one.host;

		for (const named &known : names) {
			if (known.host == one.host) {
				called = known.name;
			}
		}

		qtkit_notification said;

		said.summary = one.critical ? tr("%1: critical").arg(called) : tr("%1: something is wrong").arg(called);
		said.body = one.text.isEmpty() ? one.subject : one.text;
		said.urgency = one.critical ? 2 : 1;
		qCInfo(watch_log, "said: %s on %s", qPrintable(one.subject), qPrintable(one.host));
		notifier->show(one.key, said);
	}
	emit looked(whole);
}

#ifdef Q_OS_ANDROID

#include "phone_host.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QJniObject>
#include <QStandardPaths>
#include <QTimer>
#include <QtCore/private/qandroidextras_p.h>

static const char *const job_class = "se/vibes/netcfgd/alarm_job";
static const char *const job_argument = "--alarm-job";

/* A look while the app is open, as often as the tray's. */
static const int open_every_ms = 30 * 1000;
/* How long the job stays: its node has to find the others and hear from them. */
static const int job_every_ms = 5 * 1000;
static const int job_stays_ms = 45 * 1000;

static void job_schedule(bool wanted)
{
	const QJniObject here(QNativeInterface::QAndroidApplication::context());

	QJniObject::callStaticMethod<void>(job_class, "schedule", "(Landroid/content/Context;Z)V",
	                                   here.object(), jboolean(wanted));
}

void ncfg_alarm_watch_open(const QString &socket, const QString &base, QObject *owner)
{
	qtkit_notifier *notifier = qtkit_notifier::of_platform(QStringLiteral("netcfgd"),
	                                                       QStringLiteral("netcfgd"), owner);
	auto           *watch = new ncfg_alarm_watch(socket, base, notifier, owner);
	auto           *timer = new QTimer(watch);

	QObject::connect(timer, &QTimer::timeout, watch, [watch, notifier]() {
		if (QGuiApplication::applicationState() == Qt::ApplicationActive &&
		    notifier->may() == qtkit_notifier::permission::allowed) {
			watch->look();
		}
	});
	QObject::connect(notifier, &qtkit_notifier::permission_answered, watch, [watch](bool allowed) {
		qCInfo(watch_log, "the person %s being told of alarms", allowed ? "allows" : "does not allow");
		job_schedule(allowed);
		if (allowed) {
			watch->look();
		}
	});
	timer->start(open_every_ms);
	switch (notifier->may()) {
	case qtkit_notifier::permission::allowed:
		job_schedule(true);
		watch->look();
		break;
	case qtkit_notifier::permission::askable:
		notifier->ask_permission();
		break;
	case qtkit_notifier::permission::refused:
	case qtkit_notifier::permission::none:
		/* Nothing it found could be said, so it is not run. */
		job_schedule(false);
		break;
	}
}

bool ncfg_alarm_job_wanted(int argc, char **argv)
{
	for (int at = 1; at < argc; at++) {
		if (strcmp(argv[at], job_argument) == 0) {
			return true;
		}
	}
	return false;
}

/*
 * The app's own main() in the job's process, with no window. The two calls before
 * the application is made are bbq-predictor's finding (its sec 17.7): Qt's loader
 * holds Android's main thread until somebody installs a bind listener, and a
 * QApplication waits for that thread. No exit() afterwards, which ran destructors
 * under Android's live threads (its sec 17.9): the job ends the process itself.
 */
int ncfg_alarm_job(int argc, char **argv)
{
	struct no_binding : QtAndroidPrivate::OnBindListener {
		jobject onBind(jobject) override { return nullptr; }
	};
	static no_binding listener;

	QtAndroidPrivate::acuqireServiceSetup(0);
	QtAndroidPrivate::setOnBindListener(&listener);
	qputenv("QT_ANDROID_NO_EXIT_CALL", "1");

	QApplication application(argc, argv);

	QApplication::setApplicationName(QStringLiteral("netcfgd-gui"));

	const QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
	QObject       owner;
	QString       why;
	char          socket[1100];

	if (!ncfg_phone_host_start(QCoreApplication::applicationDirPath() + QStringLiteral("/libncfghost.so"),
	                           base, &owner, &why, true) ||
	    !ncfg_fuzznet_user_socket(socket, sizeof(socket))) {
		qCWarning(watch_log, "the job could not start the phone's node, so no alarm is looked for: %s",
		          qPrintable(why));
	} else {
		qtkit_notifier *notifier = qtkit_notifier::of_platform(QStringLiteral("netcfgd"),
		                                                       QStringLiteral("netcfgd"), &owner);
		ncfg_alarm_watch watch(QString::fromLocal8Bit(socket), base, notifier);
		QTimer           timer;

		QObject::connect(&timer, &QTimer::timeout, &watch, &ncfg_alarm_watch::look);
		QTimer::singleShot(job_stays_ms, &application, &QCoreApplication::quit);
		timer.start(job_every_ms);
		watch.look();
		QApplication::exec();
		QThreadPool::globalInstance()->waitForDone(6000);
	}
	QJniObject::callStaticMethod<void>(job_class, "done", "()V");
	return 0;
}

#endif
