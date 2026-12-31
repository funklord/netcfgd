/*
 * phone_alarms.cpp -- the phone's word on the estate's alarms (project.md 10.1169).
 *
 * The book on its own, and the watch against a node of a few lines: a socket that
 * answers `list alarm`, `list peer` and the machine's name as fuzznetd does. The
 * notifications go to a notifier that only writes down what it was given.
 */
#include "alarm_book.h"
#include "alarm_watch.h"

#include <qtkit/qtkit_notifier.h>

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QLocalServer>
#include <QLocalSocket>
#include <QTemporaryDir>
#include <QTimer>

#include <cstdio>

static int failures;

static void check(bool held, const char *what)
{
	printf("phone_alarms: %-66s %s\n", what, held ? "ok" : "FAILED");
	failures += held ? 0 : 1;
}

class written_down : public qtkit_notifier {
public:
	QStringList said;
	QStringList taken_back;

	void show(const QString &key, const qtkit_notification &one) override
	{
		said << QStringLiteral("%1|%2|%3|%4").arg(key, one.summary, one.body).arg(one.urgency);
	}
	void       withdraw(const QString &key) override { taken_back << key; }
	void       withdraw_all() override { }
	int        live() const override { return int(said.size()); }
	permission may() const override { return permission::allowed; }
	void       ask_permission() override { }
};

static const QByteArray one_key = "aaaaaaaaaaaaaaaa";
static const QByteArray two_key = "bbbbbbbbbbbbbbbb";
static const QByteArray old_alarm = one_key + ",netcfgd.config,error,100,0,old";
static const QByteArray new_alarm = two_key + ",raidcfgd.array,critical,200,0,RAID%206%20degraded";

static QByteArray page(const QList<QByteArray> &alarms, bool more = false)
{
	return "ok 0 " + QByteArray::number(alarms.size()) + (more ? " 1 " : " 0 ") + alarms.join(' ');
}

static void the_book()
{
	QTemporaryDir dir;
	const QString path = dir.filePath(QStringLiteral("told"));

	check(ncfg_alarm_book(path, { page({ old_alarm }) }, false).isEmpty() && !QFile::exists(path),
	      "a first look cut short is no first look");
	check(ncfg_alarm_book(path, { page({ old_alarm }) }, true).isEmpty(),
	      "the first look says nothing of what stands already");

	const QByteArray             cut = page({ old_alarm, new_alarm }, true);
	const QByteArray             rest = page({ "cccccccccccccccc,netcfgd.drift,warning,300,0,drift",
	                                           "dddddddddddddddd,netcfgd.config,error,400,1,seen" });
	const QList<ncfg_alarm_news> news = ncfg_alarm_book(path, { cut, rest }, true);

	check(news.size() == 1 && news[0].host == QString::fromLatin1(two_key) && news[0].critical &&
	          news[0].text == QStringLiteral("RAID 6 degraded") && !news[0].over,
	      "then a new critical one is news; a warning and a seen one are not");
	check(ncfg_alarm_book(path, { page({ old_alarm, new_alarm }) }, true).isEmpty(),
	      "and is news once, whichever process looks next");
	check(ncfg_alarm_book(path, { page({ old_alarm }) }, false).isEmpty(),
	      "one missing from a look cut short is not taken to be over");

	const QList<ncfg_alarm_news> over = ncfg_alarm_book(path, { page({ old_alarm }) }, true);

	check(over.size() == 1 && over[0].over &&
	          over[0].key == QString::fromLatin1(two_key + ",raidcfgd.array"),
	      "from a whole one it is, and is taken back");
	check(ncfg_alarm_book(path, { page({ old_alarm, new_alarm }) }, true).size() == 1,
	      "raised again, it is news again");
	QByteArray later = old_alarm;
	check(ncfg_alarm_book(path, { page({ later.replace(",100,", ",900,"), new_alarm }) }, true).size() == 1,
	      "and so is one raised anew between two looks");
	check(ncfg_alarm_book(path, { "busy waiting", "denied no" }, false).isEmpty(),
	      "an answer that is no list says nothing");
}

static void the_watch()
{
	QTemporaryDir     dir;
	QLocalServer      node;
	QList<QByteArray> alarms { old_alarm };
	const QByteArray  whole_two = two_key + QByteArray(48, '0');
	QStringList       asked;

	QObject::connect(&node, &QLocalServer::newConnection, &node, [&]() {
		QLocalSocket *caller = node.nextPendingConnection();

		QObject::connect(caller, &QLocalSocket::readyRead, caller, [&, caller]() {
			const QByteArray line = caller->readAll().simplified();
			QByteArray       answer = "unknown";

			asked << QString::fromLatin1(line);
			if (line.startsWith("list alarm")) {
				answer = page(alarms);
			} else if (line.startsWith("list peer")) {
				answer = "ok 1 0 " + whole_two;
			} else if (line.contains("host/name")) {
				answer = "ok host nas";
			}
			caller->write(answer + "\n");
			caller->flush();
		});
	});
	check(node.listen(dir.filePath(QStringLiteral("node.sock"))), "a node to ask");

	written_down     notifier;
	ncfg_alarm_watch watch(node.fullServerName(), dir.path(), &notifier);
	bool             whole = false;
	const auto       look = [&]() {
		QEventLoop loop;

		whole = false;
		QObject::connect(&watch, &ncfg_alarm_watch::looked, &loop, [&](bool all) {
			whole = all;
			loop.quit();
		});
		QTimer::singleShot(20000, &loop, &QEventLoop::quit);
		watch.look();
		loop.exec();
	};

	look();
	check(whole && notifier.said.isEmpty(), "the watch's first look is whole and says nothing");
	alarms << new_alarm;
	look();
	printf("phone_alarms: said %s; asked %s\n", qPrintable(notifier.said.join(QStringLiteral("; "))),
	       qPrintable(asked.join(QStringLiteral("; "))));
	check(notifier.said.size() == 1 &&
	          notifier.said[0].startsWith(QStringLiteral("bbbbbbbbbbbbbbbb,raidcfgd.array|")) &&
	          notifier.said[0].contains(QStringLiteral("|nas: critical|")) &&
	          notifier.said[0].endsWith(QStringLiteral("|RAID 6 degraded|2")),
	      "a new alarm is one notification, critical, in its own words");
	alarms.removeLast();
	look();
	check(notifier.taken_back == QStringList { QStringLiteral("bbbbbbbbbbbbbbbb,raidcfgd.array") },
	      "and it is taken down when the alarm is over");
	node.close();
	look();
	check(!whole && notifier.said.size() == 1 && notifier.taken_back.size() == 1,
	      "a node that is gone changes nothing");
}

int main(int argc, char **argv)
{
	QCoreApplication application(argc, argv);

	the_book();
	the_watch();
	printf(failures ? "phone_alarms: %d check(s) failed\n" : "phone_alarms: all checks passed\n", failures);
	return failures ? 1 : 0;
}
