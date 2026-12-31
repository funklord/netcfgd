#include "alarm_book.h"

extern "C" {
#include "ncfg_fuzznet.h"
}

#include <QFile>
#include <QLoggingCategory>
#include <QMap>
#include <QSaveFile>

Q_LOGGING_CATEGORY(book_log, "netcfgd.phone.alarms")

/* More alarms than an estate has; past it the file is not one this wrote. */
static const qint64 book_most = 256 * 1024;

/* HOST,SUBJECT and when it was raised, a line each. */
static bool book_read(const QString &path, QMap<QString, QString> *told)
{
	QFile file(path);

	if (!file.open(QIODevice::ReadOnly)) {
		return false;
	}
	for (const QByteArray &line : file.read(book_most).split('\n')) {
		const QList<QByteArray> words = line.split(' ');

		if (words.size() == 2) {
			told->insert(QString::fromLatin1(words[0]), QString::fromLatin1(words[1]));
		}
	}
	return true;
}

static void book_write(const QString &path, const QMap<QString, QString> &told)
{
	QSaveFile file(path);
	QByteArray text;

	for (auto one = told.cbegin(); one != told.cend(); ++one) {
		text += one.key().toLatin1() + ' ' + one.value().toLatin1() + '\n';
	}
	if (!file.open(QIODevice::WriteOnly) || file.write(text) != text.size() || !file.commit()) {
		qCWarning(book_log, "which alarms were told of is not kept, and they may be told again: %s",
		          qPrintable(file.errorString()));
	}
}

QList<ncfg_alarm_news> ncfg_alarm_book(const QString &path, const QList<QByteArray> &pages, bool whole)
{
	QMap<QString, QString> before;
	QMap<QString, QString> now;
	QList<ncfg_alarm_news> news;
	const bool             first = !book_read(path, &before);

	if (first && !whole) {
		return news; /* no first look yet: what is missing would be news next time */
	}
	for (const QByteArray &page : pages) {
		const QList<QByteArray> words = page.simplified().split(' ');

		if (words.size() < 4 || words[0] != "ok") {
			continue;
		}
		for (int at = 4; at < words.size(); at++) {
			const QList<QByteArray> field = words[at].split(',');
			ncfg_alarm_news         one;
			char                    text[512];

			if (field.size() != 6 || field[0].size() != 16 || field[4] != "0" ||
			    (field[2] != "error" && field[2] != "critical")) {
				continue;
			}
			one.host = QString::fromLatin1(field[0]);
			one.subject = QString::fromLatin1(field[1]);
			one.key = one.host + QLatin1Char(',') + one.subject;
			one.critical = field[2] == "critical";
			now.insert(one.key, QString::fromLatin1(field[3]));
			/* By when it was raised: raised again, it is news again. */
			if (first || before.value(one.key) == now.value(one.key)) {
				continue;
			}
			const long length = ncfg_fuzznet_unescape(field[5].constData(), (size_t)field[5].size(),
			                                          text, sizeof(text) - 1u);

			text[length > 0 ? length : 0] = '\0';
			one.text = QString::fromUtf8(text);
			news << one;
		}
	}
	for (auto one = before.cbegin(); one != before.cend(); ++one) {
		if (now.contains(one.key())) {
			continue;
		}
		if (!whole) {
			now.insert(one.key(), one.value());
			continue;
		}
		ncfg_alarm_news over;

		over.key = one.key();
		over.host = one.key().section(QLatin1Char(','), 0, 0);
		over.subject = one.key().section(QLatin1Char(','), 1);
		over.over = true;
		news << over;
	}
	if (first || now != before) {
		book_write(path, now);
	}
	qCDebug(book_log, "%d alarm(s) stand, %d told of before, %d to say or take back", int(now.size()),
	        int(before.size()), int(news.size()));
	return news;
}
